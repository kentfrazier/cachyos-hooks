from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from validator.artifacts import UnknownArtifacts


_SPEC = spec_from_file_location(
    "stock_ambient", Path(__file__).resolve().parents[1] / "tests-support/guest-stock-ambient.py"
)
_AMBIENT = module_from_spec(_SPEC)
_SPEC.loader.exec_module(_AMBIENT)


class StockAmbientTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.root = Path(directory)
        self.enterContext(patch.object(_AMBIENT, "_ROOT_UID", os.geteuid()))
        self.enterContext(patch.object(_AMBIENT.os, "uname", return_value=self._uname()))
        self.enterContext(patch.dict(os.environ, clear=True))
        self.commands = self.enterContext(patch.object(_AMBIENT, "_run", side_effect=self._command))
        self.group_rows = b"root:x:0:\nvideo:x:985:example\n"
        self.usr_mount = b"/ ext4\n"
        self.usr_fstab = b""
        self.write("proc/cpuinfo", self.cpu())
        self.write("sys/devices/pci0/uevent", b"DRIVER=virtio\nMODALIAS=pci:v1234\n")
        (self.root / "sys/class/block").mkdir(parents=True)
        self.write("etc/nsswitch.conf", b"group: files [SUCCESS=merge] systemd\n")
        self.write("etc/group", b"root:x:0:\nvideo:x:985:example\n")
        self.write("etc/ld.so.cache", b"loader cache")
        self.write("usr/lib/systemd/system/initrd.target", b"[Unit]\n")
        self.write("usr/lib/udev/rules.d/80-drivers.rules", b"# stock rule\n")
        self.write("usr/share/kbd/keymaps/i386/us.map", b"keymap")
        (self.root / "usr/bin").mkdir()
        (self.root / "usr/lib64").symlink_to("lib")
        for alias in ("lib", "lib64", "bin"):
            (self.root / alias).symlink_to("usr/" + alias.removesuffix("64"))
        (self.root / "var").mkdir()
        (self.root / "var/run").symlink_to("../run")
        (self.root / "run").mkdir()

    @staticmethod
    def _uname():
        return os.uname_result(("Linux", "fixture", "0", "fixture", "x86_64"))

    @staticmethod
    def cpu(vendor="GenuineIntel", family=6, model=85, stepping=2):
        return (f"processor\t: 0\nvendor_id\t: {vendor}\ncpu family\t: {family}\n"
                f"model\t\t: {model}\nstepping\t: {stepping}\n\n").encode()

    def _command(self, inventory, tool, *args):
        self.assertEqual(inventory.root, self.root)
        if tool == "getent":
            self.assertEqual(args, ("group", *_AMBIENT._GROUPS))
            return CompletedProcess(args, 2, self.group_rows, b"")
        self.assertEqual(tool, "findmnt")
        if args == ("-uno", "fstype", "-T", "/"):
            return CompletedProcess(args, 0, b"ext4\n", b"")
        if args == ("-unro", "TARGET,FSTYPE", "-T", "/usr"):
            return CompletedProcess(args, 0, self.usr_mount, b"")
        self.assertEqual(args, ("-snero", "fstype", "-T", "/usr"))
        return CompletedProcess(args, int(not self.usr_fstab), self.usr_fstab, b"")

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(value)
        return path

    def fingerprint(self):
        return _AMBIENT.fingerprint(self.root)

    def test_only_autodetect_values_affect_the_hardware_observation(self):
        original = self.fingerprint()
        self.assertRegex(original, r"^[a-f0-9]{64}$")
        self.write("sys/devices/pci0/uevent",
                   b"SERIAL=private\nMODALIAS=pci:v1234\nDRIVER=virtio\nDRIVER=virtio\n")
        self.assertEqual(self.fingerprint(), original)
        self.write("sys/devices/pci1/uevent", b"MODALIAS=pci:v5678\n")
        self.assertNotEqual(self.fingerprint(), original)

    def test_hardware_change_during_observation_is_unknown(self):
        def change_in_getent(inventory, tool, *args):
            if tool == "getent":
                self.write("sys/devices/pci1/uevent", b"MODALIAS=pci:v5678\n")
            return self._command(inventory, tool, *args)

        self.commands.side_effect = change_in_getent
        with self.assertRaisesRegex(UnknownArtifacts, "changed during inspection"):
            self.fingerprint()

    def test_fstab_or_live_usr_mount_is_unknown(self):
        self.usr_fstab = b"ext4\n"
        with self.assertRaisesRegex(UnknownArtifacts, "no separate /usr"):
            self.fingerprint()
        self.usr_fstab = b""
        self.usr_mount = b"/usr ext4\n"
        with self.assertRaisesRegex(UnknownArtifacts, "no separate /usr"):
            self.fingerprint()

    def test_mdraid_and_mixed_cpu_signatures_are_unknown(self):
        level = self.write("sys/class/block/md0/md/level", b"raid1\n")
        with self.assertRaisesRegex(UnknownArtifacts, "does not cover mdraid"):
            self.fingerprint()
        level.unlink()
        self.write("proc/cpuinfo", self.cpu() + self.cpu(stepping=4))
        with self.assertRaisesRegex(UnknownArtifacts, "uniform CPU signature"):
            self.fingerprint()

    def test_microcode_records_absence_and_first_candidate(self):
        original = self.fingerprint()
        name = "intel-ucode/06-55-02"
        firmware = f"usr/lib/firmware/{name}"
        updates = f"usr/lib/firmware/updates/{name}"
        self.write(firmware, b"stock update")
        with_microcode = self.fingerprint()
        self.assertNotEqual(with_microcode, original)
        self.write(updates, b"priority update")
        with_update = self.fingerprint()
        self.assertNotEqual(with_update, with_microcode)
        self.write(firmware, b"changed shadowed stock update")
        self.assertEqual(self.fingerprint(), with_update)
        self.write(updates, b"changed priority update")
        self.assertNotEqual(self.fingerprint(), with_update)

    def test_amd_cpu_family_selects_microcode_filename(self):
        self.write("proc/cpuinfo", self.cpu("AuthenticAMD", 25))
        original = self.fingerprint()
        self.write("usr/lib/firmware/amd-ucode/microcode_amd.bin", b"other family")
        self.assertEqual(self.fingerprint(), original)
        self.write("usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin", b"microcode")
        self.assertNotEqual(self.fingerprint(), original)

    def test_new_userspace_lookup_candidates_change_evidence(self):
        for name in (
            "etc/systemd/system/new.service", "usr/lib/systemd/system/initrd.target.wants/extra.service",
            "usr/lib/systemd/system/initrd.target.requires/required.service",
            "usr/local/lib/systemd/system/local.service", "usr/lib/udev/rules.d/90-vconsole.rules",
            "usr/lib/nvpcr/example.nvpcr", "usr/lib/libkmod.so.999",
            "usr/bin/mount.ext4", "usr/share/kbd/keymaps/local/us.map",
        ):
            with self.subTest(name=name):
                original = self.fingerprint()
                self.write(name, b"new candidate")
                self.assertNotEqual(self.fingerprint(), original)

    def test_selected_candidate_bytes_are_checked_by_the_report(self):
        original = self.fingerprint()
        self.write("usr/lib/systemd/system/initrd.target", b"selected bytes")
        self.assertEqual(self.fingerprint(), original)
        self.write("etc/fstab.initramfs", b"optional explicit configuration")
        with_fstab = self.fingerprint()
        self.assertNotEqual(with_fstab, original)
        self.write("etc/fstab.initramfs", b"changed optional explicit configuration")
        self.assertNotEqual(self.fingerprint(), with_fstab)

    def test_console_scope_is_static_and_default_us_only(self):
        original = self.fingerprint()
        self.write("etc/vconsole.conf", b'KEYMAP="us" # default\n')
        self.assertNotEqual(self.fingerprint(), original)
        for value in (b"KEYMAP=us#alt", b"KEYMAP=de", b"KEYMAP=us\nFONT=custom", b". ~/vconsole"):
            with self.subTest(value=value):
                self.write("etc/vconsole.conf", value)
                with self.assertRaisesRegex(UnknownArtifacts, "default US console"):
                    self.fingerprint()

    def test_only_stock_group_names_and_gids_affect_the_group_observation(self):
        original = self.fingerprint()
        self.group_rows = b"root:x:0:\nvideo:x:985:other,example\n"
        self.assertEqual(self.fingerprint(), original)
        self.group_rows = b"root:x:0:\nvideo:x:987:example\n"
        self.assertNotEqual(self.fingerprint(), original)
        self.commands.reset_mock()
        self.write("etc/nsswitch.conf", b"group: files ldap\n")
        with self.assertRaisesRegex(UnknownArtifacts, "only local files/systemd"):
            self.fingerprint()
        self.assertTrue(all(call.args[1] != "getent" for call in self.commands.call_args_list))

    def test_preload_and_protected_directories_are_checked(self):
        preload = self.write("etc/ld.so.preload", b"")
        with self.assertRaisesRegex(UnknownArtifacts, "dynamic loader overrides"):
            self.fingerprint()
        self.commands.assert_not_called()
        preload.unlink()
        self.write("etc/udev/hwdb.bin", b"hwdb")
        (self.root / "etc/udev").chmod(0o777)
        with self.assertRaisesRegex(UnknownArtifacts, "not protected"):
            self.fingerprint()

    def test_coherent_candidate_scan_rejects_mid_observation_changes(self):
        def change_in_getent(inventory, tool, *args):
            if tool == "getent":
                self.write("usr/lib/systemd/system/new.service", b"added while checking")
            return self._command(inventory, tool, *args)

        self.commands.side_effect = change_in_getent
        with self.assertRaisesRegex(UnknownArtifacts, "lookup changed during inspection"):
            self.fingerprint()
