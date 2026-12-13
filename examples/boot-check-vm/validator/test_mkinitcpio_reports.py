from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from validator.artifacts import UnknownArtifacts


_MODULE_PATH = Path(__file__).resolve().parents[1] / "tests-support/guest-mkinitcpio-reports.py"
_SPEC = spec_from_file_location("guest_mkinitcpio_reports", _MODULE_PATH)
reports = module_from_spec(_SPEC)
_SPEC.loader.exec_module(reports)

_RELEASE = "7.3.7-2-cachyos"
_IMAGE_HASH = "a" * 128
_UNIT = "systemd-fsck@.service"
_DROPIN = f"/etc/systemd/system/{_UNIT}.d/90-example.conf"
_DATA = b"[Service]\nEnvironment=EXAMPLE=1\n"
_SHA256 = sha256(_DATA).hexdigest()
_LOOKUP = f"lookup\t{_UNIT}"
_FILE = f"file\t{_DROPIN}\t{_SHA256}\t644"
_CONFIG_HEADER = "mkinitcpio-systemd-config-v1"
_HOOKS_HEADER = "mkinitcpio-systemd-config-hooks-v1"
_STOCK_HEADER = "mkinitcpio-stock-inputs-v1"
_CONFIG = "/etc/mkinitcpio.conf"
_CONFIG_DIR = "/etc/mkinitcpio.conf.d"
_CONFIG_DATA = b"HOOKS=(base systemd)\n"
_HOOK_DATA = b"# replay must never execute this fixture\nexit 99\n"
_HOOK_DIRS = {"install": "install", "runtime": "hooks", "post": "post"}
_SOURCE = "/usr/bin/example"
_FIRMWARE_FRAGMENT = "intel/example.bin"
_FIRMWARE_PATH = f"/usr/lib/firmware/{_FIRMWARE_FRAGMENT}.zst"


def config_observation(path, content=_CONFIG_DATA):
    return f"config\t{path}\t{sha256(content).hexdigest()}\t644"


def hook_path(prefix, role, name):
    return f"/{prefix}/initcpio/{_HOOK_DIRS[role]}/{name}"


def hook_observation(prefix, role, name, mode=0o644, content=_HOOK_DATA):
    return f"hook\t{role}\t{name}\t{hook_path(prefix, role, name)}\t{sha256(content).hexdigest()}\t{mode:o}"


def source_observation(path, resolved=None, content=_DATA, mode=0o644):
    return f"source\t{path}\t{resolved or path}\t{sha256(content).hexdigest()}\t{mode:o}"


def firmware_observation(fragment, selected="-"):
    return f"firmware\t{fragment}\t{selected}"


class ReportTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temporary).resolve()
        self.report_path = self.root / "stock-inputs.tsv"
        self.dropin = self.root / _DROPIN.lstrip("/")
        self.enterContext(patch.object(reports, "_ROOT_UID", os.geteuid()))

    def read(self, *observations, release=_RELEASE, image_hash=_IMAGE_HASH,
             header="mkinitcpio-systemd-dropins-v1", require_config=False, require_hooks=False,
             require_stock=False):
        contents = "\n".join((
            header, f"kernel\t{_RELEASE}", f"image\t{_IMAGE_HASH}",
            *observations,
        )) + "\n"
        self.report_path.write_text(contents, encoding="ascii")
        self.report_path.chmod(0o600)
        return reports.read_report(self.report_path, release=release, image_hash=image_hash,
                                   require_config=require_config, require_hooks=require_hooks,
                                   require_stock=require_stock)

    def write_config(self, name=None, content=_CONFIG_DATA):
        path = self.root / (_CONFIG.lstrip("/") if name is None else f"{_CONFIG_DIR.lstrip('/')}/{name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o644)
        return path

    def add_dropin(self, path=None):
        path = path or self.dropin
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_DATA)
        path.chmod(0o644)

    def write_hook(self, prefix, role, name, mode=0o644, content=_HOOK_DATA):
        path = self.root / hook_path(prefix, role, name).lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def read_hooks(self, *hooks):
        self.write_config()
        return self.read(_LOOKUP, config_observation(_CONFIG), *hooks,
                         header=_HOOKS_HEADER, require_hooks=True)

    def write_source(self, path, content=_DATA):
        fixture_path = self.root / path.lstrip("/")
        fixture_path.parent.mkdir(parents=True, exist_ok=True)
        fixture_path.write_bytes(content)
        fixture_path.chmod(0o644)
        return fixture_path

    def read_stock(self, *observations):
        self.write_config()
        self.write_hook("usr/lib", "install", "systemd")
        return self.read(_LOOKUP, config_observation(_CONFIG), hook_observation("usr/lib", "install", "systemd"),
                         *observations, header=_STOCK_HEADER, require_stock=True)

    def test_unchanged_inputs_and_repeated_observations(self):
        self.add_dropin()
        evidence = self.read(_LOOKUP, _FILE, _LOOKUP, _FILE)
        self.assertEqual(evidence, {"lookups": [_UNIT], "files": [[_DROPIN, _SHA256, "644"]]})
        self.assertIsNone(reports.check_report(evidence, root=self.root))

    def test_empty_lookup_detects_new_dropin_in_either_root(self):
        for directory in ("etc", "usr/lib"):
            with self.subTest(directory=directory):
                evidence = self.read(_LOOKUP)
                self.assertIsNone(reports.check_report(evidence, root=self.root))
                path = self.root / directory / "systemd/system" / f"{_UNIT}.d/90-example.conf"
                self.add_dropin(path)
                with self.assertRaisesRegex(UnknownArtifacts, "changed since the build"):
                    reports.check_report(evidence, root=self.root)
                path.unlink()

    def test_edited_contents_mode_and_removed_file(self):
        self.add_dropin()
        evidence = self.read(_LOOKUP, _FILE)
        for change in (
            lambda: self.dropin.write_bytes(b"changed\n"),
            lambda: self.dropin.chmod(0o600),
            self.dropin.unlink,
        ):
            with self.subTest(change=change):
                change()
                with self.assertRaisesRegex(UnknownArtifacts, "changed since the build"):
                    reports.check_report(evidence, root=self.root)
                self.add_dropin()

    def test_report_must_match_kernel_and_output_hash(self):
        for arguments in ({"release": "6.18.66-2-cachyos-lts"}, {"image_hash": "b" * 128}):
            with self.subTest(arguments=arguments):
                with self.assertRaisesRegex(UnknownArtifacts, "does not match the kernel and image"):
                    self.read(_LOOKUP, **arguments)

    def test_reject_malformed_conflicting_or_unbound_observations(self):
        for observations in (
            (), (_LOOKUP, "unknown\tvalue"), ("lookup\t../invalid",),
            (_LOOKUP, _FILE, _FILE.replace(_SHA256, "b" * 64)),
            (_LOOKUP, _FILE.replace(_UNIT, "unrecorded.service")),
            (_LOOKUP, _FILE.replace(_SHA256, "not-a-hash")),
            (_LOOKUP, _FILE.replace("\t644", "\t666")),
        ):
            with self.subTest(observations=observations):
                with self.assertRaises(UnknownArtifacts):
                    self.read(*observations)

    def test_reject_unsafe_file_or_directory_symlink(self):
        evidence = self.read(_LOOKUP)
        self.dropin.parent.mkdir(parents=True)
        self.dropin.symlink_to("/dev/null")
        with self.assertRaisesRegex(UnknownArtifacts, "uses a symlink"):
            reports.check_report(evidence, root=self.root)
        self.dropin.unlink()
        self.dropin.parent.rmdir()
        self.dropin.parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(UnknownArtifacts, "unsupported directory"):
            reports.check_report(evidence, root=self.root)

    def test_reject_unprotected_or_nonregular_report(self):
        self.read(_LOOKUP)
        self.report_path.chmod(0o620)
        with self.assertRaisesRegex(UnknownArtifacts, "not a protected regular file"):
            reports.read_report(self.report_path, release=_RELEASE, image_hash=_IMAGE_HASH)
        self.report_path.unlink()
        self.report_path.symlink_to("/dev/null")
        with self.assertRaisesRegex(UnknownArtifacts, "uses a symlink"):
            reports.read_report(self.report_path, release=_RELEASE, image_hash=_IMAGE_HASH)
        self.report_path.unlink()
        os.mkfifo(self.report_path)
        with self.assertRaisesRegex(UnknownArtifacts, "not a protected regular file"):
            reports.read_report(self.report_path, release=_RELEASE, image_hash=_IMAGE_HASH)

    def test_reject_truncated_or_oversized_report(self):
        self.read(_LOOKUP)
        contents = self.report_path.read_bytes()
        for data in (contents[:-1], contents + b"x" * reports._REPORT_LIMIT):
            with self.subTest(size=len(data)):
                self.report_path.write_bytes(data)
                with self.assertRaisesRegex(UnknownArtifacts, "incomplete or oversized"):
                    reports.read_report(self.report_path, release=_RELEASE, image_hash=_IMAGE_HASH)

    def test_legacy_header_cannot_supply_required_configuration(self):
        self.assertEqual(self.read(_LOOKUP), {"lookups": [_UNIT], "files": []})
        with self.assertRaisesRegex(UnknownArtifacts, "no build configuration evidence"):
            self.read(_LOOKUP, require_config=True)
        with self.assertRaisesRegex(UnknownArtifacts, "unknown observation"):
            self.read(_LOOKUP, config_observation(_CONFIG))

    def test_configuration_replays_native_version_order(self):
        self.write_config()
        self.write_config("10-compression.conf", b"COMPRESSION=gzip\n")
        self.write_config("2-compression.conf", b"COMPRESSION=zstd\n")
        config = (
            config_observation(_CONFIG),
            config_observation(f"{_CONFIG_DIR}/2-compression.conf", b"COMPRESSION=zstd\n"),
            config_observation(f"{_CONFIG_DIR}/10-compression.conf", b"COMPRESSION=gzip\n"),
        )
        evidence = self.read(_LOOKUP, *config, header=_CONFIG_HEADER, require_config=True)
        self.assertEqual(evidence["configuration"], [row.split("\t")[1:] for row in config])
        self.assertIsNone(reports.check_report(evidence, root=self.root))

        with self.assertRaisesRegex(UnknownArtifacts, "out of order"):
            self.read(_LOOKUP, config[0], config[2], config[1], header=_CONFIG_HEADER)

    def test_configuration_requires_main_file_as_first_record(self):
        dropin = config_observation(f"{_CONFIG_DIR}/10-example.conf")
        for config in ((), (dropin,), (dropin, config_observation(_CONFIG))):
            with self.subTest(config=config):
                with self.assertRaisesRegex(UnknownArtifacts, "must start configuration evidence"):
                    self.read(_LOOKUP, *config, header=_CONFIG_HEADER)

    def test_absent_configuration_dropin_directory_detects_later_addition(self):
        self.write_config()
        evidence = self.read(_LOOKUP, config_observation(_CONFIG), header=_CONFIG_HEADER)
        self.assertIsNone(reports.check_report(evidence, root=self.root))

        self.write_config("10-example.conf")
        with self.assertRaisesRegex(UnknownArtifacts, "configuration membership, order, or content changed"):
            reports.check_report(evidence, root=self.root)

    def test_configuration_detects_removed_moved_and_edited_dropin(self):
        self.write_config()
        dropin = self.write_config("10-example.conf")
        evidence = self.read(_LOOKUP, config_observation(_CONFIG),
                             config_observation(f"{_CONFIG_DIR}/10-example.conf"), header=_CONFIG_HEADER)

        dropin.write_bytes(b"COMPRESSION=gzip\n")
        with self.assertRaisesRegex(UnknownArtifacts, "configuration membership, order, or content changed"):
            reports.check_report(evidence, root=self.root)

        self.write_config("10-example.conf")
        moved = dropin.rename(dropin.with_name("20-example.conf"))
        with self.assertRaisesRegex(UnknownArtifacts, "configuration membership, order, or content changed"):
            reports.check_report(evidence, root=self.root)

        moved.unlink()
        with self.assertRaisesRegex(UnknownArtifacts, "configuration membership, order, or content changed"):
            reports.check_report(evidence, root=self.root)

    def test_configuration_refuses_symlinks_unsupported_names_and_version_ties(self):
        main = self.write_config()
        evidence = self.read(_LOOKUP, config_observation(_CONFIG), header=_CONFIG_HEADER)
        dropin = self.write_config("10-example.conf")
        dropin.unlink()
        dropin.symlink_to(main)
        with self.assertRaisesRegex(UnknownArtifacts, "uses a symlink"):
            reports.check_report(evidence, root=self.root)
        dropin.unlink()

        unsupported = self.write_config(".hidden.conf")
        with self.assertRaisesRegex(UnknownArtifacts, "unsupported configuration drop-in"):
            reports.check_report(evidence, root=self.root)
        unsupported.unlink()

        self.write_config("2-example.conf")
        self.write_config("02-example.conf")
        with self.assertRaisesRegex(UnknownArtifacts, "ambiguous version order"):
            reports.check_report(evidence, root=self.root)

    def test_hook_report_requires_configuration_and_install_scope(self):
        for header, config in ((reports._HEADER, []), (_CONFIG_HEADER, [config_observation(_CONFIG)])):
            with self.subTest(header=header):
                with self.assertRaisesRegex(UnknownArtifacts, "no build hook evidence"):
                    self.read(_LOOKUP, *config, header=header, require_hooks=True)
        self.assertEqual(self.read(_LOOKUP, config_observation(_CONFIG), header=_CONFIG_HEADER), {
            "lookups": [_UNIT], "files": [], "configuration": [[_CONFIG, sha256(_CONFIG_DATA).hexdigest(), "644"]],
        })
        with self.assertRaisesRegex(UnknownArtifacts, "no usable install-hook inventory"):
            self.read_hooks(hook_observation("usr/lib", "runtime", "systemd"))
        with self.assertRaisesRegex(UnknownArtifacts, "must start configuration evidence"):
            self.read(_LOOKUP, hook_observation("usr/lib", "install", "systemd"), header=_HOOKS_HEADER)

    def test_hook_rows_normalize_named_repeats_and_preserve_post_order(self):
        install = hook_observation("usr/lib", "install", "systemd")
        runtime = hook_observation("usr/lib", "runtime", "systemd")
        local_post = hook_observation("etc", "post", "90-local", 0o755)
        vendor_post = hook_observation("usr/lib", "post", "10-vendor", 0o755)
        evidence = self.read_hooks(runtime, install, runtime, local_post, vendor_post, install)
        self.assertEqual(evidence["hooks"], [
            observation.split("\t")[1:]
            for observation in (install, runtime, local_post, vendor_post)
        ])

        for hooks in (
            (install, hook_observation("etc", "install", "systemd")),
            (install, local_post, local_post),
        ):
            with self.subTest(hooks=hooks):
                with self.assertRaisesRegex(UnknownArtifacts, "conflicting hook observations"):
                    self.read_hooks(*hooks)

    def test_hook_report_refuses_wrong_role_path_and_inactive_post(self):
        for hook in (
            hook_observation("etc", "runtime", "systemd").replace("/hooks/", "/install/"),
            hook_observation("usr/lib", "post", "10-post"),
            hook_observation("usr/lib", "runtime", "systemd", 0o666),
        ):
            with self.subTest(hook=hook):
                with self.assertRaises(UnknownArtifacts):
                    self.read_hooks(hook_observation("usr/lib", "install", "systemd"), hook)

    def test_identical_bytes_in_local_hook_shadow_vendor_path(self):
        self.write_hook("usr/lib", "install", "systemd")
        self.write_hook("usr/lib", "runtime", "systemd")
        evidence = self.read_hooks(hook_observation("usr/lib", "install", "systemd"),
                                   hook_observation("usr/lib", "runtime", "systemd"))
        self.assertIsNone(reports.check_report(evidence, root=self.root))
        for role in ("install", "runtime"):
            with self.subTest(role=role):
                local = self.write_hook("etc", role, "systemd")
                with self.assertRaisesRegex(UnknownArtifacts, "hook selection, order, or content changed"):
                    reports.check_report(evidence, root=self.root)
                local.unlink()

    def test_named_hook_replay_matches_bash_executable_priority(self):
        self.write_hook("etc", "install", "systemd")
        vendor = self.write_hook("usr/lib", "install", "systemd", 0o755)
        executable = self.read_hooks(hook_observation("usr/lib", "install", "systemd", 0o755))
        self.assertIsNone(reports.check_report(executable, root=self.root))

        vendor.chmod(0o644)
        with self.assertRaisesRegex(UnknownArtifacts, "hook selection, order, or content changed"):
            reports.check_report(executable, root=self.root)
        nonexecutable = self.read_hooks(hook_observation("etc", "install", "systemd"))
        self.assertIsNone(reports.check_report(nonexecutable, root=self.root))

    def test_post_addition_mask_and_search_root_order(self):
        self.write_hook("usr/lib", "install", "systemd")
        self.write_hook("etc", "post", "90-local", 0o755)
        self.write_hook("usr/lib", "post", "10-vendor", 0o755)
        install = hook_observation("usr/lib", "install", "systemd")
        local_post = hook_observation("etc", "post", "90-local", 0o755)
        vendor_post = hook_observation("usr/lib", "post", "10-vendor", 0o755)
        evidence = self.read_hooks(install, local_post, vendor_post)
        self.assertIsNone(reports.check_report(evidence, root=self.root))
        with self.assertRaisesRegex(UnknownArtifacts, "hook selection, order, or content changed"):
            reports.check_report(self.read_hooks(install, vendor_post, local_post), root=self.root)

        added = self.write_hook("usr/lib", "post", "20-new", 0o755)
        with self.assertRaisesRegex(UnknownArtifacts, "hook selection, order, or content changed"):
            reports.check_report(evidence, root=self.root)
        added.unlink()

        self.write_hook("etc", "post", "10-vendor")
        with self.assertRaisesRegex(UnknownArtifacts, "hook selection, order, or content changed"):
            reports.check_report(evidence, root=self.root)
        self.assertIsNone(reports.check_report(self.read_hooks(install, local_post), root=self.root))

    def test_active_selected_hook_rejects_symlink_and_writable_file(self):
        install = self.write_hook("usr/lib", "install", "systemd", 0o755)
        evidence = self.read_hooks(hook_observation("usr/lib", "install", "systemd", 0o755))
        install.chmod(0o775)
        with self.assertRaisesRegex(UnknownArtifacts, "not a protected regular file"):
            reports.check_report(evidence, root=self.root)
        target = install.rename(install.with_name("renamed"))
        install.symlink_to(target)
        with self.assertRaisesRegex(UnknownArtifacts, "uses a symlink"):
            reports.check_report(evidence, root=self.root)

    def test_stock_profile_requires_the_new_header_and_source_evidence(self):
        install = hook_observation("usr/lib", "install", "systemd")
        with self.assertRaisesRegex(UnknownArtifacts, "no stock build input evidence"):
            self.read(_LOOKUP, config_observation(_CONFIG), install, header=_HOOKS_HEADER, require_stock=True)
        with self.assertRaisesRegex(UnknownArtifacts, "unknown observation"):
            self.read(_LOOKUP, config_observation(_CONFIG), install, source_observation(_SOURCE),
                      header=_HOOKS_HEADER)
        with self.assertRaisesRegex(UnknownArtifacts, "no usable stock source inventory"):
            self.read_stock()

    def test_source_alias_replay_is_rooted_in_the_guest_and_detects_retarget(self):
        first = "/usr/lib/one.so.1"
        second = "/usr/lib/two.so.1"
        self.write_source(first)
        self.write_source(second)
        link = self.root / "usr/lib/example.so.1"
        link.symlink_to(first)
        (self.root / "lib").symlink_to("usr/lib", target_is_directory=True)
        row = source_observation("/lib/example.so.1", first)
        evidence = self.read_stock(row, row)
        self.assertEqual(evidence["sources"], [row.split("\t")[1:]])
        self.assertIsNone(reports.check_report(evidence, root=self.root))

        link.unlink()
        link.symlink_to("two.so.1")
        with self.assertRaisesRegex(UnknownArtifacts, "source path or content changed"):
            reports.check_report(evidence, root=self.root)

    def test_source_alias_escape_fails_without_following_the_link(self):
        reference = "/usr/lib/reference.so.1"
        self.write_source(reference)
        outside = self.root / "usr/lib/escape.so.1"
        outside.symlink_to("../../../escape")
        evidence = self.read_stock(source_observation("/usr/lib/escape.so.1", reference))
        with self.assertRaisesRegex(UnknownArtifacts, "escapes the verification root"):
            reports.check_report(evidence, root=self.root)

    def test_source_and_firmware_rows_reject_unsupported_or_conflicting_input(self):
        source = source_observation(_SOURCE)
        for observations in (
            (source_observation("/var/lib/example"),),
            (source_observation("/usr/bin/../bin/example"),),
            (source, source_observation(_SOURCE, "/usr/bin/another")),
            (source, firmware_observation("intel/exam*ple.bin")),
            (source, firmware_observation("intel/../example.bin")),
            (source, firmware_observation(_FIRMWARE_FRAGMENT, _FIRMWARE_PATH)),
            (source_observation(_FIRMWARE_PATH), firmware_observation(_FIRMWARE_FRAGMENT),
             firmware_observation(_FIRMWARE_FRAGMENT, _FIRMWARE_PATH)),
        ):
            with self.subTest(observations=observations):
                with self.assertRaises(UnknownArtifacts):
                    self.read_stock(*observations)

    def test_firmware_replay_detects_content_change_earlier_candidate_and_removal(self):
        path = f"/usr/lib/firmware/alternate.bin.zst"
        target = self.write_source(path)
        selected = self.root / _FIRMWARE_PATH.lstrip("/")
        selected.parent.mkdir(parents=True)
        selected.symlink_to("../alternate.bin.zst")
        row = firmware_observation(_FIRMWARE_FRAGMENT, _FIRMWARE_PATH)
        evidence = self.read_stock(source_observation(_FIRMWARE_PATH, path), row, row)
        self.assertEqual(evidence["firmware"], [[_FIRMWARE_FRAGMENT, _FIRMWARE_PATH]])
        self.assertIsNone(reports.check_report(evidence, root=self.root))

        target.write_bytes(b"changed")
        with self.assertRaisesRegex(UnknownArtifacts, "source path or content changed"):
            reports.check_report(evidence, root=self.root)
        self.write_source(path)

        earlier = self.write_source(f"/usr/lib/firmware/updates/{_FIRMWARE_FRAGMENT}")
        with self.assertRaisesRegex(UnknownArtifacts, "firmware selection changed"):
            reports.check_report(evidence, root=self.root)
        earlier.unlink()

        selected.unlink()
        with self.assertRaisesRegex(UnknownArtifacts, "firmware selection changed"):
            reports.check_report(evidence, root=self.root)

    def test_firmware_absence_is_replayed_when_new_file_appears(self):
        self.write_source(_SOURCE)
        evidence = self.read_stock(source_observation(_SOURCE), firmware_observation(_FIRMWARE_FRAGMENT))
        self.assertIsNone(reports.check_report(evidence, root=self.root))

        self.write_source(_FIRMWARE_PATH)
        with self.assertRaisesRegex(UnknownArtifacts, "firmware selection changed"):
            reports.check_report(evidence, root=self.root)
