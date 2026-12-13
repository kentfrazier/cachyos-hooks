import os
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory
import unittest


class GuestHookAdapterTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.support = Path(__file__).resolve().parents[1] / "tests-support"
        self.calls = self.directory / "calls"
        self.checker = self.write_script("checker", """#!/usr/bin/env bash
printf 'checker %s\n' "$*" >> "$CALLS"
printf '%s\n' "$REPORT"
exit "$CHECKER_STATUS"
""")
        generator = self.write_script("generator", """#!/usr/bin/env bash
printf 'generator %s\n' "$*" >> "$CALLS"
printf 'report %s\n' "$MKINITCPIO_SYSTEMD_INPUT_REPORT" >> "$CALLS"
""")
        self.paths = {
            "/usr/bin/cachyos-boot-check": shlex.quote(str(self.checker)),
            "/usr/local/lib/boot-integrity-test/mkinitcpio": shlex.quote(str(generator)),
        }
        self.env = {
            "PATH": os.defpath,
            "CALLS": str(self.calls),
            "CHECKER_STATUS": "0",
            "REPORT": str(self.directory / "report"),
            "MKINITCPIO_SYSTEMD_INPUT_REPORT": "/inherited",
            "HOOK_CALLER": "limine-mkinitcpio-install",
        }

    def write_script(self, name, source):
        path = self.directory / name
        path.write_text(source)
        path.chmod(0o755)
        return path

    def adapter(self, source, name):
        text = (self.support / source).read_text()
        for guest_path, fixture_path in self.paths.items():
            text = text.replace(guest_path, fixture_path)
        return self.write_script(name, text)

    def test_pre_hook_turns_checker_startup_failure_into_a_fatal_hook_result(self):
        hook = self.adapter("guest-limine-status-hook", "05-cachyos-boot-prepare")
        result = subprocess.run([hook], env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.calls.read_text(), f"checker deployment-prepare 200 {os.getpid()}\n")
        result = subprocess.run([hook], env=self.env | {"CHECKER_STATUS": "2"},
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 100)
        self.assertIn("Could not establish pending verification", result.stderr)
        self.checker.unlink()
        result = subprocess.run([hook], env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 100)
        self.assertIn("Could not establish pending verification", result.stderr)

    def test_post_hook_preserves_the_installer_outcome(self):
        hook = self.adapter("guest-limine-status-hook", "99-cachyos-boot-complete")
        result = subprocess.run([hook], env=self.env | {"CHECKER_STATUS": "2"},
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Verification did not complete", result.stderr)
        self.assertEqual(self.calls.read_text(), f"checker deployment-complete 200 {os.getpid()}\n")
        self.calls.unlink()
        result = subprocess.run([hook], env=self.env | {"HOOK_CALLER": "limine-mkinitcpio-remove"},
                                capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_generator_uses_only_a_report_approved_for_this_invocation(self):
        wrapper = self.adapter("guest-mkinitcpio-with-report", "mkinitcpio")
        regular = ["--kernel", "release", "--no-cmdline", "--generate", "/tmp/installer/initramfs"]
        fallback = regular[:-1] + [regular[-1] + "-fallback", "-S", "autodetect"]
        for args, overrides, register, report in (
            (regular, {}, True, self.env["REPORT"]),
            (regular, {"BOOT_TEST_SKIP_SYSTEMD_REPORT": "1"}, True, ""),
            (regular, {"HOOK_CALLER": "manual"}, False, ""),
            (fallback, {"CHECKER_STATUS": "2"}, True, ""),
        ):
            with self.subTest(args=args, overrides=overrides):
                result = subprocess.run([wrapper, *args], env=self.env | overrides,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = []
                if register:
                    expected.append(f"checker deployment-report 200 {os.getpid()} release {args[4]}")
                expected += ["generator " + " ".join(args), "report " + report]
                self.assertEqual(self.calls.read_text().splitlines(), expected)
                self.calls.unlink()

    def test_generator_failure_fixture_runs_only_after_report_registration(self):
        wrapper = self.adapter("guest-mkinitcpio-with-report", "mkinitcpio")
        args = ["--kernel", "release", "--no-cmdline", "--generate", "/tmp/installer/initramfs"]
        result = subprocess.run([wrapper, *args], env=self.env | {"BOOT_TEST_FAIL_MKINITCPIO": "1"},
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 42)
        self.assertIn("injected generator failure after report registration", result.stderr)
        self.assertEqual(self.calls.read_text(),
                         f"checker deployment-report 200 {os.getpid()} release {args[4]}\n")
