from io import BytesIO, StringIO
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, patch

from validator.artifacts import UnknownArtifacts


class GuestRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(__file__).resolve().parents[1]
        path = source / "checker.py"
        if not path.is_file():
            path = source / "tests-support/guest-freshness"
        with patch.object(sys, "path", sys.path.copy()):
            cls.helper = runpy.run_path(str(path))

    def test_regular_target_stream_is_consumed_and_preserved(self):
        target = "usr/lib/modules/release/modules.builtin"
        stream = BytesIO((target + "\n").encode())
        self.assertEqual(self.helper["read_targets"](stream), [target])
        self.assertEqual(stream.read(), b"")

    def test_oversized_target_stream_is_drained_without_retaining_evidence(self):
        stream = BytesIO(b"usr/lib/firmware/example.zst\n" * 8000)
        self.assertIsNone(self.helper["read_targets"](stream))
        self.assertEqual(stream.read(), b"")

    def test_ticket_discards_evidence_that_exceeds_encoded_record_limit(self):
        generation = "a" * 32
        transaction = {"pid": 123}
        raw = BytesIO(b"\x01" * 8000 + b"\n")
        targets = self.helper["read_targets"](raw)
        self.assertIsNotNone(targets)
        ticket = self.helper["deployment_ticket"](generation, transaction, targets, {})
        self.assertEqual(ticket, {"generation": generation, "transaction": transaction})

    def test_pilot_enable_does_not_run_for_another_machine(self):
        main = self.helper["main"]

        def unexpected_activation(*_):
            self.fail("Pilot activation ran.")

        with (patch("os.geteuid", return_value=0),
              patch.object(Path, "read_text", return_value="different-machine"),
              patch.dict(main.__globals__, {"configure_pilot": unexpected_activation}),
              patch("sys.stderr", new_callable=StringIO)):
            self.assertEqual(main(["pilot-enable"]), 2)

    def test_post_hook_evidence_uses_only_builds_registered_for_this_run(self):
        builds = self.helper["post_hook_builds"]
        workspace = ["/tmp/limine-mkinitcpio.Example", 1, 2]
        prepared = {"report_workspace": workspace, "reported_releases": ["lts"]}
        actual = {"linux-cachyos": ("standard", "kernel", "image"),
                  "linux-cachyos-lts": ("lts", "lts-kernel", "lts-image")}
        with patch.dict(builds.__globals__, {"report_workspace": lambda _: workspace}):
            directory, images = builds(prepared, actual)
        self.assertEqual(directory, Path(workspace[0]))
        self.assertEqual(images, {"linux-cachyos-lts": actual["linux-cachyos-lts"]})
        with (patch.dict(builds.__globals__, {"report_workspace": lambda _: workspace[:2] + [3]}),
              self.assertRaisesRegex(UnknownArtifacts, "workspace changed")):
            builds(prepared, actual)

    def test_fallback_or_repeated_build_invalidates_the_preparation(self):
        register = self.helper["register_build_report"]
        workspace = ["/tmp/limine-mkinitcpio.Example", 1, 2]
        installer = [100, 200, 200, 3, 4]
        for output in ("initramfs-fallback", "initramfs"):
            with self.subTest(output=output):
                prepared = {"installer": installer, "build_inputs": {}, "source": "manual",
                            "generation": "generation", "report_workspace": workspace,
                            "reported_releases": ["lts"]}
                write = Mock()
                with (patch.dict(register.__globals__, {
                    "read_record": lambda _: (prepared, b""),
                    "installer_identity": lambda *_: installer,
                    "require_pending": Mock(),
                    "report_workspace": lambda _: workspace,
                    "write_record": write,
                }), self.assertRaises(UnknownArtifacts)):
                    register(200, 100, "lts", f"{workspace[0]}/{output}")
                self.assertIsNone(prepared["build_inputs"])
                write.assert_called_once_with(register.__globals__["PREPARED"], prepared)
