from contextlib import nullcontext
import errno
from functools import partial
from hashlib import blake2b
from io import BytesIO, StringIO
from itertools import product
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from validator import check as live_check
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
        workspace = [self.enterContext(TemporaryDirectory()), 1, 2]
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
        with patch.dict(builds.__globals__, {"report_workspace": lambda _: workspace}):
            with self.assertRaisesRegex(UnknownArtifacts, "No mkinitcpio builds"):
                builds(prepared | {"reported_releases": []}, actual)
            with self.assertRaisesRegex(UnknownArtifacts, "unknown kernel release"):
                builds(prepared | {"reported_releases": ["unknown"]}, actual)

    def test_invalid_report_registration_invalidates_the_preparation(self):
        register = self.helper["register_build_report"]
        installer = [100, 200, 200, 3, 4]
        with TemporaryDirectory() as scratch:
            directory = Path(scratch)
            (directory / "stale.systemd-inputs").symlink_to(directory / "missing")
            workspace = [scratch, 1, 2]
            for release, output, workspace_error in (
                ("lts", "initramfs-fallback", None),
                ("previous", "initramfs", None),
                ("stale", "initramfs", None),
                ("lts", "initramfs", UnknownArtifacts("Unsafe directory")),
                ("lts", "initramfs", FileNotFoundError("Directory disappeared")),
            ):
                with self.subTest(release=release, output=output, error=workspace_error):
                    prepared = {"installer": installer, "build_inputs": {}, "source": "manual",
                                "generation": "generation", "report_workspace": workspace,
                                "reported_releases": ["previous"]}
                    write = Mock()
                    with (patch.dict(register.__globals__, {
                        "read_record": lambda _: (prepared, b""),
                        "installer_identity": lambda *_: installer,
                        "require_pending": Mock(),
                        "report_workspace": Mock(return_value=workspace, side_effect=workspace_error),
                        "write_record": write,
                    }), self.assertRaises(type(workspace_error) if workspace_error else UnknownArtifacts)):
                        register(200, 100, release, str(directory / output))
                    self.assertIsNone(prepared["build_inputs"])
                    write.assert_called_once_with(register.__globals__["PREPARED"], prepared)

    def test_regular_registration_binds_each_release_to_one_workspace(self):
        register = self.helper["register_build_report"]
        with TemporaryDirectory() as scratch:
            workspace = [scratch, 1, 2]
            check_pending = Mock()
            write = Mock()
            installer = [100, 200, 200, 3, 4]
            prepared = {"installer": installer, "build_inputs": {}, "source": "manual",
                        "generation": "generation", "report_workspace": None,
                        "reported_releases": []}
            with (patch.dict(register.__globals__, {
                "read_record": lambda _: (prepared, b""),
                "installer_identity": lambda *_: installer,
                "require_pending": check_pending,
                "report_workspace": lambda _: workspace,
                "write_record": write,
            }), patch("sys.stdout", new_callable=StringIO) as output):
                register(200, 100, "lts", f"{scratch}/initramfs")
                register(200, 100, "standard", f"{scratch}/initramfs")
            self.assertEqual(prepared["report_workspace"], workspace)
            self.assertEqual(prepared["reported_releases"], ["lts", "standard"])
            self.assertEqual(output.getvalue().splitlines(),
                             [f"{scratch}/lts.systemd-inputs", f"{scratch}/standard.systemd-inputs"])
            check_pending.assert_called_with("manual", "generation")
            self.assertEqual(write.call_count, 2)

    def test_report_workspace_requires_a_private_limine_directory(self):
        report_workspace = self.helper["report_workspace"]
        directory = Path("/tmp") / f"limine-mkinitcpio.{uuid4().hex}"
        directory.mkdir(mode=0o700)
        self.addCleanup(directory.rmdir)
        link = Path("/tmp") / f"limine-mkinitcpio.{uuid4().hex}"
        link.symlink_to(directory, target_is_directory=True)
        self.addCleanup(link.unlink)
        with patch.object(Path, "lstat", _root_lstat):
            info = directory.stat()
            self.assertEqual(report_workspace(directory), [str(directory), info.st_dev, info.st_ino])
            with self.assertRaisesRegex(UnknownArtifacts, "not private"):
                report_workspace(link)
            directory.chmod(0o755)
            with self.assertRaisesRegex(UnknownArtifacts, "not private"):
                report_workspace(directory)
        with self.assertRaisesRegex(UnknownArtifacts, "Unexpected Limine report workspace"):
            report_workspace(directory / "other")

    def test_installer_identity_requires_an_ancestor_even_with_the_same_lock_inode(self):
        identify = self.helper["installer_identity"]
        parent, installer, sibling, fd = 301, 300, 302, 200
        processes = {str(parent): (installer, 22), str(installer): (1, 11), str(sibling): (installer, 33)}
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / "boot-partition.lock"
            path.touch()
            lock = path.stat()
        with (patch.dict(identify.__globals__, {
            "check_inherited_boot_lock": Mock(return_value=lock),
            "_parent_and_start": lambda path: processes[path.name],
        }), patch("os.getppid", return_value=parent), patch.object(Path, "stat", return_value=lock)):
            self.assertEqual(identify(fd, installer), [installer, 11, fd, lock.st_dev, lock.st_ino])
            self.assertEqual(identify(fd), [parent, 22, fd, lock.st_dev, lock.st_ino])
            with self.assertRaisesRegex(UnknownArtifacts, "not an ancestor"):
                identify(fd, sibling)

    def test_prepare_stops_only_when_it_cannot_establish_pending(self):
        main = self.helper["main"]
        attempt = Mock()
        attempt.mark_pending.return_value = "generation"
        attempt.record_preparation.side_effect = UnknownArtifacts("Unsupported hook")
        with (TemporaryDirectory() as scratch, patch.dict(main.__globals__, {
            "POST_HOOK_STATUS": True,
            "require_guest": Mock(),
            "DB_LOCK": Path(scratch) / "db.lck",
            "installer_identity": Mock(return_value="installer"),
            "mark_pending": attempt.mark_pending,
            "record_preparation": attempt.record_preparation,
        }), patch("sys.stderr", new_callable=StringIO) as errors):
            self.assertEqual(main(["deployment-prepare", "200", "100"]), 0)
            self.assertIn("Image builds can continue", errors.getvalue())
            self.assertEqual([name for name, _, _ in attempt.mock_calls],
                             ["mark_pending", "record_preparation"])
            attempt.reset_mock()
            errors.truncate(0)
            errors.seek(0)
            attempt.mark_pending.side_effect = OSError("first write failed")
            self.assertEqual(main(["deployment-prepare", "200", "100"]), 2)
            attempt.record_preparation.assert_not_called()
            self.assertNotIn("Image builds can continue", errors.getvalue())
            attempt.reset_mock()
            self.assertEqual(main(["deployment-prepare", "200"]), 2)
            self.assertEqual(main(["deployment-prepare", "200", "not-a-pid"]), 2)
            attempt.mark_pending.assert_not_called()

    def test_unknown_alpm_generation_can_build_only_after_writing_a_fresh_pending_pair(self):
        main = self.helper["main"]
        with TemporaryDirectory() as scratch:
            lock = Path(scratch) / "db.lck"
            lock.touch()
            pending, record = Mock(), Mock()
            with (patch.dict(main.__globals__, {
                "POST_HOOK_STATUS": True, "STOCK_REPORTS": False,
                "require_guest": Mock(), "DB_LOCK": lock,
                "installer_identity": Mock(return_value="installer"),
                "mark_pending": pending, "record_preparation": record,
            }), patch("sys.stdout", new_callable=StringIO) as output,
                  patch("sys.stderr", new_callable=StringIO) as errors):
                for bad_lock, bad_ticket, bad_pair in (
                    (None, FileNotFoundError("no ticket"), None),
                    (None, UnknownArtifacts("wrong transaction"), None),
                    (None, None, UnknownArtifacts("pending pair does not match")),
                    (UnknownArtifacts("Could not inspect the pacman database lock."), None, None),
                ):
                    with (self.subTest(lock=bad_lock, ticket=bad_ticket, pending=bad_pair),
                          patch.dict(main.__globals__, {
                        "pacman_lock_present": Mock(return_value=True, side_effect=bad_lock),
                        "active_ticket": Mock(return_value={"generation": "earlier"}, side_effect=bad_ticket),
                        "require_pending": Mock(side_effect=bad_pair),
                    })):
                        pending.reset_mock()
                        self.assertEqual(main(["deployment-prepare", "200", "100"]), 0)
                        pending.assert_called_once_with("alpm")
                        record.assert_not_called()
                        self.assertTrue(output.getvalue().endswith(
                            "VM freshness: marked ALPM deployment pending without confirmed pacman records\n"))
                        self.assertIn("Could not confirm the pacman pending record.", errors.getvalue())
                        if bad_lock:
                            self.assertIn(str(bad_lock), errors.getvalue())
                        self.assertTrue(errors.getvalue().endswith(
                            "Image builds can continue while verification is pending. "
                            "Run limine-mkinitcpio after the package operation finishes or a stale lock is resolved.\n"))
                        pending.side_effect = OSError("pending write failed")
                        self.assertEqual(main(["deployment-prepare", "200", "100"]), 2)
                        record.assert_not_called()
                        pending.side_effect = None
                        pending.reset_mock()
                        with patch.dict(main.__globals__, {"POST_HOOK_STATUS": False}):
                            self.assertEqual(main(["deployment-prepare", "200"]), 2)
                        pending.assert_not_called()

    def test_missing_preparation_record_reports_the_cause(self):
        main = self.helper["main"]
        with (patch.dict(main.__globals__, {
            "POST_HOOK_STATUS": True, "require_guest": Mock(),
            "read_record": Mock(side_effect=FileNotFoundError),
        }), patch("sys.stderr", new_callable=StringIO) as errors):
            self.assertEqual(main(["deployment-report", "200", "100", "lts", "/tmp/image"]), 2)
        self.assertEqual(errors.getvalue(),
                         "Boot check: No verification preparation was recorded for this rebuild.\n")

    def test_completion_requires_success_and_a_drained_removal_queue(self):
        main = self.helper["main"]
        with TemporaryDirectory() as scratch:
            removals = Path(scratch) / "removed_kernels.list"
            require_integration = Mock(side_effect=UnknownArtifacts("Unsupported final hook"))
            write = Mock()
            with (patch.dict(main.__globals__, {
                "POST_HOOK_STATUS": True, "STOCK_REPORTS": True, "SYSTEMD_REPORTS": True,
                "require_guest": Mock(), "REMOVAL_QUEUE": removals,
                "require_pilot_integration": require_integration, "write_completion": write,
            }), patch("sys.stderr", new_callable=StringIO) as errors):
                for status in (None, "failed", "unexpected"):
                    with self.subTest(status=status), patch.dict(os.environ, clear=True):
                        if status is not None:
                            os.environ["KERNEL_INSTALL_STATUS"] = status
                        self.assertEqual(main(["deployment-complete", "200", "100"]), 2)
                        self.assertTrue(errors.getvalue().endswith(
                            "Limine did not report a successful kernel installation.\n"))
                with patch.dict(os.environ, {"KERNEL_INSTALL_STATUS": "success"}):
                    removals.symlink_to(Path(scratch) / "missing")
                    self.assertEqual(main(["deployment-complete", "200", "100"]), 2)
                    self.assertIn("kernel removal cleanup is still queued", errors.getvalue())
                    require_integration.assert_not_called()
                    removals.unlink()
                    with patch.dict(main.__globals__, {"SYSTEMD_REPORTS": False}):
                        self.assertEqual(main(["deployment-complete", "200", "100"]), 2)
                    self.assertIn("requires native mkinitcpio reports", errors.getvalue())
                    require_integration.assert_not_called()
                    self.assertEqual(main(["deployment-complete", "200", "100"]), 2)
                    require_integration.assert_called_once_with()
                    self.assertIn("Unsupported final hook", errors.getvalue())
                write.assert_not_called()

    def test_completion_refuses_unverified_state_and_syncs_before_writing(self):
        main = self.helper["main"]
        inputs = {"configuration": "unchanged"}
        builds = {f"linux-{release}": (release, f"{release}-kernel", f"{release}-image")
                  for release in ("lts", "standard")}
        kernels = [SimpleNamespace(package=package, release=release,
                                   kernel_digest=kernel, initramfs_digest=image)
                   for package, (release, kernel, image) in builds.items()]
        report = Mock(return_value={"report": "verified"})
        receipt = {"receipt": "verified"}
        calls = Mock()

        def run_command(*args):
            if args[0] == "/usr/bin/pacman":
                return "versions"
            return calls.sync(*args)

        scratch = self.enterContext(TemporaryDirectory())
        workspace = [scratch, 1, 2]
        prepared = {"source": "manual", "installer": "installer", "generation": "generation",
                    "build_inputs": inputs, "report_workspace": workspace,
                    "reported_releases": [kernel.release for kernel in kernels]}
        removals = Path(scratch) / "remove-list"
        with (patch.dict(main.__globals__, {
            "POST_HOOK_STATUS": True, "STOCK_REPORTS": True, "SYSTEMD_REPORTS": True, "REUSE": True,
            "REMOVAL_QUEUE": removals, "require_guest": Mock(),
            "require_pending": Mock(), "require_pilot_integration": Mock(),
            "read_record": lambda _: (prepared.copy(), b""), "installer_identity": lambda *_: "installer",
            "inspect_deployment": lambda *_, **__: nullcontext((None, kernels, None, calls.recheck)),
            "report_workspace": lambda _: workspace,
            "command": run_command, "build_inputs": lambda *_: inputs,
            "systemd_build_evidence": report, "snapshot": Mock(return_value=receipt),
            "kernel_evidence": Mock(return_value={}), "reused_kernels": Mock(return_value=()),
            "write_completion": calls.write_completion,
        }), patch.dict(os.environ, {"KERNEL_INSTALL_STATUS": "success"}),
              patch("sys.stdout", new_callable=StringIO), patch("sys.stderr", new_callable=StringIO) as errors):
            removals.touch()
            def fail_queue_lookup(lookup, path, *args, **kwargs):
                if Path(path) == removals:
                    raise OSError(errno.EIO, "Could not inspect removal queue")
                return lookup(path, *args, **kwargs)

            with (patch("os.lstat", side_effect=partial(fail_queue_lookup, os.lstat)),
                  patch("os.stat", side_effect=partial(fail_queue_lookup, os.stat))):
                self.assertEqual(main(["deployment-complete", "200", "100"]), 2)
            self.assertIn("Could not check whether Limine has queued kernel removals.", errors.getvalue())
            calls.sync.assert_not_called()
            calls.write_completion.assert_not_called()
            removals.unlink()
            fallback = Path(scratch) / "initramfs-fallback"
            failed_write = Mock(side_effect=OSError("could not invalidate preparation"))
            with patch.dict(main.__globals__, {"write_record": failed_write}):
                self.assertEqual(main(["deployment-report", "200", "100", "lts", str(fallback)]), 2)
            failed_write.assert_called_once()
            self.assertIsNone(failed_write.call_args.args[1]["build_inputs"])
            for make_fallback in (fallback.touch, lambda: fallback.symlink_to(Path(scratch) / "missing")):
                make_fallback()
                self.assertEqual(main(["deployment-complete", "200", "100"]), 2)
                self.assertTrue(errors.getvalue().endswith("The installer generated a fallback initramfs.\n"))
                calls.write_completion.assert_not_called()
                calls.sync.assert_not_called()
                report.assert_not_called()
                fallback.unlink()
            calls.sync.side_effect = subprocess.CalledProcessError(1, "sync")
            self.assertEqual(main(["deployment-complete", "200", "100"]), 2)
            calls.write_completion.assert_not_called()
            calls.reset_mock()
            calls.sync.side_effect = None
            self.assertEqual(main(["deployment-complete", "200", "100"]), 0)
        report.assert_called_with(Path(scratch), builds, builds, None)
        self.assertEqual([name for name, _, _ in calls.mock_calls], ["sync", "recheck", "write_completion"])
        calls.sync.assert_called_once_with("/usr/bin/sync", "-f", "/boot")
        calls.write_completion.assert_called_once_with(receipt, "generation")

    def test_pacman_starting_during_report_replay_defers_both_acceptance_paths(self):
        main = self.helper["main"]
        root = Path(self.enterContext(TemporaryDirectory()))
        db = root / "pacman"
        local_db = db / "local"
        local_db.mkdir(parents=True)
        db_lock = db / "db.lck"
        installed_package = local_db / "updated-1.0-1"
        boot_lock = root / "boot-partition.lock"
        topology = SimpleNamespace(config=root / "limine.conf", config_blake2b="digest")
        kernel = SimpleNamespace(package="linux-cachyos-lts", release="lts",
                                 kernel_digest="kernel", initramfs_digest="initramfs")
        reports = {kernel.package: {"report": "matches"}}
        images = {kernel.package: (kernel.release, kernel.kernel_digest, kernel.initramfs_digest)}
        generation = "a" * 32
        inputs = {"configuration": "unchanged"}
        prepared = {"source": "manual", "generation": generation, "installer": "installer",
                    "build_inputs": inputs}
        evidence = {"source": "manual", "systemd_reports": reports}
        receipt = evidence | {"schema": 1, "generation": generation, "state": "complete"}
        data = self.helper["encode"](receipt)
        esp = root / "esp-record"
        records = {self.helper["PREPARED"]: (prepared, b""), self.helper["ROOT_RECORD"]: (receipt, data),
                   esp: (self.helper["sidecar"](data, generation), b"")}
        write = Mock()
        package_activity = Mock()

        def finish_pacman():
            before = local_db.stat()
            db_lock.touch()
            installed_package.mkdir(exist_ok=True)
            # Ensure the change is visible even on a filesystem with coarse timestamps.
            os.utime(local_db, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
            db_lock.unlink()

        def replay(*_):
            package_activity()
            return reports

        with boot_lock.open("wb") as inherited:
            identity = os.fstat(inherited.fileno())
            original_fstat = os.fstat

            def root_boot_lock(fd):
                info = original_fstat(fd)
                if os.path.samestat(info, identity):
                    return SimpleNamespace(st_uid=0, st_mode=info.st_mode,
                                           st_dev=info.st_dev, st_ino=info.st_ino)
                return info

            with (patch("os.geteuid", return_value=0), patch("os.fstat", side_effect=root_boot_lock),
                  patch.object(live_check, "BOOT_PARTITION_LOCK", boot_lock),
                  patch.object(live_check, "run", return_value=subprocess.CompletedProcess([], 0, str(db))),
                  patch.object(live_check, "check_inherited_boot_lock"),
                  patch.object(live_check, "check_artifacts", return_value=[kernel]),
                  patch.object(live_check, "digest", return_value=topology.config_blake2b),
                  patch("validator.topology.discover_topology", return_value=topology),
                  patch.dict(os.environ, {"KERNEL_INSTALL_STATUS": "success"}),
                  patch.dict(main.__globals__, {
                      "POST_HOOK_STATUS": True, "STOCK_REPORTS": True, "SYSTEMD_REPORTS": True, "REUSE": True,
                      "REMOVAL_QUEUE": root / "remove-list", "require_guest": Mock(),
                      "require_pilot_integration": Mock(), "require_pending": Mock(),
                      "read_record": records.__getitem__, "esp_record": lambda: esp,
                      "installer_identity": Mock(return_value="installer"),
                      "post_hook_builds": Mock(return_value=(root, images)),
                      "command": Mock(return_value="versions"), "build_inputs": Mock(return_value=inputs),
                      "systemd_build_evidence": replay, "check_systemd_report": replay,
                      "snapshot": Mock(return_value=evidence), "kernel_evidence": Mock(return_value={}),
                      "reused_kernels": Mock(return_value=()), "write_completion": write,
                  })):
                commands = (["--protocol=1"], ["deployment-complete", str(inherited.fileno()), "100"])
                scenarios = (("lock remains", db_lock.touch), ("transaction finished", finish_pacman))
                for args, (scenario, activity) in product(commands, scenarios):
                    with self.subTest(command=args[0], pacman=scenario):
                        write.reset_mock()
                        package_activity.side_effect = activity
                        try:
                            with (patch("sys.stdout", new_callable=StringIO) as output,
                                  patch("sys.stderr", new_callable=StringIO) as errors):
                                self.assertEqual(main(args), 2)
                            self.assertIn("Boot or package state changed during verification.", errors.getvalue())
                            if args == ["--protocol=1"]:
                                self.assertEqual(output.getvalue().strip(), "cachyos-boot-check-v1:unknown")
                            write.assert_not_called()
                        finally:
                            package_activity.side_effect = None
                            db_lock.unlink(missing_ok=True)
                            if installed_package.exists():
                                installed_package.rmdir()
                        with patch("sys.stdout", new_callable=StringIO) as output:
                            self.assertEqual(main(args), 0)
                        if args == ["--protocol=1"]:
                            self.assertEqual(output.getvalue().strip(), "cachyos-boot-check-v1:valid")
                        else:
                            write.assert_called_once_with(evidence, generation)

    def test_active_hook_check_rejects_changes_between_prepare_and_complete(self):
        check = self.helper["require_pilot_integration"]
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            integration = root / "stock-integration"
            integration.mkdir()
            marker = root / "05-pending.hook"
            pre_hook = root / "pre.d/05-prepare"
            post_hook = root / "post.d/99-complete"
            for hook in (pre_hook, post_hook):
                hook.parent.mkdir(mode=0o755)
            for path in (marker, pre_hook, post_hook):
                path.write_text("fixture\n")
                path.chmod(0o755)
                (integration / path.name).write_bytes(path.read_bytes())
            known = post_hook.parent / "89-known"
            target = root / "known-hook"
            target.write_text("known hook\n")
            target.chmod(0o755)
            known.symlink_to(target)

            def checksum(path, _):
                return blake2b(path.read_bytes()).hexdigest()

            profile = {"programs": {}, "allowed_boot_hooks": {str(known): [str(target), checksum(target, None)]}}
            with (patch.dict(check.__globals__, {
                "POST_HOOK_STATUS": True, "STOCK_REPORTS": True,
                "PILOT_HOOK": marker, "LIMINE_STATUS_HOOKS": (pre_hook, post_hook),
                "module_dir": root, "read_record": lambda _: (profile, b""), "digest": checksum,
            }), patch.object(Path, "lstat", _root_lstat)):
                for name, mode in (("browse.disabled", 0o755), (".hidden", 0o755), ("plain", 0o644)):
                    inactive = post_hook.parent / name
                    inactive.touch(mode=mode)
                (post_hook.parent / "92-dangling").symlink_to(root / "removed-hook")
                check()
                unfamiliar = post_hook.parent / "91-new"
                unfamiliar.touch(mode=0o755)
                with self.assertRaisesRegex(UnknownArtifacts, "does not support boot hook"):
                    check()

                def fail_hook_lookup(lookup, path, *args, **kwargs):
                    if Path(path) == unfamiliar:
                        raise OSError(errno.EIO, "Could not stat hook")
                    return lookup(path, *args, **kwargs)

                with (patch("os.stat", side_effect=partial(fail_hook_lookup, os.stat)),
                      patch("os.lstat", side_effect=partial(fail_hook_lookup, os.lstat)),
                      self.assertRaisesRegex(UnknownArtifacts, "Could not classify Limine boot hook")):
                    check()
                unfamiliar.unlink()
                with (patch("os.access", return_value=False),
                      self.assertRaisesRegex(UnknownArtifacts, "required Limine hook is disabled")):
                    check()
                post_hook.chmod(0o644)
                with self.assertRaisesRegex(UnknownArtifacts, "required Limine hook is disabled"):
                    check()
                post_hook.chmod(0o755)
                post_hook.parent.chmod(0o775)
                with self.assertRaisesRegex(UnknownArtifacts, "hook directory is not protected"):
                    check()
                post_hook.parent.chmod(0o755)
                target.write_text("changed hook\n")
                with self.assertRaisesRegex(UnknownArtifacts, "stock profile program has changed"):
                    check()
                known.unlink()
                known.symlink_to(pre_hook)
                with self.assertRaisesRegex(UnknownArtifacts, "does not support boot hook"):
                    check()


def _root_lstat(path):
    info = os.lstat(path)
    return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino)
