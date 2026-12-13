import errno
from functools import partial
from pathlib import Path
import os
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from validator import check
from validator.artifacts import UnknownArtifacts
from validator.transaction import current_alpm_transaction


class TransactionTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.lock = self.root / "db.lck"
        self.lock.touch()
        self.proc = self.root / "proc"
        self.owner = self.process(2000, 1, "/usr/bin/pacman")
        self.process(3000, 2000, "/usr/bin/bash")
        self.descriptor = self.owner / "fd" / "4"
        self.descriptor.symlink_to(self.lock)

        original_stat = Path.stat

        def root_owned(path, **kwargs):
            info = original_stat(path, **kwargs)
            if path in (self.lock, self.owner):
                fields = list(info)
                fields[4] = 0
                return os.stat_result(fields)
            return info

        mocked_stat = patch.object(Path, "stat", root_owned)
        mocked_stat.start()
        self.addCleanup(mocked_stat.stop)

    def process(self, pid, parent, executable):
        directory = self.proc / str(pid)
        (directory / "fd").mkdir(parents=True)
        (directory / "exe").symlink_to(executable)
        fields = ["S", str(parent), *(["0"] * 17), str(pid * 5)]
        (directory / "stat").write_text(f"{pid} (test proc) {' '.join(fields)}\n")
        return directory

    def test_matches_the_same_ancestor_and_lock_in_pre_and_post(self):
        pre = current_alpm_transaction(self.lock, proc=self.proc, parent=3000)
        self.process(4000, 2000, "/usr/bin/bash")
        post = current_alpm_transaction(self.lock, proc=self.proc, parent=4000)
        self.assertIsNotNone(pre)
        self.assertEqual(pre, post)
        self.assertEqual((pre.pid, pre.start_time), (2000, 10000))

    def test_replaced_lock_path_cannot_match_the_old_open_inode(self):
        old = self.lock.rename(self.root / "old.lock")
        self.descriptor.unlink()
        self.descriptor.symlink_to(old)
        self.lock.touch()
        self.assertIsNone(current_alpm_transaction(self.lock, proc=self.proc, parent=3000))

    def test_caller_without_pacman_ancestor_is_unknown(self):
        self.process(5000, 1, "/usr/bin/bash")
        self.assertIsNone(current_alpm_transaction(self.lock, proc=self.proc, parent=5000))


class PackageLockInspectionTests(unittest.TestCase):
    def test_manual_inspection_requires_confirmed_absence_at_both_boundaries(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        database = root / "pacman"
        db_lock = database / "db.lck"
        (database / "local").mkdir(parents=True)
        boot_lock = root / "boot-partition.lock"
        topology = SimpleNamespace(config=root / "limine.conf", config_blake2b="digest")
        with (boot_lock.open("wb") as inherited,
              patch("os.geteuid", return_value=0),
              patch.object(check, "BOOT_PARTITION_LOCK", boot_lock),
              patch.object(check, "run", return_value=CompletedProcess([], 0, str(database))),
              patch.object(check, "check_inherited_boot_lock"),
              patch.object(check, "check_artifacts", return_value=()),
              patch.object(check, "digest", return_value=topology.config_blake2b),
              patch("validator.topology.discover_topology", return_value=topology)):
            for failed_lookups in ((1,), (2,), (1, 2)):
                calls = 0

                def fail_lock_lookup(lookup, path, *args, **kwargs):
                    nonlocal calls
                    if Path(path) == db_lock:
                        calls += 1
                        if calls in failed_lookups:
                            with db_lock.open("ab"):
                                pass
                            raise OSError(errno.EIO, "Could not look up the existing lock")
                    return lookup(path, *args, **kwargs)

                with self.subTest(lookups=failed_lookups):
                    try:
                        with (patch("os.lstat", side_effect=partial(fail_lock_lookup, os.lstat)),
                              patch("os.stat", side_effect=partial(fail_lock_lookup, os.stat)),
                              self.assertRaisesRegex(UnknownArtifacts, "Could not inspect the pacman database lock")):
                            with check.inspect_deployment(False, inherited_fd=inherited.fileno()):
                                self.fail("Manual verification proceeded with an unknown pacman lock.")
                        self.assertEqual(calls, min(failed_lookups))
                    finally:
                        db_lock.unlink(missing_ok=True)
            with check.inspect_deployment(False, inherited_fd=inherited.fileno()) as inspected:
                self.assertEqual(inspected[:3], (topology, (), None))
                inspected[3]()

    def test_dangling_pacman_lock_is_present(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        lock = root / "db.lck"
        lock.symlink_to(root / "missing")
        self.assertTrue(check.pacman_lock_present(lock))


if __name__ == "__main__":
    unittest.main()
