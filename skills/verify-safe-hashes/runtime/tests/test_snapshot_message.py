#!/usr/bin/env python3
"""Unit tests for race-resistant Safe message snapshotting."""

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "snapshot_message.py"
MAX_MESSAGE_BYTES = 1024 * 1024


class SnapshotMessageTests(unittest.TestCase):
    def run_snapshot(self, source, *, env=None, timeout=3):
        return subprocess.run(
            [
                sys.executable,
                str(HELPER),
                "snapshot",
                str(source),
                str(MAX_MESSAGE_BYTES),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )

    def test_exact_limit_uses_private_snapshot_and_ignores_tmpdir(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "message.txt"
            source.write_bytes(b"a" * MAX_MESSAGE_BYTES)
            untrusted_tmpdir = root / "attacker-controlled"
            untrusted_tmpdir.mkdir(mode=0o777)
            env = os.environ.copy()
            env["TMPDIR"] = str(untrusted_tmpdir)

            result = self.run_snapshot(source, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            snapshot = Path(result.stdout.strip())
            try:
                self.assertNotEqual(snapshot.parent, untrusted_tmpdir)
                self.assertEqual(snapshot.read_bytes(), source.read_bytes())
                self.assertEqual(stat.S_IMODE(snapshot.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o600)
            finally:
                shutil.rmtree(snapshot.parent, ignore_errors=True)

    def test_oversized_file_is_rejected_without_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "message.txt"
            source.write_bytes(b"a" * (MAX_MESSAGE_BYTES + 1))
            result = self.run_snapshot(source)
        self.assertEqual(result.returncode, 1)
        self.assertIn("exceeds 1048576-byte limit", result.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires FIFO support")
    def test_fifo_is_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "message.fifo"
            os.mkfifo(source)
            result = self.run_snapshot(source, timeout=1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a regular file", result.stderr)

    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.txt"
            target.write_text("safe", encoding="utf-8")
            source = root / "message.txt"
            source.symlink_to(target)
            result = self.run_snapshot(source)
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not safely open", result.stderr)

    @unittest.skipUnless(os.name == "posix", "requires inherited POSIX file descriptors")
    def test_normalized_replay_is_repeatable_from_same_descriptor(self):
        with tempfile.NamedTemporaryFile() as message:
            message.write(b"a\r\n\x00b\n\n")
            message.flush()
            descriptor = os.open(message.name, os.O_RDONLY)
            try:
                command = [
                    sys.executable,
                    str(HELPER),
                    "emit-normalized",
                    str(descriptor),
                    str(MAX_MESSAGE_BYTES),
                ]
                first = subprocess.run(
                    command, check=False, capture_output=True, pass_fds=(descriptor,)
                )
                second = subprocess.run(
                    command, check=False, capture_output=True, pass_fds=(descriptor,)
                )
            finally:
                os.close(descriptor)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, b"a\nb")
        self.assertEqual(second.stdout, first.stdout)


if __name__ == "__main__":
    unittest.main()
