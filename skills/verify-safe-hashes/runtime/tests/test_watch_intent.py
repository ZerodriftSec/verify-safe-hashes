#!/usr/bin/env python3
"""Unit tests for the read-only Safe signing capture watcher."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("watch_intent", ROOT / "watch_intent.py")
subject = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(subject)
FIXTURES = ROOT / "tests" / "fixtures"


def capture_name(index=1):
    return "safe-signing-request-2026-08-10T00-00-00.000Z-%08x-0000-4000-8000-000000000000.json" % index


class WatchIntentTests(unittest.TestCase):
    def write_later(self, directory, source, name, delay=0.05):
        def writer():
            time.sleep(delay)
            shutil.copyfile(source, Path(directory) / name)

        thread = threading.Thread(target=writer)
        thread.start()
        return thread

    def test_exact_capture_matches_and_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)
            name = capture_name()
            thread = self.write_later(
                capture_dir, FIXTURES / "actual-rpc-request.json", name
            )
            payload = subject.verify_next_capture(
                FIXTURES / "expected-intent.json",
                capture_dir,
                1,
                poll_interval=0.01,
                settle_seconds=0.01,
            )
            thread.join()
            self.assertEqual(payload["verdict"], "MATCH")
            self.assertFalse(payload["signing_authorized"])
            self.assertTrue(payload["capture"]["preserved"])
            self.assertTrue((capture_dir / name).is_file())

    def test_preexisting_capture_is_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)
            shutil.copyfile(
                FIXTURES / "actual-mismatch.json", capture_dir / capture_name(1)
            )
            thread = self.write_later(
                capture_dir, FIXTURES / "actual-rpc-request.json", capture_name(2)
            )
            document, path, _metadata = subject.wait_for_capture(
                capture_dir, 1, poll_interval=0.01, settle_seconds=0.01
            )
            thread.join()
            self.assertEqual(path.name, capture_name(2))
            self.assertEqual(document["method"], "eth_signTypedData_v4")

    def test_multiple_new_captures_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)

            def writer():
                time.sleep(0.05)
                for index in (1, 2):
                    shutil.copyfile(
                        FIXTURES / "actual-rpc-request.json",
                        capture_dir / capture_name(index),
                    )

            thread = threading.Thread(target=writer)
            thread.start()
            with self.assertRaises(subject.CaptureError) as caught:
                subject.wait_for_capture(
                    capture_dir, 1, poll_interval=0.01, settle_seconds=0.01
                )
            thread.join()
            self.assertEqual(caught.exception.code, "AMBIGUOUS_CAPTURE")

    def test_timeout_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(subject.CaptureError) as caught:
                subject.wait_for_capture(
                    Path(directory), 0.05, poll_interval=0.01, settle_seconds=0.01
                )
            self.assertEqual(caught.exception.code, "CAPTURE_TIMEOUT")

    def test_oversized_capture_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)
            name = capture_name()

            def writer():
                time.sleep(0.05)
                (capture_dir / name).write_bytes(
                    b"x" * (subject.MAX_CAPTURE_BYTES + 1)
                )

            thread = threading.Thread(target=writer)
            thread.start()
            with self.assertRaises(subject.CaptureError) as caught:
                subject.wait_for_capture(
                    capture_dir, 1, poll_interval=0.01, settle_seconds=0.01
                )
            thread.join()
            self.assertEqual(caught.exception.code, "CAPTURE_TOO_LARGE")

    def test_group_or_world_writable_capture_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o777)
            try:
                with self.assertRaises(subject.CaptureError) as caught:
                    subject.open_capture_directory(Path(directory))
                self.assertEqual(
                    caught.exception.code, "UNSAFE_CAPTURE_DIRECTORY"
                )
            finally:
                os.chmod(directory, 0o700)

    def test_group_or_world_writable_capture_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)
            name = capture_name()
            shutil.copyfile(FIXTURES / "actual-rpc-request.json", capture_dir / name)
            os.chmod(capture_dir / name, 0o666)
            directory_fd = subject.open_capture_directory(capture_dir)
            try:
                with self.assertRaises(subject.CaptureError) as caught:
                    subject.read_capture(directory_fd, name)
                self.assertEqual(caught.exception.code, "UNSAFE_CAPTURE_FILE")
            finally:
                os.close(directory_fd)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "requires O_NOFOLLOW")
    def test_symlink_capture_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)
            target = capture_dir / "target.json"
            shutil.copyfile(FIXTURES / "actual-rpc-request.json", target)

            def writer():
                time.sleep(0.05)
                os.symlink(target, capture_dir / capture_name())

            thread = threading.Thread(target=writer)
            thread.start()
            with self.assertRaises(subject.CaptureError) as caught:
                subject.wait_for_capture(
                    capture_dir, 1, poll_interval=0.01, settle_seconds=0.01
                )
            thread.join()
            self.assertEqual(caught.exception.code, "UNSAFE_CAPTURE_FILE")

    def test_v3_capture_is_preserved_but_verification_errors(self):
        actual = json.loads(
            (FIXTURES / "actual-rpc-request.json").read_text(encoding="utf-8")
        )
        actual["method"] = "eth_signTypedData_v3"
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)
            source = capture_dir / "source.json"
            source.write_text(json.dumps(actual), encoding="utf-8")
            thread = self.write_later(capture_dir, source, capture_name())
            with self.assertRaises(subject.verify_intent.VerificationInputError):
                subject.verify_next_capture(
                    FIXTURES / "expected-intent.json",
                    capture_dir,
                    1,
                    poll_interval=0.01,
                    settle_seconds=0.01,
                )
            thread.join()


if __name__ == "__main__":
    unittest.main()
