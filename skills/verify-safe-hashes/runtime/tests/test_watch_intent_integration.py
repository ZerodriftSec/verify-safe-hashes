#!/usr/bin/env python3
"""Executable-interface tests for watch-intent."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "watch_intent.py"
FIXTURES = ROOT / "tests" / "fixtures"


class WatchIntentIntegrationTests(unittest.TestCase):
    def run_capture(self, fixture):
        with tempfile.TemporaryDirectory() as directory:
            capture_dir = Path(directory)
            process = subprocess.Popen(
                [
                    sys.executable,
                    str(CLI),
                    "--expected",
                    str(FIXTURES / "expected-intent.json"),
                    "--capture-dir",
                    str(capture_dir),
                    "--wait-seconds",
                    "2",
                    "--format",
                    "json",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert process.stderr is not None
            ready = process.stderr.readline()
            self.assertIn("Waiting read-only", ready)
            destination = capture_dir / (
                "safe-signing-request-2026-08-10T00-00-00.000Z-12345678-1234-4234-8234-123456789abc.json"
            )
            shutil.copyfile(FIXTURES / fixture, destination)
            stdout, stderr = process.communicate(timeout=5)
            return process.returncode, json.loads(stdout), ready + stderr, destination.exists()

    def test_match_exit_zero(self):
        returncode, payload, stderr, preserved = self.run_capture(
            "actual-rpc-request.json"
        )
        self.assertEqual(returncode, 0, stderr)
        self.assertEqual(payload["verdict"], "MATCH")
        self.assertFalse(payload["signing_authorized"])
        self.assertTrue(preserved)

    def test_mismatch_exit_one(self):
        returncode, payload, _stderr, _preserved = self.run_capture(
            "actual-mismatch.json"
        )
        self.assertEqual(returncode, 1)
        self.assertEqual(payload["verdict"], "MISMATCH")
        self.assertEqual(payload["differences"][0]["field"], "transaction.to")


if __name__ == "__main__":
    unittest.main()
