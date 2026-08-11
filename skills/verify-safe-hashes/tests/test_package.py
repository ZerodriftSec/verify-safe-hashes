#!/usr/bin/env python3
"""End-to-end checks for the self-contained public skill package."""

import json
from pathlib import Path
import re
import subprocess
import sys
import unittest


SKILL_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = SKILL_ROOT.parents[1]
WRAPPER = SKILL_ROOT / "scripts" / "safe_tx_hashes.py"


class PublicPackageTests(unittest.TestCase):
    def run_wrapper(self, *arguments):
        return subprocess.run(
            [sys.executable, str(WRAPPER), *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_bundled_launcher_reports_pinned_upstream_commit(self):
        result = self.run_wrapper("version")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(
            payload["commit"], "31b664c97f343d12b0a773fe3773d921555f380f"
        )

    def test_documented_examples_match_end_to_end(self):
        result = self.run_wrapper(
            "verify-intent",
            "--expected",
            str(REPOSITORY_ROOT / "examples" / "approved-intent.json"),
            "--actual",
            str(REPOSITORY_ROOT / "examples" / "wallet-typed-data.json"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["verdict"], "MATCH")
        self.assertFalse(payload["signing_authorized"])
        self.assertEqual(payload["wrapper_exit_code"], 0)

    def test_package_contains_no_developer_home_path(self):
        checked_suffixes = {".md", ".py", ".sh", ".yaml", ".json"}
        for path in REPOSITORY_ROOT.rglob("*"):
            if path.is_file() and path.suffix in checked_suffixes:
                content = path.read_text(encoding="utf-8")
                self.assertIsNone(
                    re.search(r"/Users/[A-Za-z0-9._-]+/", content), str(path)
                )


if __name__ == "__main__":
    unittest.main()
