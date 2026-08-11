#!/usr/bin/env python3
"""Static and runtime tests for the dependency-free browser observer."""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "browser-extension"
NODE = shutil.which("node")


class BrowserExtensionTests(unittest.TestCase):
    def test_manifest_has_minimal_scope_and_no_remote_code(self):
        manifest = json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(manifest["permissions"], ["downloads"])
        self.assertEqual(manifest["host_permissions"], ["https://app.safe.global/*"])
        serialized = json.dumps(manifest)
        self.assertNotIn("http://", serialized)
        self.assertNotIn("<all_urls>", serialized)

    @unittest.skipUnless(NODE, "Node.js is required for JavaScript checks")
    def test_javascript_syntax(self):
        for script in ("hook.js", "bridge.js", "service_worker.js"):
            result = subprocess.run(
                [NODE, "--check", str(EXTENSION / script)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(NODE, "Node.js is required for JavaScript checks")
    def test_hook_and_download_runtime(self):
        result = subprocess.run(
            [NODE, str(ROOT / "tests" / "extension_runtime_test.js")],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
