#!/usr/bin/env python3
"""Integration tests for the core Safe message input boundary."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "safe_hashes.sh"
MAX_MESSAGE_BYTES = 1024 * 1024
ADDRESS = "0x" + ("11" * 20)


class MessageLimitIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.curl_marker = self.root / "curl-called"
        self._write_stub(
            "curl",
            '#!/bin/sh\n: > "$CURL_MARKER"\nexit 91\n',
        )
        self._write_stub("jq", "#!/bin/sh\ncat\n")
        version_stub = (
            "#!/bin/sh\n"
            'if [ "${1:-}" = "--version" ]; then\n'
            '  echo "tool Version: 1.3.5"\n'
            "  exit 0\n"
            "fi\n"
            'if [ "${1:-}" = "to-check-sum-address" ]; then\n'
            '  echo "$2"\n'
            "  exit 0\n"
            "fi\n"
            "exit 92\n"
        )
        self._write_stub("cast", version_stub)
        self._write_stub("chisel", version_stub)
        self._write_stub("sleep", "#!/bin/sh\nexit 0\n")

    def tearDown(self):
        self.directory.cleanup()

    def _write_stub(self, name, content):
        path = self.bin_dir / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _run(self, message, *extra_args, extra_env=None):
        env = os.environ.copy()
        env["PATH"] = str(self.bin_dir) + os.pathsep + env["PATH"]
        env["TMPDIR"] = str(self.root)
        env["CURL_MARKER"] = str(self.curl_marker)
        if extra_env:
            env.update(extra_env)
        bash = next(
            (
                candidate
                for candidate in (
                    "/opt/homebrew/bin/bash",
                    "/usr/local/bin/bash",
                    shutil.which("bash", path=os.environ.get("PATH")),
                )
                if candidate and Path(candidate).is_file()
            ),
            "/bin/bash",
        )
        return subprocess.run(
            [
                bash,
                str(CLI),
                "--network",
                "ethereum",
                "--address",
                ADDRESS,
                "--message",
                str(message),
                *extra_args,
            ],
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            env=env,
            timeout=10,
        )

    def _observe_snapshot_path(self):
        marker = self.root / "snapshot-path"
        self._write_stub(
            "python3",
            "#!/bin/sh\n"
            'if [ "${2:-}" = "snapshot" ]; then\n'
            '  snapshot=$("$REAL_PYTHON" "$@") || exit $?\n'
            '  printf "%s" "$snapshot" > "$SNAPSHOT_PATH_MARKER"\n'
            '  printf "%s\\n" "$snapshot"\n'
            "  exit 0\n"
            "fi\n"
            'exec "$REAL_PYTHON" "$@"\n',
        )
        return marker

    def test_oversized_message_is_rejected_before_network_io(self):
        message = self.root / "oversized.txt"
        message.write_bytes(b"a" * (MAX_MESSAGE_BYTES + 1))

        result = self._run(message)

        self.assertEqual(result.returncode, 1)
        self.assertIn("exceeds 1048576-byte limit", result.stderr)
        self.assertFalse(self.curl_marker.exists())

    def test_exact_limit_unlinks_snapshot_before_network_and_reaches_processing(self):
        message = self.root / "at-limit.txt"
        message.write_bytes(b"a" * MAX_MESSAGE_BYTES)
        snapshot_marker = self._observe_snapshot_path()
        unlink_marker = self.root / "snapshot-unlinked-before-curl"
        self._write_stub(
            "curl",
            "#!/bin/sh\n"
            'snapshot=$(cat "$SNAPSHOT_PATH_MARKER")\n'
            'if [ ! -e "$snapshot" ] && [ ! -e "$(dirname "$snapshot")" ]; then\n'
            '  : > "$UNLINK_MARKER"\n'
            "fi\n"
            ': > "$CURL_MARKER"\n'
            "exit 91\n",
        )

        result = self._run(
            message,
            extra_env={
                "REAL_PYTHON": sys.executable,
                "SNAPSHOT_PATH_MARKER": str(snapshot_marker),
                "UNLINK_MARKER": str(unlink_marker),
            },
        )

        self.assertNotIn("exceeds 1048576-byte limit", result.stderr)
        self.assertTrue(self.curl_marker.exists())
        self.assertTrue(snapshot_marker.exists())
        snapshot_path = Path(snapshot_marker.read_text(encoding="utf-8"))
        self.assertTrue(unlink_marker.exists())
        self.assertFalse(snapshot_path.exists())
        self.assertFalse(snapshot_path.parent.exists())

    def test_original_mutation_cannot_change_primary_or_nested_hash_input(self):
        message = self.root / "approved.txt"
        message.write_bytes(b"approved\r\nmessage\n\n")
        hash_input_dir = self.root / "hash-inputs"
        hash_input_dir.mkdir()
        hash_count = self.root / "hash-count"

        self._write_stub(
            "curl",
            "#!/bin/sh\n"
            'printf %s "mutated-after-snapshot" > "$MESSAGE_PATH"\n'
            'printf %s \'{"version":"1.3.0"}\'\n',
        )
        self._write_stub("jq", "#!/bin/sh\nprintf '%s\\n' '1.3.0'\n")
        self._write_stub(
            "cast",
            "#!/bin/sh\n"
            'if [ "${1:-}" = "--version" ]; then echo "cast Version: 1.3.5"; exit 0; fi\n'
            'if [ "${1:-}" = "to-check-sum-address" ]; then echo "$2"; exit 0; fi\n'
            'if [ "${1:-}" = "hash-message" ]; then\n'
            '  count=0; [ ! -f "$HASH_COUNT" ] || count=$(cat "$HASH_COUNT")\n'
            '  count=$((count + 1)); printf "%s\\n" "$count" > "$HASH_COUNT"\n'
            '  tee "$HASH_INPUT_DIR/$count" >/dev/null\n'
            '  printf "0x%s\\n" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n'
            "  exit 0\n"
            "fi\n"
            'if [ "${1:-}" = "abi-encode" ] || [ "${1:-}" = "keccak" ]; then\n'
            '  printf "0x%s\\n" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"\n'
            "  exit 0\n"
            "fi\n"
            "exit 92\n",
        )
        self._write_stub(
            "chisel",
            "#!/bin/sh\n"
            'if [ "${1:-}" = "--version" ]; then echo "chisel Version: 1.3.5"; exit 0; fi\n'
            'if [ "${1:-}" = "eval" ]; then\n'
            '  printf "Result Data: 0x%s\\n" "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"\n'
            "  exit 0\n"
            "fi\n"
            "exit 93\n",
        )

        result = self._run(
            message,
            "--nested-safe-address",
            "0x" + ("22" * 20),
            extra_env={
                "MESSAGE_PATH": str(message),
                "HASH_INPUT_DIR": str(hash_input_dir),
                "HASH_COUNT": str(hash_count),
            },
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((hash_input_dir / "1").read_bytes(), b"approved\nmessage")
        self.assertEqual((hash_input_dir / "2").read_bytes(), b"approved\nmessage")
        self.assertEqual(message.read_bytes(), b"mutated-after-snapshot")


if __name__ == "__main__":
    unittest.main()
