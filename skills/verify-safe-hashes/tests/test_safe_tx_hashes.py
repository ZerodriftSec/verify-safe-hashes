#!/usr/bin/env python3
"""Resource-boundary tests for the agent-facing Safe wrapper."""

import argparse
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "safe_tx_hashes.py"
SPEC = importlib.util.spec_from_file_location("safe_tx_hashes_wrapper", MODULE_PATH)
subject = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(subject)


class MessageBoundaryTests(unittest.TestCase):
    def args_for(self, path):
        return argparse.Namespace(
            operation="message",
            network="ethereum",
            address="0x" + ("11" * 20),
            file=path,
            nested_safe_address=None,
        )

    def test_message_at_size_limit_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            message = Path(directory) / "message.txt"
            message.write_bytes(b"a" * subject.MAX_MESSAGE_BYTES)
            command, rpc_url = subject.build_command(
                self.args_for(message), "/usr/local/bin/safe-tx-hashes"
            )
        self.assertEqual(command[-2:], ["--message", str(message.resolve())])
        self.assertIsNone(rpc_url)

    def test_message_over_size_limit_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            message = Path(directory) / "message.txt"
            message.write_bytes(b"a" * (subject.MAX_MESSAGE_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "message file exceeds"):
                subject.build_command(
                    self.args_for(message), "/usr/local/bin/safe-tx-hashes"
                )

    def test_cli_rejects_oversized_message_before_starting_child(self):
        with tempfile.TemporaryDirectory() as directory:
            message = Path(directory) / "message.txt"
            message.write_bytes(b"a" * (subject.MAX_MESSAGE_BYTES + 1))
            argv = [
                str(MODULE_PATH),
                "message",
                "--network",
                "ethereum",
                "--address",
                "0x" + ("11" * 20),
                "--file",
                str(message),
            ]
            output = io.StringIO()
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(subject, "locate_binary", return_value="/fake/core"),
                mock.patch.object(subject, "run_bounded") as run_bounded,
                contextlib.redirect_stdout(output),
            ):
                exit_code = subject.main()

        payload = json.loads(output.getvalue())
        self.assertEqual(exit_code, 2)
        self.assertEqual(payload["exit_code"], 2)
        self.assertEqual(payload["error_code"], "MESSAGE_TOO_LARGE")
        run_bounded.assert_not_called()


class WatchIntentTests(unittest.TestCase):
    def test_build_command_uses_json_and_explicit_capture_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = root / "approved.json"
            expected.write_text("{}\n", encoding="utf-8")
            capture_dir = root / "captures"
            args = argparse.Namespace(
                operation="watch-intent",
                expected=expected,
                capture_dir=capture_dir,
                wait_seconds=30,
                timeout=60,
            )
            command, rpc_url = subject.build_command(args, "/fake/core")

        self.assertEqual(
            command,
            [
                "/fake/core",
                "watch-intent",
                "--expected",
                str(expected.resolve()),
                "--wait-seconds",
                "30",
                "--format",
                "json",
                "--capture-dir",
                str(capture_dir),
            ],
        )
        self.assertIsNone(rpc_url)

    def test_wait_must_finish_before_wrapper_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            expected = Path(directory) / "approved.json"
            expected.write_text("{}\n", encoding="utf-8")
            args = argparse.Namespace(
                operation="watch-intent",
                expected=expected,
                capture_dir=None,
                wait_seconds=60,
                timeout=60,
            )
            with self.assertRaisesRegex(ValueError, "greater than"):
                subject.build_command(args, "/fake/core")

    def test_cli_preserves_fail_closed_watch_result(self):
        upstream = {
            "ok": False,
            "operation": "watch-intent",
            "verdict": "MISMATCH",
            "verified": False,
            "signing_authorized": False,
            "exit_code": 1,
            "differences": [{"field": "transaction.to"}],
        }
        argv = [
            str(MODULE_PATH),
            "--timeout",
            "120",
            "watch-intent",
            "--expected",
            "/tmp/approved.json",
            "--wait-seconds",
            "90",
        ]
        output = io.StringIO()
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(subject, "locate_binary", return_value="/fake/core"),
            mock.patch.object(
                subject,
                "build_command",
                return_value=(["/fake/core", "watch-intent"], None),
            ),
            mock.patch.object(
                subject,
                "run_bounded",
                return_value=subprocess.CompletedProcess(
                    ["/fake/core", "watch-intent"],
                    1,
                    stdout=json.dumps(upstream),
                    stderr="",
                ),
            ),
            contextlib.redirect_stdout(output),
        ):
            exit_code = subject.main()

        payload = json.loads(output.getvalue())
        self.assertEqual(exit_code, 1)
        self.assertEqual(payload["verdict"], "MISMATCH")
        self.assertFalse(payload["signing_authorized"])
        self.assertEqual(payload["wrapper_exit_code"], 1)


class ChildOutputBoundaryTests(unittest.TestCase):
    def assert_process_exited(self, process_id):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                os.kill(process_id, 0)
            except ProcessLookupError:
                return
            time.sleep(0.02)
        try:
            os.kill(process_id, 9)
        except ProcessLookupError:
            pass
        self.fail(f"descendant process {process_id} survived cleanup")

    def descendant_command(self, pid_file, ready_file, *, overflow=False):
        child_code = (
            "import os,signal,sys,time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "leader_pid=int(sys.argv[1]); "
            "open(sys.argv[2], 'w').write(str(os.getpid())); "
            "\nwhile os.getppid() == leader_pid: time.sleep(0.01)\n"
            "open(sys.argv[3], 'w').write('leader-exited'); "
            + (
                "sys.stdout.buffer.write(b'x' * 1100000); sys.stdout.buffer.flush(); "
                if overflow
                else ""
            )
            + "time.sleep(60)"
        )
        leader_code = (
            "import os,subprocess,sys,time; "
            f"subprocess.Popen([sys.executable, '-c', {child_code!r}, str(os.getpid()), {str(pid_file)!r}, {str(ready_file)!r}]); "
            f"deadline=time.monotonic()+5; path={str(pid_file)!r}; "
            "\nwhile not os.path.exists(path) and time.monotonic() < deadline: time.sleep(0.01)\n"
            "os._exit(0)"
        )
        return [sys.executable, "-c", leader_code]

    def test_combined_child_output_over_limit_is_stopped(self):
        command = [
            sys.executable,
            "-c",
            (
                "import sys; "
                "sys.stdout.buffer.write(b'x' * 600000); sys.stdout.buffer.flush(); "
                "sys.stderr.buffer.write(b'y' * 600000); sys.stderr.buffer.flush()"
            ),
        ]
        with self.assertRaises(subject.OutputLimitExceeded) as caught:
            subject.run_bounded(command, timeout_seconds=10)
        self.assertLessEqual(
            len(caught.exception.stdout) + len(caught.exception.stderr),
            subject.MAX_SUBPROCESS_OUTPUT_BYTES,
        )

    def test_child_output_at_limit_is_returned(self):
        command = [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'x' * 1048576)",
        ]
        result = subject.run_bounded(command, timeout_seconds=10)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stdout), subject.MAX_SUBPROCESS_OUTPUT_BYTES)
        self.assertEqual(result.stderr, "")

    def test_timeout_stops_child_and_preserves_bounded_partial_output(self):
        command = [
            sys.executable,
            "-c",
            "import sys,time; sys.stdout.write('partial'); sys.stdout.flush(); time.sleep(10)",
        ]
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            subject.run_bounded(command, timeout_seconds=0.1)
        self.assertEqual(caught.exception.output, b"partial")
        self.assertEqual(caught.exception.stderr, b"")

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_timeout_kills_descendant_after_group_leader_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "descendant.pid"
            ready_file = Path(directory) / "leader-exited"
            with self.assertRaises(subprocess.TimeoutExpired):
                subject.run_bounded(
                    self.descendant_command(pid_file, ready_file), timeout_seconds=0.5
                )
            self.assertEqual(ready_file.read_text(encoding="utf-8"), "leader-exited")
            descendant_pid = int(pid_file.read_text(encoding="utf-8"))
            self.assert_process_exited(descendant_pid)

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_output_limit_kills_descendant_after_group_leader_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "descendant.pid"
            ready_file = Path(directory) / "leader-exited"
            with self.assertRaises(subject.OutputLimitExceeded):
                subject.run_bounded(
                    self.descendant_command(pid_file, ready_file, overflow=True),
                    timeout_seconds=10,
                )
            self.assertEqual(ready_file.read_text(encoding="utf-8"), "leader-exited")
            descendant_pid = int(pid_file.read_text(encoding="utf-8"))
            self.assert_process_exited(descendant_pid)

    def test_cli_reports_output_limit_with_stable_exit_code(self):
        argv = [str(MODULE_PATH), "version"]
        exceeded = subject.OutputLimitExceeded(
            ["/fake/core", "--version"], b"partial", b"too much"
        )
        output = io.StringIO()
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(subject, "locate_binary", return_value="/fake/core"),
            mock.patch.object(subject, "run_bounded", side_effect=exceeded),
            contextlib.redirect_stdout(output),
        ):
            exit_code = subject.main()

        payload = json.loads(output.getvalue())
        self.assertEqual(exit_code, 125)
        self.assertEqual(payload["exit_code"], 125)
        self.assertEqual(payload["error_code"], "OUTPUT_TOO_LARGE")
        self.assertEqual(payload["stdout"], "partial")


if __name__ == "__main__":
    unittest.main()
