#!/usr/bin/env python3
"""Structured, non-interactive wrapper for safe-tx-hashes-util."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time
from typing import Any


ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
NETWORK_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
HASH_LINE_RE = re.compile(
    r"^\s*([^:\n]{1,120}?(?:hash|separator)):\s*(0x[0-9a-fA-F]{64})\s*$",
    re.IGNORECASE,
)
NETWORK_LINE_RE = re.compile(r"^\s{2}([a-z0-9-]+)\s+\(([0-9]+)\)\s*$")
VERSION_RE = re.compile(r"\b([0-9a-f]{40})\b", re.IGNORECASE)
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 600
MAX_MESSAGE_BYTES = 1024 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 1024 * 1024
DEFAULT_WATCH_SECONDS = 90


class MessageTooLarge(ValueError):
    """Raised before execution when a Safe message exceeds the supported limit."""


class OutputLimitExceeded(subprocess.SubprocessError):
    """Raised after stopping a child whose combined output crossed the limit."""

    def __init__(self, command: list[str], stdout: bytes, stderr: bytes) -> None:
        super().__init__(
            f"child output exceeded {MAX_SUBPROCESS_OUTPUT_BYTES}-byte combined limit"
        )
        self.command = command
        self.stdout = stdout
        self.stderr = stderr


class JsonArgumentParser(argparse.ArgumentParser):
    """Return parse failures as JSON so callers never need to scrape usage text."""

    def error(self, message: str) -> None:
        json.dump({"ok": False, "error": message}, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        raise SystemExit(2)


def address(value: str) -> str:
    if not ADDRESS_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a 20-byte 0x-prefixed address")
    return value


def network(value: str) -> str:
    normalized = value.lower()
    if not NETWORK_RE.fullmatch(normalized):
        raise argparse.ArgumentTypeError("expected a lowercase Safe network identifier")
    return normalized


def nonce(value: str) -> int:
    try:
        parsed = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a non-negative base-10 integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("expected a non-negative base-10 integer")
    return parsed


def timeout(value: str) -> int:
    try:
        parsed = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer timeout") from exc
    if not 1 <= parsed <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"timeout must be between 1 and {MAX_TIMEOUT} seconds")
    return parsed


def wait_seconds(value: str) -> int:
    try:
        parsed = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer wait time") from exc
    if not 1 <= parsed < MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(
            f"wait time must be between 1 and {MAX_TIMEOUT - 1} seconds"
        )
    return parsed


def locate_binary() -> str:
    # Prefer the launcher shipped inside this skill. This keeps an installation
    # self-contained and avoids silently selecting an unrelated PATH entry.
    candidates = [
        Path(__file__).resolve().with_name("safe-tx-hashes"),
        Path.home() / ".local/bin/safe-tx-hashes",
    ]
    discovered = shutil.which("safe-tx-hashes")
    if discovered:
        candidates.append(Path(discovered))

    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    raise FileNotFoundError(
        "safe-tx-hashes was not found; expected the bundled launcher, "
        "~/.local/bin/safe-tx-hashes, or a PATH entry"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        description="Run safe-tx-hashes-util non-interactively and emit JSON."
    )
    parser.add_argument(
        "--timeout",
        type=timeout,
        default=DEFAULT_TIMEOUT,
        help=f"subprocess timeout in seconds (default: {DEFAULT_TIMEOUT}, max: {MAX_TIMEOUT})",
    )
    subparsers = parser.add_subparsers(
        dest="operation", required=True, parser_class=JsonArgumentParser
    )

    subparsers.add_parser("networks", help="list supported networks")
    subparsers.add_parser("version", help="show the installed utility commit")

    transaction = subparsers.add_parser(
        "transaction", help="compute Safe transaction hashes"
    )
    transaction.add_argument("--network", required=True, type=network)
    transaction.add_argument("--address", required=True, type=address)
    transaction.add_argument("--nonce", required=True, type=nonce)
    transaction.add_argument("--nested-safe-address", type=address)
    transaction.add_argument("--nested-safe-nonce", type=nonce)
    transaction.add_argument(
        "--simulate-rpc-url",
        help="explicit RPC URL for latest-block simulation; do not include credentials",
    )

    message = subparsers.add_parser("message", help="compute Safe off-chain message hashes")
    message.add_argument("--network", required=True, type=network)
    message.add_argument("--address", required=True, type=address)
    message.add_argument("--file", required=True, type=Path)
    message.add_argument("--nested-safe-address", type=address)

    verify_intent = subparsers.add_parser(
        "verify-intent",
        help="compare approved Safe intent with wallet EIP-712 data",
    )
    verify_intent.add_argument("--expected", required=True, type=Path)
    verify_intent.add_argument("--actual", required=True, type=Path)

    watch_intent = subparsers.add_parser(
        "watch-intent",
        help="wait read-only for the next browser capture and verify it",
    )
    watch_intent.add_argument("--expected", required=True, type=Path)
    watch_intent.add_argument("--capture-dir", type=Path)
    watch_intent.add_argument(
        "--wait-seconds", type=wait_seconds, default=DEFAULT_WATCH_SECONDS
    )

    return parser


def build_command(args: argparse.Namespace, binary: str) -> tuple[list[str], str | None]:
    if args.operation == "networks":
        return [binary, "--list-networks"], None
    if args.operation == "version":
        return [binary, "--version"], None
    if args.operation == "verify-intent":
        expected_file = args.expected.expanduser().resolve()
        actual_file = args.actual.expanduser().resolve()
        if not expected_file.is_file():
            raise ValueError(
                f"expected intent file does not exist or is not a file: {expected_file}"
            )
        if not actual_file.is_file():
            raise ValueError(
                f"actual typed-data file does not exist or is not a file: {actual_file}"
            )
        return [
            binary,
            "verify-intent",
            "--expected",
            str(expected_file),
            "--actual",
            str(actual_file),
        ], None
    if args.operation == "watch-intent":
        expected_file = args.expected.expanduser().resolve()
        if not expected_file.is_file():
            raise ValueError(
                f"expected intent file does not exist or is not a file: {expected_file}"
            )
        if args.wait_seconds >= args.timeout:
            raise ValueError("--timeout must be greater than --wait-seconds")
        command = [
            binary,
            "watch-intent",
            "--expected",
            str(expected_file),
            "--wait-seconds",
            str(args.wait_seconds),
            "--format",
            "json",
        ]
        if args.capture_dir is not None:
            command.extend(["--capture-dir", str(args.capture_dir.expanduser())])
        return command, None

    command = [
        binary,
        "--network",
        args.network,
        "--address",
        args.address,
    ]

    if args.operation == "transaction":
        if args.nested_safe_nonce is not None and args.nested_safe_address is None:
            raise ValueError("--nested-safe-nonce requires --nested-safe-address")
        command.extend(["--nonce", str(args.nonce)])
        if args.nested_safe_address:
            command.extend(["--nested-safe-address", args.nested_safe_address])
        if args.nested_safe_nonce is not None:
            command.extend(["--nested-safe-nonce", str(args.nested_safe_nonce)])
        if args.simulate_rpc_url:
            command.extend(["--simulate", args.simulate_rpc_url])
        return command, args.simulate_rpc_url

    message_file = args.file.expanduser().resolve()
    if not message_file.is_file():
        raise ValueError(f"message file does not exist or is not a file: {message_file}")
    try:
        message_size = message_file.stat().st_size
    except OSError as exc:
        raise ValueError(f"could not inspect message file: {message_file}: {exc}") from exc
    if message_size > MAX_MESSAGE_BYTES:
        raise MessageTooLarge(
            f"message file exceeds {MAX_MESSAGE_BYTES}-byte limit: {message_file}"
        )
    command.extend(["--message", str(message_file)])
    if args.nested_safe_address:
        command.extend(["--nested-safe-address", args.nested_safe_address])
    return command, None


def redact(text: str, secret: str | None) -> str:
    if secret:
        return text.replace(secret, "<redacted-rpc-url>")
    return text


def decoded(value: str | bytes | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def _stop_process(
    process: subprocess.Popen[bytes], process_group_id: int | None
) -> None:
    if os.name == "posix":
        assert process_group_id is not None
        try:
            os.killpg(process_group_id, signal.SIGTERM)
        except ProcessLookupError:
            pass

        # Give the leader up to one second to terminate. Its exit does not prove
        # the group is empty, so group cleanup below is unconditional.
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass

        # Always attempt SIGKILL for this exact group after the grace period.
        # ProcessLookupError is the only indication that the group is already empty.
        try:
            os.killpg(process_group_id, signal.SIGKILL)
        except ProcessLookupError:
            pass

        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        return

    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run_bounded(command: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    """Run a child with a deadline and a combined stdout/stderr byte limit."""

    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
        bufsize=0,
        start_new_session=os.name == "posix",
    )
    process_group_id = process.pid if os.name == "posix" else None
    assert process.stdout is not None
    assert process.stderr is not None
    streams = {process.stdout: bytearray(), process.stderr: bytearray()}
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    selector.register(process.stderr, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout_seconds

    try:
        while selector.get_map():
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                raise subprocess.TimeoutExpired(command, timeout_seconds)
            events = selector.select(remaining_time)
            if not events:
                raise subprocess.TimeoutExpired(command, timeout_seconds)
            for key, _ in events:
                captured = sum(len(buffer) for buffer in streams.values())
                remaining_bytes = MAX_SUBPROCESS_OUTPUT_BYTES - captured
                chunk = os.read(
                    key.fileobj.fileno(), min(65536, max(1, remaining_bytes + 1))
                )
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                streams[key.fileobj].extend(chunk[:remaining_bytes])
                if len(chunk) > remaining_bytes:
                    raise OutputLimitExceeded(
                        command, bytes(streams[process.stdout]), bytes(streams[process.stderr])
                    )

        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            raise subprocess.TimeoutExpired(command, timeout_seconds)
        process.wait(timeout=remaining_time)
    except OutputLimitExceeded:
        _stop_process(process, process_group_id)
        raise
    except subprocess.TimeoutExpired as exc:
        _stop_process(process, process_group_id)
        raise subprocess.TimeoutExpired(
            command,
            timeout_seconds,
            output=bytes(streams[process.stdout]),
            stderr=bytes(streams[process.stderr]),
        ) from exc
    except BaseException:
        _stop_process(process, process_group_id)
        raise
    finally:
        selector.close()
        for stream in streams:
            if not stream.closed:
                stream.close()

    return subprocess.CompletedProcess(
        command,
        process.returncode,
        stdout=bytes(streams[process.stdout]).decode("utf-8", errors="replace"),
        stderr=bytes(streams[process.stderr]).decode("utf-8", errors="replace"),
    )


def parse_hashes(stdout: str) -> list[dict[str, str]]:
    hashes: list[dict[str, str]] = []
    for line in stdout.splitlines():
        match = HASH_LINE_RE.match(line)
        if match:
            hashes.append({"label": match.group(1).strip(), "value": match.group(2)})
    return hashes


def parse_warnings(stdout: str, stderr: str) -> list[str]:
    warnings: list[str] = []
    for line in (stdout + "\n" + stderr).splitlines():
        if "warning" in line.lower():
            warnings.append(line.strip())
    return warnings


def parse_networks(stdout: str) -> list[dict[str, Any]]:
    networks: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        match = NETWORK_LINE_RE.match(line)
        if match:
            networks.append({"network": match.group(1), "chain_id": int(match.group(2))})
    return networks


def emit(payload: dict[str, Any]) -> None:
    json.dump(payload, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        binary = locate_binary()
        command, rpc_url = build_command(args, binary)
    except (FileNotFoundError, ValueError) as exc:
        payload: dict[str, Any] = {
            "ok": False,
            "operation": args.operation,
            "exit_code": 2,
            "error": str(exc),
        }
        if isinstance(exc, MessageTooLarge):
            payload["error_code"] = "MESSAGE_TOO_LARGE"
        emit(payload)
        return 2

    try:
        result = run_bounded(command, args.timeout)
    except OutputLimitExceeded as exc:
        emit(
            {
                "ok": False,
                "operation": args.operation,
                "exit_code": 125,
                "error_code": "OUTPUT_TOO_LARGE",
                "error": (
                    "safe-tx-hashes output exceeded "
                    f"{MAX_SUBPROCESS_OUTPUT_BYTES}-byte combined limit"
                ),
                "stdout": redact(decoded(exc.stdout), rpc_url),
                "stderr": redact(decoded(exc.stderr), rpc_url),
            }
        )
        return 125
    except subprocess.TimeoutExpired as exc:
        emit(
            {
                "ok": False,
                "operation": args.operation,
                "exit_code": 124,
                "error": f"safe-tx-hashes timed out after {args.timeout} seconds",
                "stdout": redact(decoded(exc.stdout), rpc_url),
                "stderr": redact(decoded(exc.stderr), rpc_url),
            }
        )
        return 124
    except OSError as exc:
        emit({"ok": False, "operation": args.operation, "error": str(exc)})
        return 126

    stdout = redact(result.stdout, rpc_url)
    stderr = redact(result.stderr, rpc_url)
    if args.operation in {"verify-intent", "watch-intent"}:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            emit(
                {
                    "ok": False,
                    "operation": args.operation,
                    "exit_code": 3,
                    "upstream_exit_code": result.returncode,
                    "error": f"{args.operation} returned invalid JSON",
                    "stdout": stdout,
                    "stderr": stderr,
                }
            )
            return 3
        if not isinstance(payload, dict) or payload.get("exit_code") != result.returncode:
            emit(
                {
                    "ok": False,
                    "operation": args.operation,
                    "exit_code": 3,
                    "upstream_exit_code": result.returncode,
                    "error": f"{args.operation} result did not match its process exit code",
                    "stdout": stdout,
                    "stderr": stderr,
                }
            )
            return 3
        payload["wrapper_exit_code"] = result.returncode
        if stderr:
            payload["stderr"] = stderr
        emit(payload)
        return result.returncode

    hashes = parse_hashes(stdout)
    networks = parse_networks(stdout) if args.operation == "networks" else []
    version_match = VERSION_RE.search(stdout) if args.operation == "version" else None
    semantic_error: str | None = None
    if result.returncode == 0:
        if args.operation in {"transaction", "message"} and not hashes:
            semantic_error = "utility returned no hash values; verification did not complete"
        elif args.operation == "networks" and not networks:
            semantic_error = "utility returned no supported networks"
        elif args.operation == "version" and version_match is None:
            semantic_error = "utility returned no parseable commit version"

    wrapper_exit_code = result.returncode or (3 if semantic_error else 0)
    payload: dict[str, Any] = {
        "ok": wrapper_exit_code == 0,
        "operation": args.operation,
        "exit_code": wrapper_exit_code,
        "upstream_exit_code": result.returncode,
        "hashes": hashes,
        "warnings": parse_warnings(stdout, stderr),
        "stdout": stdout,
        "stderr": stderr,
    }

    if args.operation == "networks":
        payload["networks"] = networks
    elif args.operation == "version":
        payload["commit"] = version_match.group(1) if version_match else None
    else:
        payload["network"] = args.network
        payload["address"] = args.address
        if args.operation == "transaction":
            payload["nonce"] = args.nonce
        else:
            payload["message_file"] = str(args.file.expanduser().resolve())

    if semantic_error:
        payload["error"] = semantic_error
    elif not payload["ok"]:
        payload["error"] = "safe-tx-hashes exited unsuccessfully"

    emit(payload)
    return wrapper_exit_code


if __name__ == "__main__":
    raise SystemExit(main())
