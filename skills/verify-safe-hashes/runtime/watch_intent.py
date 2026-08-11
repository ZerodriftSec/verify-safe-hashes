#!/usr/bin/env python3
"""Read-only watcher for Safe EIP-712 requests captured by the browser observer."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any, Optional, Tuple

import verify_intent


DEFAULT_CAPTURE_DIR = Path.home() / "Downloads" / "SafeSigningCaptures"
DEFAULT_WAIT_SECONDS = 300
MAX_WAIT_SECONDS = 3600
MAX_CAPTURE_BYTES = 2 * 1024 * 1024
CAPTURE_NAME_RE = re.compile(
    r"^safe-signing-request-[0-9TZ._-]+-[0-9a-f]{8}-[0-9a-f-]{27,36}\.json$"
)


class CaptureError(ValueError):
    """A fail-closed capture error with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        payload = error_payload("INVALID_ARGUMENT", message)
        emit_json(payload)
        raise SystemExit(2)


def bounded_wait_seconds(value: str) -> int:
    try:
        parsed = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("wait seconds must be an integer") from exc
    if not 1 <= parsed <= MAX_WAIT_SECONDS:
        raise argparse.ArgumentTypeError(
            "wait seconds must be between 1 and %d" % MAX_WAIT_SECONDS
        )
    return parsed


def error_payload(code: str, message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "operation": "watch-intent",
        "verdict": "ERROR",
        "verified": False,
        "signing_authorized": False,
        "exit_code": 2,
        "error_code": code,
        "error": message,
        "warnings": [
            "STOP: no signing decision may be based on an incomplete or ambiguous capture."
        ],
    }


def _directory_flags() -> int:
    flags = os.O_RDONLY
    flags |= getattr(os, "O_DIRECTORY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    return flags


def _file_flags() -> int:
    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    return flags


def open_capture_directory(path: Path) -> int:
    try:
        descriptor = os.open(path, _directory_flags())
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise CaptureError(
            "UNSAFE_CAPTURE_DIRECTORY",
            "capture directory must be a real, readable directory: %s: %s" % (path, exc),
        ) from exc
    metadata = os.fstat(descriptor)
    if not stat.S_ISDIR(metadata.st_mode):
        os.close(descriptor)
        raise CaptureError(
            "UNSAFE_CAPTURE_DIRECTORY", "capture path is not a directory: %s" % path
        )
    if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
        os.close(descriptor)
        raise CaptureError(
            "UNSAFE_CAPTURE_DIRECTORY",
            "capture directory is not owned by the current user: %s" % path,
        )
    if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        os.close(descriptor)
        raise CaptureError(
            "UNSAFE_CAPTURE_DIRECTORY",
            "capture directory must not be group- or world-writable: %s" % path,
        )
    return descriptor


def capture_names(directory_fd: int) -> set[str]:
    try:
        names = os.listdir(directory_fd)
    except OSError as exc:
        raise CaptureError("CAPTURE_SCAN_FAILED", "could not scan capture directory: %s" % exc)
    return {name for name in names if CAPTURE_NAME_RE.fullmatch(name)}


def read_capture(directory_fd: int, name: str) -> Tuple[Any, os.stat_result]:
    if not CAPTURE_NAME_RE.fullmatch(name):
        raise CaptureError("UNSAFE_CAPTURE_FILE", "capture filename is not recognized")
    try:
        descriptor = os.open(name, _file_flags(), dir_fd=directory_fd)
    except OSError as exc:
        raise CaptureError(
            "UNSAFE_CAPTURE_FILE", "capture must be a regular, non-symlink file: %s" % exc
        ) from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise CaptureError("UNSAFE_CAPTURE_FILE", "capture is not a regular file")
        if hasattr(os, "getuid") and before.st_uid != os.getuid():
            raise CaptureError(
                "UNSAFE_CAPTURE_FILE", "capture is not owned by the current user"
            )
        if before.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise CaptureError(
                "UNSAFE_CAPTURE_FILE", "capture must not be group- or world-writable"
            )
        if before.st_size <= 0:
            raise CaptureError("INCOMPLETE_CAPTURE", "capture is empty")
        if before.st_size > MAX_CAPTURE_BYTES:
            raise CaptureError(
                "CAPTURE_TOO_LARGE",
                "capture exceeds the %d-byte limit" % MAX_CAPTURE_BYTES,
            )

        chunks: list[bytes] = []
        remaining = MAX_CAPTURE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        if len(raw) > MAX_CAPTURE_BYTES:
            raise CaptureError(
                "CAPTURE_TOO_LARGE",
                "capture exceeds the %d-byte limit" % MAX_CAPTURE_BYTES,
            )
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or len(raw) != after.st_size
        ):
            raise CaptureError("INCOMPLETE_CAPTURE", "capture changed while it was read")
    finally:
        os.close(descriptor)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CaptureError("INVALID_CAPTURE", "capture is not UTF-8 JSON") from exc
    try:
        document = verify_intent.strict_json_loads(text, "captured signing request")
    except verify_intent.VerificationInputError as exc:
        raise CaptureError("INVALID_CAPTURE", str(exc)) from exc
    return document, after


def wait_for_capture(
    capture_dir: Path,
    wait_seconds: float,
    *,
    poll_interval: float = 0.1,
    settle_seconds: float = 0.3,
) -> Tuple[Any, Path, os.stat_result]:
    """Wait for exactly one new completed capture without modifying the directory."""

    directory_fd: Optional[int] = None
    initial_names: set[str] = set()
    deadline = time.monotonic() + wait_seconds

    try:
        try:
            directory_fd = open_capture_directory(capture_dir)
            initial_names = capture_names(directory_fd)
        except FileNotFoundError:
            pass

        while time.monotonic() < deadline:
            if directory_fd is None:
                try:
                    directory_fd = open_capture_directory(capture_dir)
                except FileNotFoundError:
                    time.sleep(poll_interval)
                    continue

            new_names = sorted(capture_names(directory_fd) - initial_names)
            if len(new_names) > 1:
                raise CaptureError(
                    "AMBIGUOUS_CAPTURE",
                    "more than one new signing request was captured; cancel signing and retry",
                )
            if len(new_names) == 1:
                candidate = new_names[0]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(settle_seconds, remaining))
                settled_names = sorted(capture_names(directory_fd) - initial_names)
                if settled_names != [candidate]:
                    raise CaptureError(
                        "AMBIGUOUS_CAPTURE",
                        "the signing request changed or another request appeared; cancel signing and retry",
                    )
                document, metadata = read_capture(directory_fd, candidate)
                return document, capture_dir / candidate, metadata
            time.sleep(poll_interval)
    finally:
        if directory_fd is not None:
            os.close(directory_fd)

    raise CaptureError(
        "CAPTURE_TIMEOUT",
        "no new Safe signing request was captured within %s seconds" % wait_seconds,
    )


def verify_next_capture(
    expected_path: Path,
    capture_dir: Path,
    wait_seconds: float,
    *,
    poll_interval: float = 0.1,
    settle_seconds: float = 0.3,
) -> dict[str, Any]:
    expected_document = verify_intent.load_json_file(expected_path, "expected")
    actual_document, capture_path, metadata = wait_for_capture(
        capture_dir,
        wait_seconds,
        poll_interval=poll_interval,
        settle_seconds=settle_seconds,
    )
    payload = verify_intent.verify(expected_document, actual_document)
    payload["operation"] = "watch-intent"
    payload["sources"] = {
        "expected": str(expected_path),
        "actual": str(capture_path),
    }
    payload["capture"] = {
        "file": str(capture_path),
        "size_bytes": metadata.st_size,
        "preserved": True,
        "mode": "browser-extension-download",
    }
    payload["warnings"].append(
        "The browser observer is automation evidence, not a tamper-proof wallet boundary; a compromised page can interfere with MAIN-world observation."
    )
    return payload


def emit_json(payload: dict[str, Any]) -> None:
    json.dump(payload, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


def _human_decoded(decoded: Any) -> list[str]:
    if not isinstance(decoded, dict):
        return []
    kind = decoded.get("kind", "unknown")
    lines = ["Transaction: %s" % kind]
    if kind == "native-transfer":
        lines.extend(["To: %s" % decoded.get("to"), "Amount (wei): %s" % decoded.get("amount")])
    elif kind == "erc20-transfer":
        lines.extend(
            [
                "Token: %s" % decoded.get("token"),
                "Recipient: %s" % decoded.get("recipient"),
                "Amount (base units): %s" % decoded.get("amount"),
            ]
        )
    return lines


def emit_human(payload: dict[str, Any]) -> None:
    verdict = payload.get("verdict", "ERROR")
    status = "MATCH" if verdict == "MATCH" else "STOP — %s" % verdict
    print("SAFE SIGNING CHECK: %s" % status)
    if payload.get("error"):
        print("Reason: %s" % payload["error"])
    for line in _human_decoded(payload.get("decoded")):
        print(line)
    for difference in payload.get("differences", []):
        print(
            "Changed: %s (approved=%s, wallet=%s)"
            % (difference.get("field"), difference.get("expected"), difference.get("actual"))
        )
    for risk in payload.get("risks", []):
        print("Risk: %s — %s" % (risk.get("code"), risk.get("message")))
    if payload.get("capture"):
        print("Evidence: %s" % payload["capture"]["file"])
    print("Signing authorized by this tool: NO")
    if verdict == "MATCH":
        print("Next: apply your team's signer policy before deciding whether to sign.")
    else:
        print("Next: cancel the wallet prompt and investigate.")


def build_parser() -> argparse.ArgumentParser:
    parser = JsonArgumentParser(
        description="Wait for and verify the next read-only Safe signing capture."
    )
    parser.add_argument("--expected", required=True, type=Path, help="approved v1 intent JSON")
    parser.add_argument(
        "--capture-dir",
        type=Path,
        default=DEFAULT_CAPTURE_DIR,
        help="Safe Signing Observer download directory",
    )
    parser.add_argument(
        "--wait-seconds",
        type=bounded_wait_seconds,
        default=DEFAULT_WAIT_SECONDS,
        help="maximum time to wait for the next capture",
    )
    parser.add_argument("--format", choices=("human", "json"), default="human")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    expected_path = args.expected.expanduser().resolve()
    capture_dir = args.capture_dir.expanduser()
    print(
        "Waiting read-only for the next Safe signing request in %s ..." % capture_dir,
        file=sys.stderr,
        flush=True,
    )
    try:
        payload = verify_next_capture(expected_path, capture_dir, args.wait_seconds)
    except CaptureError as exc:
        payload = error_payload(exc.code, str(exc))
    except (verify_intent.VerificationInputError, OSError, RuntimeError) as exc:
        payload = error_payload("VERIFICATION_ERROR", str(exc))
    except KeyboardInterrupt:
        payload = error_payload("INTERRUPTED", "capture wait was interrupted")
        payload["exit_code"] = 130

    if args.format == "json":
        emit_json(payload)
    else:
        emit_human(payload)
    return int(payload["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
