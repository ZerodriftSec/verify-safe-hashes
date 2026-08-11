#!/usr/bin/env python3
"""Safely snapshot and replay a bounded Safe message file."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile


class SnapshotError(ValueError):
    """Raised when a message cannot be snapshotted safely."""


def trusted_temp_root() -> Path:
    """Return a root-owned temporary directory without consulting TMPDIR."""

    candidate = Path("/private/tmp") if Path("/private/tmp").is_dir() else Path("/tmp")
    details = candidate.stat()
    mode = details.st_mode
    writable_by_others = bool(mode & (stat.S_IWGRP | stat.S_IWOTH))
    if (
        not stat.S_ISDIR(mode)
        or details.st_uid != 0
        or (writable_by_others and not (mode & stat.S_ISVTX))
    ):
        raise SnapshotError(f"trusted temporary root is unsafe: {candidate}")
    return candidate


def read_regular_file_once(source: Path, limit: int) -> bytes:
    if not hasattr(os, "O_NOFOLLOW"):
        raise SnapshotError("this platform cannot safely open message files")

    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise SnapshotError(f'could not safely open message file: "{source}": {exc}') from exc

    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise SnapshotError(f'message file is not a regular file: "{source}"')
        if details.st_size == 0:
            raise SnapshotError(f'message file is empty: "{source}"')
        if details.st_size > limit:
            raise SnapshotError(
                f'message file exceeds {limit}-byte limit: "{source}"'
            )

        captured = bytearray()
        while len(captured) <= limit:
            chunk = os.read(descriptor, min(65536, limit + 1 - len(captured)))
            if not chunk:
                break
            captured.extend(chunk)
        if len(captured) > limit:
            raise SnapshotError(
                f'message file exceeds {limit}-byte limit: "{source}"'
            )
        if not captured:
            raise SnapshotError(f'message file is empty: "{source}"')
        return bytes(captured)
    finally:
        os.close(descriptor)


def create_snapshot(source: Path, limit: int) -> Path:
    content = read_regular_file_once(source, limit)
    directory = Path(
        tempfile.mkdtemp(prefix="safe-tx-message.", dir=trusted_temp_root())
    )
    snapshot = directory / "message"
    try:
        descriptor = os.open(
            snapshot,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            view = memoryview(content)
            while view:
                written = os.write(descriptor, view)
                if written == 0:
                    raise OSError("short write while creating message snapshot")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return snapshot
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise


def emit_normalized(descriptor: int, limit: int) -> None:
    details = os.fstat(descriptor)
    if not stat.S_ISREG(details.st_mode):
        raise SnapshotError("message snapshot descriptor is not a regular file")
    os.lseek(descriptor, 0, os.SEEK_SET)
    content = bytearray()
    while len(content) <= limit:
        chunk = os.read(descriptor, min(65536, limit + 1 - len(content)))
        if not chunk:
            break
        content.extend(chunk)
    if len(content) > limit:
        raise SnapshotError("message snapshot descriptor exceeds the configured limit")

    # Preserve the utility's historical Bash command-substitution semantics:
    # NUL bytes are discarded, trailing LFs are stripped, and CRs are removed.
    normalized = bytes(content).replace(b"\x00", b"").rstrip(b"\n").replace(b"\r", b"")
    sys.stdout.buffer.write(normalized)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    subparsers = result.add_subparsers(dest="operation", required=True)
    snapshot = subparsers.add_parser("snapshot")
    snapshot.add_argument("source", type=Path)
    snapshot.add_argument("limit", type=int)
    emit = subparsers.add_parser("emit-normalized")
    emit.add_argument("descriptor", type=int)
    emit.add_argument("limit", type=int)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        if args.limit < 1:
            raise SnapshotError("message limit must be positive")
        if args.operation == "snapshot":
            print(create_snapshot(args.source, args.limit))
        else:
            emit_normalized(args.descriptor, args.limit)
    except (OSError, SnapshotError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
