#!/usr/bin/env python3
"""Store a bounded Code House submission as inert content-addressed bytes."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codehouse import (  # noqa: E402
    AdmissionController,
    CapacityPolicy,
    MAX_ENVELOPE_BYTES,
    MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES,
    QuarantineError,
    parse_utc_z,
)

DEFAULT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_OBJECTS = 10_000
DEFAULT_MAX_RECEIPTS = 40_000
DEFAULT_MAX_ENTRIES = 100_000
DEFAULT_MAX_DIRECTORIES = 50_000
CLI_ERROR_SCHEMA = "codehouse.cli_error.v0"


def _emit_json_error(exc: Exception) -> None:
    print(
        json.dumps(
            {
                "schema": CLI_ERROR_SCHEMA,
                "tool": "quarantine_submission",
                "status": "blocked_request",
                "error_code": "request_or_operation_error",
                "error_type": type(exc).__name__,
                "message": str(exc),
            },
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
    )


def _read_regular_bounded(path: Path, limit: int, *, label: str) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise QuarantineError(f"{label} input is unreadable") from exc
    try:
        mode = os.fstat(descriptor).st_mode
        if not stat.S_ISREG(mode):
            raise QuarantineError(f"{label} input must be a regular file")
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(descriptor)
    if len(data) > limit:
        raise QuarantineError(f"{label} input exceeds the byte limit")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Preserve and classify a bounded Code House submission"
    )
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--envelope", required=True, type=Path)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument(
        "--now",
        help="optional UTC Z evaluation time for reproducible shadow tests",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the full path-free result",
    )
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument(
        "--max-objects",
        type=int,
        default=DEFAULT_MAX_OBJECTS,
    )
    parser.add_argument(
        "--max-receipts",
        type=int,
        default=DEFAULT_MAX_RECEIPTS,
    )
    parser.add_argument(
        "--max-entries",
        type=int,
        default=DEFAULT_MAX_ENTRIES,
    )
    parser.add_argument(
        "--max-directories",
        type=int,
        default=DEFAULT_MAX_DIRECTORIES,
    )
    args = parser.parse_args(argv)

    try:
        envelope_raw = _read_regular_bounded(
            args.envelope,
            MAX_ENVELOPE_BYTES,
            label="envelope",
        )
        artifact = (
            _read_regular_bounded(
                args.artifact,
                MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES,
                label="artifact",
            )
            if args.artifact is not None
            else None
        )
        now = parse_utc_z(args.now, field="now") if args.now else None
        policy = CapacityPolicy(
            max_bytes=args.max_bytes,
            max_objects=args.max_objects,
            max_receipts=args.max_receipts,
            max_entries=args.max_entries,
            max_directories=args.max_directories,
        )
        admission = AdmissionController(args.root, policy).admit(
            envelope_raw,
            artifact,
            now=now,
        )
    except (QuarantineError, ValueError) as exc:
        if args.json:
            _emit_json_error(exc)
        else:
            print(f"quarantine_submission: ERROR: {exc}", file=sys.stderr)
        return 2

    if not admission.committed or admission.ingest_result is None:
        if args.json:
            print(json.dumps(admission.as_dict(), indent=2, sort_keys=True))
        else:
            reasons = ",".join(admission.reason_codes) or "unspecified"
            print(
                "quarantine_submission:"
                f" {admission.status}"
                f" reasons={reasons}",
                file=sys.stderr,
            )
        return 3

    result = admission.ingest_result
    if args.json:
        print(json.dumps(admission.as_dict(), indent=2, sort_keys=True))
    else:
        print(
            "quarantine_submission:"
            f" {result.final_stage}"
            f" submission={result.submission_sha256}"
            f" receipts={len(result.receipts)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
