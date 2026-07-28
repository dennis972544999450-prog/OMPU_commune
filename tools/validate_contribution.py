#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codehouse import (  # noqa: E402
    DESCRIPTOR_VALID_STAGE,
    EnvelopeError,
    MAX_ENVELOPE_BYTES,
    REJECTED_STAGE,
    SKIP_TEMPORAL,
    load_contribution,
    parse_utc_z,
    validate_artifact,
    validate_contribution,
)


def read_regular_file(path: Path, *, max_bytes: int, field: str) -> bytes:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise EnvelopeError(f"{field} byte limit is invalid")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise EnvelopeError(f"{field} cannot be opened as a regular file") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise EnvelopeError(f"{field} must be a regular file")
        if metadata.st_size > max_bytes:
            raise EnvelopeError(f"{field} exceeds its byte limit")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise EnvelopeError(f"{field} exceeds its byte limit")
        return data
    finally:
        os.close(descriptor)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate an identity-optional Code House contribution envelope."
    )
    parser.add_argument("envelope", type=Path)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument(
        "--now",
        help="Deterministic UTC Z time. Defaults to the current UTC time.",
    )
    parser.add_argument(
        "--structural-only",
        action="store_true",
        help="Skip current-time freshness and expiry checks.",
    )
    parser.add_argument(
        "--descriptor-only",
        action="store_true",
        help=(
            "Validate an artifact descriptor without its bytes. "
            "This is incomplete and never admission-ready."
        ),
    )
    args = parser.parse_args()

    try:
        if args.structural_only and args.now:
            raise EnvelopeError("--structural-only cannot be combined with --now")
        if args.descriptor_only and args.artifact is not None:
            raise EnvelopeError("--descriptor-only cannot be combined with --artifact")
        envelope_bytes = read_regular_file(
            args.envelope,
            max_bytes=MAX_ENVELOPE_BYTES,
            field="envelope",
        )
        value = load_contribution(envelope_bytes)
        if args.structural_only:
            now = SKIP_TEMPORAL
        elif args.now:
            now = parse_utc_z(args.now, field="--now")
        else:
            now = datetime.now(timezone.utc)
        contribution = validate_contribution(value, now=now)
        artifact_proof = None
        if args.artifact is not None:
            if contribution.artifact_size is None:
                raise EnvelopeError("contribution does not declare an artifact")
            artifact_proof = validate_artifact(
                contribution,
                read_regular_file(
                    args.artifact,
                    max_bytes=contribution.artifact_size,
                    field="artifact",
                ),
            )
        elif contribution.artifact_sha256 is not None and not args.descriptor_only:
            raise EnvelopeError(
                "artifact bytes are required; use --descriptor-only only for inspection"
            )
        result = {
            "valid": True,
            "schema": value["schema"],
            "contribution_digest": contribution.contribution_digest,
            "descriptor_display_binding_sha256": (
                contribution.descriptor_display_binding_sha256
            ),
            "kind": contribution.kind,
            "project": contribution.project,
            "anonymous": contribution.anonymous,
            "artifact_proof_emitted": artifact_proof is not None,
            "stage": (
                artifact_proof.verification_stage
                if artifact_proof is not None
                else DESCRIPTOR_VALID_STAGE
            ),
            "validation_scope": (
                "envelope"
                if contribution.artifact_sha256 is None
                else (
                    "descriptor-only"
                    if artifact_proof is None
                    else "envelope+artifact"
                )
            ),
            "content_class": value["content_class"],
            "repository_authority": False,
            "artifact_display_scan": (
                artifact_proof.display_scan
                if artifact_proof is not None
                else "not_performed"
            ),
            "display_evaluation": (
                artifact_proof.display_evaluation
                if artifact_proof is not None
                else "not_performed"
            ),
            "display_policy": contribution.display_policy,
            "display_policy_sha256": contribution.display_policy_sha256,
            "runtime_unicode_data_version": (
                artifact_proof.runtime_unicode_data_version
                if artifact_proof is not None
                else contribution.runtime_unicode_data_version
            ),
            "display_risk_count": (
                artifact_proof.display_risk_count
                if artifact_proof is not None
                else None
            ),
            "display_risks": (
                [risk.as_dict() for risk in artifact_proof.display_risks]
                if artifact_proof is not None
                and artifact_proof.display_risks is not None
                else None
            ),
            "display_risk_sample_limit": (
                artifact_proof.display_risk_sample_limit
                if artifact_proof is not None
                else None
            ),
            "display_risks_truncated": (
                artifact_proof.display_risks_truncated
                if artifact_proof is not None
                else None
            ),
            "display_evidence_digest": (
                artifact_proof.display_evidence_digest
                if artifact_proof is not None
                else None
            ),
            "temporal_validation": contribution.temporal_validation,
            "evaluated_at": contribution.evaluated_at,
        }
        print(json.dumps(result, sort_keys=True))
        return 0
    except (EnvelopeError, OSError) as exc:
        print(
            json.dumps(
                {
                    "valid": False,
                    "stage": REJECTED_STAGE,
                    "repository_authority": False,
                    "temporal_validation": (
                        "skipped" if args.structural_only else "checked"
                    ),
                    "error": str(exc),
                },
                sort_keys=True,
            )
        )
        return 2
    except Exception:
        print(
            json.dumps(
                {
                    "valid": False,
                    "stage": REJECTED_STAGE,
                    "repository_authority": False,
                    "temporal_validation": (
                        "skipped" if args.structural_only else "checked"
                    ),
                    "error": "internal validation failure",
                },
                sort_keys=True,
            )
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
