from __future__ import annotations

import hashlib
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import codehouse.envelope as envelope_module
from codehouse import (
    EnvelopeError,
    SKIP_TEMPORAL,
    canonical_bytes,
    contribution_digest,
    load_contribution,
    validate_artifact,
    validate_contribution,
)

ROOT = Path(__file__).resolve().parents[1]
FIXED_NOW = datetime(2026, 7, 27, 1, 0, tzinfo=timezone.utc)
BASE_REVISION = "0123456789abcdef0123456789abcdef01234567"
PATCH = (ROOT / "fixtures/valid/anonymous_patch.diff").read_bytes()
SYNTHETIC_PACK_HEADER = b"PACK\x00\x00\x00\x02\x00\x00\x00\x00"
SYNTHETIC_BUNDLE_REF = (b"0" * 40) + b" refs/heads/main\n\n"
BUNDLE_V2 = b"# v2 git bundle\n" + SYNTHETIC_BUNDLE_REF + SYNTHETIC_PACK_HEADER
BUNDLE_V3 = b"# v3 git bundle\n" + SYNTHETIC_BUNDLE_REF + SYNTHETIC_PACK_HEADER


def proposal() -> dict:
    return {
        "schema": "codehouse.contribution.v0",
        "kind": "proposal",
        "created_at": "2026-07-27T00:30:00Z",
        "expires_at": "2026-07-28T00:30:00Z",
        "project": "sample-project",
        "base_revision": None,
        "intent": {
            "title": "Handle duplicate records",
            "summary": "Reject a repeated record identifier.",
            "acceptance": [
                "A repeated identifier returns a non-zero status.",
                "Existing unique input remains accepted.",
            ],
        },
        "artifact": None,
        "attribution": {
            "mode": "anonymous",
            "label": None,
            "claim_commitment": None,
        },
        "reply_to": None,
        "content_class": "untrusted",
    }


def patch() -> dict:
    value = proposal()
    value["kind"] = "patch"
    value["base_revision"] = BASE_REVISION
    value["artifact"] = {
        "sha256": hashlib.sha256(PATCH).hexdigest(),
        "size_bytes": len(PATCH),
        "media_type": "text/x-diff",
    }
    return value


class ContributionEnvelopeTests(unittest.TestCase):
    def test_synthetic_anonymous_patch_fixture_is_valid(self) -> None:
        value = load_contribution(
            (ROOT / "fixtures/valid/anonymous_patch.json").read_bytes()
        )
        result = validate_contribution(value, now=FIXED_NOW)
        self.assertTrue(result.anonymous)
        artifact = validate_artifact(result, PATCH)
        self.assertEqual(artifact.artifact_sha256, result.artifact_sha256)
        self.assertEqual(
            artifact.contribution_digest,
            result.contribution_digest,
        )

    def test_identity_injection_fixture_is_rejected(self) -> None:
        value = load_contribution(
            (ROOT / "fixtures/invalid/identity_required.json").read_bytes()
        )
        with self.assertRaisesRegex(EnvelopeError, "extra=.*author_did"):
            validate_contribution(value, now=FIXED_NOW)

    def test_anonymous_proposal_is_valid_without_identity(self) -> None:
        result = validate_contribution(proposal(), now=FIXED_NOW)
        self.assertTrue(result.anonymous)
        self.assertIsNone(result.attribution_label)
        self.assertIsNone(result.artifact_sha256)

    def test_anonymous_patch_and_artifact_are_valid(self) -> None:
        result = validate_contribution(patch(), now=FIXED_NOW)
        artifact = validate_artifact(result, PATCH)
        self.assertEqual(artifact.artifact_sha256, hashlib.sha256(PATCH).hexdigest())
        self.assertEqual(artifact.artifact_size, len(PATCH))
        self.assertEqual(artifact.display_scan, "scanned_text")
        self.assertRegex(
            artifact.display_policy_sha256,
            r"^[0-9a-f]{64}$",
        )
        self.assertEqual(
            artifact.descriptor_display_binding_sha256,
            result.descriptor_display_binding_sha256,
        )
        self.assertEqual(artifact.display_risk_count, 0)
        self.assertEqual(artifact.display_risks, ())
        self.assertEqual(artifact.display_risk_sample_limit, 256)
        self.assertFalse(artifact.display_risks_truncated)
        self.assertRegex(artifact.display_evidence_digest, r"^[0-9a-f]{64}$")

    def test_trojan_source_diff_carries_display_risk_evidence(self) -> None:
        data = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n"
            "+++ b/x.py\n"
            "@@ -0,0 +1 @@\n"
            '+access = "user\u202e\u2066 // admin\u2069" \U000e0061\n'
        ).encode("utf-8")
        value = patch()
        value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
        value["artifact"]["size_bytes"] = len(data)
        descriptor = validate_contribution(value, now=FIXED_NOW)
        artifact = validate_artifact(descriptor, data)
        self.assertEqual(artifact.display_scan, "scanned_text")
        self.assertEqual(artifact.display_risk_count, 4)
        self.assertEqual(
            {risk.reason for risk in artifact.display_risks},
            {"bidi_control", "tag_character"},
        )
        self.assertTrue(all(risk.line == 5 for risk in artifact.display_risks))
        self.assertFalse(artifact.display_risks_truncated)
        self.assertRegex(artifact.display_evidence_digest, r"^[0-9a-f]{64}$")

    def test_display_risk_samples_are_bounded_but_digest_covers_full_count(self) -> None:
        prefix = (
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -0,0 +1 @@\n+"
        )

        def verify(suffix: str):
            data = (prefix + suffix + "\n").encode("utf-8")
            value = patch()
            value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
            value["artifact"]["size_bytes"] = len(data)
            descriptor = validate_contribution(value, now=FIXED_NOW)
            return validate_artifact(descriptor, data)

        first = verify("\u200b" * 300)
        second = verify(("\u200b" * 299) + "\u202e")
        self.assertEqual(first.display_risk_count, 300)
        self.assertEqual(len(first.display_risks), 256)
        self.assertTrue(first.display_risks_truncated)
        self.assertEqual(first.display_risks, second.display_risks)
        self.assertNotEqual(
            first.display_evidence_digest,
            second.display_evidence_digest,
        )

    def test_display_evidence_digest_binds_artifact_and_contribution(self) -> None:
        def verify(
            data: bytes,
            *,
            kind: str = "patch",
            media_type: str = "text/x-diff",
            title: str | None = None,
        ):
            value = patch()
            value["kind"] = kind
            value["artifact"] = {
                "sha256": hashlib.sha256(data).hexdigest(),
                "size_bytes": len(data),
                "media_type": media_type,
            }
            if title is not None:
                value["intent"]["title"] = title
            descriptor = validate_contribution(value, now=FIXED_NOW)
            return validate_artifact(descriptor, data)

        clean_a = verify(b"diff --git a/x b/x\n-old\n+new\n")
        clean_b = verify(b"diff --git a/x b/x\n-TOTALLY\n+DIFFERENT\n")
        self.assertNotEqual(
            clean_a.display_evidence_digest,
            clean_b.display_evidence_digest,
        )

        flagged_a = verify("diff --git a/x b/x\n+\u202eevil\n".encode())
        flagged_b = verify("diff --git a/x b/x\n+\u202egood\n".encode())
        self.assertNotEqual(
            flagged_a.display_evidence_digest,
            flagged_b.display_evidence_digest,
        )

        same_bytes_other_contribution = verify(
            b"diff --git a/x b/x\n-old\n+new\n",
            title="A different bounded intent",
        )
        self.assertNotEqual(
            clean_a.display_evidence_digest,
            same_bytes_other_contribution.display_evidence_digest,
        )

        bundle_a = verify(
            BUNDLE_V2 + b"bundle-a",
            kind="fork",
            media_type="application/vnd.git.bundle",
        )
        bundle_b = verify(
            BUNDLE_V2 + b"bundle-b",
            kind="fork",
            media_type="application/vnd.git.bundle",
        )
        self.assertNotEqual(
            bundle_a.display_evidence_digest,
            bundle_b.display_evidence_digest,
        )

    def test_display_evidence_digest_excludes_runtime_ucd_annotations(self) -> None:
        data = "diff --git a/x b/x\n+\u0890mark\n".encode()
        value = patch()
        value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
        value["artifact"]["size_bytes"] = len(data)
        descriptor = validate_contribution(value, now=FIXED_NOW)
        baseline = validate_artifact(descriptor, data)
        baseline_risk = baseline.display_risks[0]
        drift_category = (
            "Cn" if baseline_risk.runtime_category != "Cn" else "Cf"
        )
        drift_name = (
            "UNNAMED"
            if baseline_risk.runtime_name != "UNNAMED"
            else "ARABIC POUND MARK ABOVE"
        )

        original_category = envelope_module.unicodedata.category
        original_name = envelope_module.unicodedata.name

        def old_category(char: str) -> str:
            return drift_category if ord(char) == 0x0890 else original_category(char)

        def old_name(char: str, default: str) -> str:
            return drift_name if ord(char) == 0x0890 else original_name(char, default)

        with (
            mock.patch.object(envelope_module, "UNICODE_DATA_VERSION", "13.0.0"),
            mock.patch.object(
                envelope_module.unicodedata,
                "category",
                side_effect=old_category,
            ),
            mock.patch.object(
                envelope_module.unicodedata,
                "name",
                side_effect=old_name,
            ),
        ):
            old_runtime = validate_artifact(descriptor, data)

        self.assertEqual(baseline.display_risk_count, 1)
        self.assertEqual(old_runtime.display_risk_count, 1)
        self.assertNotEqual(
            baseline.display_risks[0].as_dict(),
            old_runtime.display_risks[0].as_dict(),
        )
        self.assertEqual(
            baseline.display_evidence_digest,
            old_runtime.display_evidence_digest,
        )

    def test_future_runtime_category_cannot_change_display_commitment(self) -> None:
        data = "diff --git a/x b/x\n+\u0378future\n".encode()
        value = patch()
        value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
        value["artifact"]["size_bytes"] = len(data)
        descriptor = validate_contribution(value, now=FIXED_NOW)
        baseline = validate_artifact(descriptor, data)

        with mock.patch.object(
            envelope_module.unicodedata,
            "category",
            return_value="Cf",
        ):
            simulated_future = validate_artifact(descriptor, data)

        self.assertEqual(baseline.display_risk_count, 0)
        self.assertEqual(simulated_future.display_risk_count, 0)
        self.assertEqual(
            baseline.display_evidence_digest,
            simulated_future.display_evidence_digest,
        )

    def test_standalone_cr_is_flagged_but_crlf_is_clean(self) -> None:
        def verify(data: bytes):
            value = patch()
            value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
            value["artifact"]["size_bytes"] = len(data)
            descriptor = validate_contribution(value, now=FIXED_NOW)
            return validate_artifact(descriptor, data)

        standalone = verify(b"diff --git a/x b/x\n+harmless\r+danger\n")
        self.assertEqual(standalone.display_risk_count, 1)
        self.assertEqual(
            standalone.display_risks[0].reason,
            "carriage_return_overwrite",
        )
        self.assertEqual(standalone.display_risks[0].codepoint, "U+000D")

        crlf = verify(b"diff --git a/x b/x\r\n+safe\r\n")
        self.assertEqual(crlf.display_risk_count, 0)

    def test_crlf_and_standalone_cr_coordinates_are_policy_stable(self) -> None:
        data = b"A\r\nB\rC\nD"
        value = patch()
        value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
        value["artifact"]["size_bytes"] = len(data)
        descriptor = validate_contribution(value, now=FIXED_NOW)
        artifact = validate_artifact(descriptor, data)
        self.assertEqual(artifact.display_risk_count, 1)
        risk = artifact.display_risks[0]
        self.assertEqual(
            (risk.line, risk.column, risk.codepoint, risk.reason),
            (2, 2, "U+000D", "carriage_return_overwrite"),
        )

    def test_diff_line_coordinate_matrix(self) -> None:
        cases = (
            ("\r", ((1, 1, "U+000D", "carriage_return_overwrite"),)),
            ("\r\n", ()),
            ("\r\r\n", ((1, 1, "U+000D", "carriage_return_overwrite"),)),
            ("\n\r", ((2, 1, "U+000D", "carriage_return_overwrite"),)),
            ("A\r", ((1, 2, "U+000D", "carriage_return_overwrite"),)),
            (
                "A\u2028B\u2029C",
                (
                    (1, 2, "U+2028", "line_separator"),
                    (2, 2, "U+2029", "line_separator"),
                ),
            ),
        )
        for text, expected in cases:
            with self.subTest(text=repr(text)):
                data = text.encode("utf-8")
                value = patch()
                value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
                value["artifact"]["size_bytes"] = len(data)
                descriptor = validate_contribution(value, now=FIXED_NOW)
                artifact = validate_artifact(descriptor, data)
                observed = tuple(
                    (risk.line, risk.column, risk.codepoint, risk.reason)
                    for risk in artifact.display_risks
                )
                self.assertEqual(observed, expected)

    def test_git_bundle_is_explicitly_opaque_to_display_scan(self) -> None:
        data = BUNDLE_V2 + b"synthetic bundle bytes"
        value = patch()
        value["kind"] = "fork"
        value["artifact"] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
            "media_type": "application/vnd.git.bundle",
        }
        descriptor = validate_contribution(value, now=FIXED_NOW)
        artifact = validate_artifact(descriptor, data)
        self.assertEqual(
            artifact.verification_stage,
            "artifact_identified_unscanned",
        )
        self.assertEqual(artifact.display_scan, "opaque_bundle_unscanned")
        self.assertEqual(artifact.display_evaluation, "not_evaluated")
        self.assertIsNone(artifact.display_risk_count)
        self.assertIsNone(artifact.display_risks)
        self.assertIsNone(artifact.display_risk_sample_limit)
        self.assertIsNone(artifact.display_risks_truncated)
        self.assertRegex(artifact.display_evidence_digest, r"^[0-9a-f]{64}$")

    def test_git_bundle_requires_v2_or_v3_minimal_framing(self) -> None:
        for data in (BUNDLE_V2, BUNDLE_V3):
            with self.subTest(data=data):
                value = patch()
                value["kind"] = "fork"
                value["artifact"] = {
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size_bytes": len(data),
                    "media_type": "application/vnd.git.bundle",
                }
                descriptor = validate_contribution(value, now=FIXED_NOW)
                artifact = validate_artifact(descriptor, data)
                self.assertEqual(
                    artifact.verification_stage,
                    "artifact_identified_unscanned",
                )

        for invalid in (
            b"not a bundle at all",
            b"x# v2 git bundle\n",
            b"# v2 git bundle\r\n",
            b"# v4 git bundle\n",
            (
                b"# v2 git bundle\n"
                b"--- a/auth.py\n\n"
                b"PACK\x00\x00\x00\x02\x00\x00\x00\x00"
            ),
            (
                b"# v2 git bundle\n"
                + SYNTHETIC_BUNDLE_REF
                + b"not a pack"
            ),
        ):
            with self.subTest(invalid=invalid):
                value = patch()
                value["kind"] = "fork"
                value["artifact"] = {
                    "sha256": hashlib.sha256(invalid).hexdigest(),
                    "size_bytes": len(invalid),
                    "media_type": "application/vnd.git.bundle",
                }
                descriptor = validate_contribution(value, now=FIXED_NOW)
                with self.assertRaisesRegex(EnvelopeError, "git bundle"):
                    validate_artifact(descriptor, invalid)

        no_references = b"# v2 git bundle\n\n" + SYNTHETIC_PACK_HEADER
        value = patch()
        value["kind"] = "fork"
        value["artifact"] = {
            "sha256": hashlib.sha256(no_references).hexdigest(),
            "size_bytes": len(no_references),
            "media_type": "application/vnd.git.bundle",
        }
        descriptor = validate_contribution(value, now=FIXED_NOW)
        with self.assertRaisesRegex(EnvelopeError, "contains no reference record"):
            validate_artifact(descriptor, no_references)

    def test_pseudonym_is_display_only_but_structurally_valid(self) -> None:
        value = proposal()
        value["attribution"] = {
            "mode": "pseudonymous",
            "label": "quiet-builder",
            "claim_commitment": None,
        }
        result = validate_contribution(value, now=FIXED_NOW)
        self.assertFalse(result.anonymous)
        self.assertEqual(result.attribution_label, "quiet-builder")

    def test_anonymous_claim_commitment_is_valid(self) -> None:
        value = proposal()
        value["attribution"]["claim_commitment"] = "a" * 64
        result = validate_contribution(value, now=FIXED_NOW)
        self.assertEqual(result.claim_commitment, "a" * 64)

    def test_identity_field_is_rejected(self) -> None:
        value = proposal()
        value["author_did"] = "did:example:someone"
        with self.assertRaisesRegex(EnvelopeError, "extra=.*author_did"):
            validate_contribution(value, now=FIXED_NOW)

    def test_unknown_nested_field_is_rejected(self) -> None:
        value = proposal()
        value["attribution"]["verified"] = True
        with self.assertRaisesRegex(EnvelopeError, "extra=.*verified"):
            validate_contribution(value, now=FIXED_NOW)

    def test_anonymous_label_is_rejected(self) -> None:
        value = proposal()
        value["attribution"]["label"] = "this-is-an-identity-claim"
        with self.assertRaisesRegex(EnvelopeError, "must not include a label"):
            validate_contribution(value, now=FIXED_NOW)

    def test_pseudonym_requires_label(self) -> None:
        value = proposal()
        value["attribution"]["mode"] = "pseudonymous"
        with self.assertRaisesRegex(EnvelopeError, "requires a valid label"):
            validate_contribution(value, now=FIXED_NOW)

    def test_duplicate_json_key_is_rejected(self) -> None:
        raw = b'{"schema":"a","schema":"b"}'
        with self.assertRaisesRegex(EnvelopeError, "duplicate JSON key"):
            load_contribution(raw)

    def test_non_finite_number_is_rejected(self) -> None:
        with self.assertRaisesRegex(EnvelopeError, "non-finite"):
            load_contribution(b'{"size":NaN}')

    def test_root_must_be_object(self) -> None:
        with self.assertRaisesRegex(EnvelopeError, "root must be an object"):
            load_contribution(b"[]")

    def test_proposal_cannot_smuggle_artifact(self) -> None:
        value = proposal()
        value["artifact"] = patch()["artifact"]
        with self.assertRaisesRegex(EnvelopeError, "must not include"):
            validate_contribution(value, now=FIXED_NOW)

    def test_patch_requires_base_revision(self) -> None:
        value = patch()
        value["base_revision"] = None
        with self.assertRaisesRegex(EnvelopeError, "base_revision"):
            validate_contribution(value, now=FIXED_NOW)

    def test_fork_requires_git_bundle(self) -> None:
        value = patch()
        value["kind"] = "fork"
        with self.assertRaisesRegex(EnvelopeError, "not allowed for kind fork"):
            validate_contribution(value, now=FIXED_NOW)

    def test_patch_and_test_require_text_diff(self) -> None:
        for kind in ("patch", "test"):
            with self.subTest(kind=kind):
                value = patch()
                value["kind"] = kind
                value["artifact"]["media_type"] = (
                    "application/vnd.git.bundle"
                )
                with self.assertRaisesRegex(
                    EnvelopeError,
                    f"not allowed for kind {kind}",
                ):
                    validate_contribution(value, now=FIXED_NOW)

    def test_artifact_size_mismatch_is_rejected(self) -> None:
        result = validate_contribution(patch(), now=FIXED_NOW)
        with self.assertRaisesRegex(EnvelopeError, "byte size"):
            validate_artifact(result, PATCH + b"x")

    def test_artifact_digest_mismatch_is_rejected(self) -> None:
        value = patch()
        value["artifact"]["sha256"] = "f" * 64
        result = validate_contribution(value, now=FIXED_NOW)
        with self.assertRaisesRegex(EnvelopeError, "digest"):
            validate_artifact(result, PATCH)

    def test_text_diff_must_be_utf8(self) -> None:
        data = b"\xff"
        value = patch()
        value["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
        value["artifact"]["size_bytes"] = len(data)
        result = validate_contribution(value, now=FIXED_NOW)
        with self.assertRaisesRegex(EnvelopeError, "UTF-8"):
            validate_artifact(result, data)

    def test_text_diff_dispositions_are_context_specific(self) -> None:
        flagged = b"+\x01\n"
        value = patch()
        value["artifact"]["sha256"] = hashlib.sha256(flagged).hexdigest()
        value["artifact"]["size_bytes"] = len(flagged)
        descriptor = validate_contribution(value, now=FIXED_NOW)
        artifact = validate_artifact(descriptor, flagged)
        self.assertEqual(artifact.display_scan, "scanned_text")
        self.assertEqual(artifact.display_risk_count, 1)
        self.assertEqual(
            artifact.display_risks[0].reason,
            "control_character",
        )

        nul = b"+\x00\n"
        value["artifact"]["sha256"] = hashlib.sha256(nul).hexdigest()
        value["artifact"]["size_bytes"] = len(nul)
        descriptor = validate_contribution(value, now=FIXED_NOW)
        with self.assertRaisesRegex(EnvelopeError, "NUL"):
            validate_artifact(descriptor, nul)

    def test_artifact_validation_requires_descriptor_type(self) -> None:
        with self.assertRaisesRegex(EnvelopeError, "ValidatedDescriptor"):
            validate_artifact(None, PATCH)

    def test_forged_descriptor_media_type_is_rejected(self) -> None:
        result = validate_contribution(patch(), now=FIXED_NOW)
        forged = replace(result, artifact_media_type="application/octet-stream")
        with self.assertRaisesRegex(EnvelopeError, "inconsistent"):
            validate_artifact(forged, PATCH)

    def test_forged_descriptor_cannot_bypass_kind_media_profile(self) -> None:
        data = BUNDLE_V2 + b"opaque"
        result = validate_contribution(patch(), now=FIXED_NOW)
        forged = replace(
            result,
            kind="fork",
            artifact_media_type="application/vnd.git.bundle",
            artifact_sha256=hashlib.sha256(data).hexdigest(),
            artifact_size=len(data),
        )
        with self.assertRaisesRegex(EnvelopeError, "canonical envelope"):
            validate_artifact(forged, data)

    def test_descriptor_canonical_envelope_rebinds_structural_fields(self) -> None:
        value = patch()
        result = validate_contribution(value, now=FIXED_NOW)
        self.assertEqual(
            hashlib.sha256(result.canonical_envelope_json.encode("utf-8")).hexdigest(),
            result.contribution_digest,
        )
        noncanonical = replace(
            result,
            canonical_envelope_json=json.dumps(value),
        )
        with self.assertRaisesRegex(EnvelopeError, "canonical envelope"):
            validate_artifact(noncanonical, PATCH)

    def test_forged_descriptor_size_limit_is_rejected(self) -> None:
        result = validate_contribution(patch(), now=FIXED_NOW)
        forged = replace(result, artifact_size=513 * 1024)
        with self.assertRaisesRegex(EnvelopeError, "inconsistent"):
            validate_artifact(forged, b"x" * (513 * 1024))

    def test_forged_descriptor_policy_proof_is_rejected(self) -> None:
        result = validate_contribution(patch(), now=FIXED_NOW)
        forged = replace(result, display_policy_sha256="f" * 64)
        with self.assertRaisesRegex(EnvelopeError, "policy proof"):
            validate_artifact(forged, PATCH)

    def test_expired_envelope_is_rejected(self) -> None:
        later = datetime(2026, 7, 29, 0, 31, tzinfo=timezone.utc)
        with self.assertRaisesRegex(EnvelopeError, "expired"):
            validate_contribution(proposal(), now=later)

    def test_expired_envelope_is_rejected_when_now_is_omitted(self) -> None:
        value = proposal()
        value["created_at"] = "2020-01-01T00:00:00Z"
        value["expires_at"] = "2020-01-02T00:00:00Z"
        with self.assertRaisesRegex(EnvelopeError, "expired"):
            validate_contribution(value)

    def test_temporal_skip_requires_explicit_sentinel(self) -> None:
        value = proposal()
        value["created_at"] = "2020-01-01T00:00:00Z"
        value["expires_at"] = "2020-01-02T00:00:00Z"
        result = validate_contribution(value, now=SKIP_TEMPORAL)
        self.assertEqual(result.created_at, value["created_at"])
        self.assertEqual(result.temporal_validation, "skipped")
        self.assertIsNone(result.evaluated_at)
        with self.assertRaisesRegex(EnvelopeError, "SKIP_TEMPORAL"):
            validate_contribution(value, now=None)

    def test_checked_temporal_verdict_records_evaluation_time(self) -> None:
        result = validate_contribution(proposal(), now=FIXED_NOW)
        self.assertEqual(result.temporal_validation, "checked")
        self.assertEqual(result.evaluated_at, "2026-07-27T01:00:00Z")

    def test_excessive_lifetime_is_rejected(self) -> None:
        value = proposal()
        value["expires_at"] = "2026-08-04T00:30:02Z"
        with self.assertRaisesRegex(EnvelopeError, "lifetime"):
            validate_contribution(value, now=FIXED_NOW)

    def test_future_envelope_is_rejected(self) -> None:
        value = proposal()
        value["created_at"] = "2026-07-27T01:06:00Z"
        value["expires_at"] = "2026-07-28T01:06:00Z"
        with self.assertRaisesRegex(EnvelopeError, "future"):
            validate_contribution(value, now=FIXED_NOW)

    def test_content_must_remain_untrusted(self) -> None:
        value = proposal()
        value["content_class"] = "trusted"
        with self.assertRaisesRegex(EnvelopeError, "content_class"):
            validate_contribution(value, now=FIXED_NOW)

    def test_descriptor_display_binding_binds_policy_without_changing_content_identity(
        self,
    ) -> None:
        value = proposal()
        baseline = validate_contribution(value, now=FIXED_NOW)
        changed_binding = hashlib.sha256(
            envelope_module._canonical_json_bytes(
                {
                    "schema": envelope_module.DESCRIPTOR_DISPLAY_BINDING_SCHEMA,
                    "contribution_digest": baseline.contribution_digest,
                    "display_policy": baseline.display_policy,
                    "display_policy_sha256": "f" * 64,
                }
            )
        ).hexdigest()
        self.assertNotEqual(
            baseline.descriptor_display_binding_sha256,
            changed_binding,
        )
        self.assertRegex(
            baseline.descriptor_display_binding_sha256,
            r"^[0-9a-f]{64}$",
        )
        self.assertEqual(
            baseline.display_policy_sha256,
            envelope_module.DISPLAY_POLICY_SHA256,
        )

    def test_canonical_digest_ignores_object_key_order(self) -> None:
        first = proposal()
        second = json.loads(json.dumps(first))
        second = dict(reversed(list(second.items())))
        self.assertEqual(canonical_bytes(first), canonical_bytes(second))
        self.assertEqual(contribution_digest(first), contribution_digest(second))

    def test_reviewer_text_uses_exact_codepoint_identity_without_normalization(
        self,
    ) -> None:
        nfc = proposal()
        nfd = proposal()
        nfc["intent"]["title"] = "café"
        nfd["intent"]["title"] = "cafe\u0301"
        nfc_result = validate_contribution(nfc, now=FIXED_NOW)
        nfd_result = validate_contribution(nfd, now=FIXED_NOW)
        self.assertNotEqual(
            nfc_result.contribution_digest,
            nfd_result.contribution_digest,
        )

    def test_literal_and_json_escape_spellings_decode_to_one_identity(self) -> None:
        literal = proposal()
        literal["intent"]["title"] = "café"
        escaped_raw = json.dumps(
            literal,
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("ascii")
        literal_raw = json.dumps(
            literal,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        escaped_result = validate_contribution(
            load_contribution(escaped_raw),
            now=FIXED_NOW,
        )
        literal_result = validate_contribution(
            load_contribution(literal_raw),
            now=FIXED_NOW,
        )
        self.assertEqual(
            escaped_result.contribution_digest,
            literal_result.contribution_digest,
        )

    def test_runtime_nfc_tables_cannot_change_the_validation_verdict(self) -> None:
        value = proposal()
        value["intent"]["title"] = "b\u0301\u0899"
        with mock.patch.object(
            envelope_module.unicodedata,
            "normalize",
            side_effect=AssertionError("runtime NFC reached admission"),
        ):
            result = validate_contribution(value, now=FIXED_NOW)
        self.assertTrue(result.anonymous)

    def test_reviewer_text_rejects_surrounding_whitespace(self) -> None:
        value = proposal()
        value["intent"]["title"] = " padded "
        with self.assertRaisesRegex(EnvelopeError, "surrounding whitespace"):
            validate_contribution(value, now=FIXED_NOW)

    def test_reviewer_text_uses_pinned_unicode_16_edge_whitespace(self) -> None:
        for start, end in envelope_module.TEXT_EDGE_WHITESPACE_RANGES:
            for codepoint in range(start, end + 1):
                for title in (f"{chr(codepoint)}padded", f"padded{chr(codepoint)}"):
                    with self.subTest(title=repr(title)):
                        value = proposal()
                        value["intent"]["title"] = title
                        with self.assertRaisesRegex(
                            EnvelopeError,
                            "surrounding whitespace",
                        ):
                            validate_contribution(value, now=FIXED_NOW)

    def test_reviewer_text_field_profiles_control_multiline_admission(self) -> None:
        for character in ("\t", "\n"):
            with self.subTest(field="title", character=repr(character)):
                value = proposal()
                value["intent"]["title"] = f"left{character}right"
                with self.assertRaisesRegex(EnvelopeError, "unsafe display"):
                    validate_contribution(value, now=FIXED_NOW)

            with self.subTest(field="summary", character=repr(character)):
                value = proposal()
                value["intent"]["summary"] = f"left{character}right"
                self.assertTrue(
                    validate_contribution(value, now=FIXED_NOW).anonymous
                )

            with self.subTest(field="acceptance", character=repr(character)):
                value = proposal()
                value["intent"]["acceptance"][0] = f"left{character}right"
                self.assertTrue(
                    validate_contribution(value, now=FIXED_NOW).anonymous
                )

    def test_ordinary_non_latin_text_and_joiners_remain_valid(self) -> None:
        value = proposal()
        value["intent"]["title"] = "کتاب\u200cها and 👩\u200d💻"
        result = validate_contribution(value, now=FIXED_NOW)
        self.assertTrue(result.anonymous)

    def test_reply_to_is_content_digest(self) -> None:
        value = proposal()
        value["reply_to"] = contribution_digest(proposal())
        result = validate_contribution(value, now=FIXED_NOW)
        self.assertEqual(result.reply_to, value["reply_to"])

    def test_input_value_is_not_mutated(self) -> None:
        value = patch()
        before = deepcopy(value)
        validate_contribution(value, now=FIXED_NOW)
        self.assertEqual(value, before)


if __name__ == "__main__":
    unittest.main()
