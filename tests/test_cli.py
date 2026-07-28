from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools/validate_contribution.py"
POLICY_EXPORTER = ROOT / "tools/export_display_policy.py"
POLICY_PIN = ROOT / "schemas/display-policy-pin.v0.json"
ENVELOPE = ROOT / "fixtures/valid/anonymous_patch.json"
PROPOSAL = ROOT / "fixtures/valid/anonymous_proposal.json"
ARTIFACT = ROOT / "fixtures/valid/anonymous_patch.diff"
INVALID = ROOT / "fixtures/invalid/identity_required.json"
NOW = "2026-07-27T01:00:00Z"


def run_cli(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *(str(arg) for arg in args)],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )


class ValidatorCliTests(unittest.TestCase):
    def test_proposal_is_descriptor_valid_without_artifact(self) -> None:
        result = run_cli(PROPOSAL, "--now", NOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["stage"], "descriptor_valid")
        self.assertEqual(payload["validation_scope"], "envelope")
        self.assertFalse(payload["repository_authority"])
        self.assertEqual(payload["temporal_validation"], "checked")
        self.assertEqual(payload["display_evaluation"], "not_performed")
        self.assertIsNone(payload["display_risk_count"])
        self.assertIsNone(payload["display_risks"])
        self.assertIsNone(payload["display_risk_sample_limit"])
        self.assertIsNone(payload["display_risks_truncated"])
        self.assertRegex(
            payload["descriptor_display_binding_sha256"],
            r"^[0-9a-f]{64}$",
        )
        self.assertRegex(payload["display_policy_sha256"], r"^[0-9a-f]{64}$")

    def test_patch_with_verified_artifact_is_complete(self) -> None:
        result = run_cli(ENVELOPE, "--artifact", ARTIFACT, "--now", NOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["valid"])
        self.assertTrue(payload["artifact_proof_emitted"])
        self.assertNotIn("artifact_byte_identity_verified", payload)
        self.assertEqual(payload["stage"], "artifact_verified")
        self.assertEqual(payload["validation_scope"], "envelope+artifact")
        self.assertFalse(payload["repository_authority"])
        self.assertEqual(payload["temporal_validation"], "checked")
        self.assertEqual(payload["artifact_display_scan"], "scanned_text")
        self.assertEqual(payload["display_evaluation"], "evaluated")
        self.assertRegex(
            payload["display_policy_sha256"],
            r"^[0-9a-f]{64}$",
        )
        self.assertRegex(
            payload["descriptor_display_binding_sha256"],
            r"^[0-9a-f]{64}$",
        )
        self.assertEqual(payload["display_risk_count"], 0)
        self.assertEqual(payload["display_risks"], [])
        self.assertEqual(payload["display_risk_sample_limit"], 256)
        self.assertFalse(payload["display_risks_truncated"])
        self.assertRegex(payload["display_evidence_digest"], r"^[0-9a-f]{64}$")

    def test_bundle_stage_and_risk_fields_report_unscanned_not_clean(self) -> None:
        data = (
            b"# v2 git bundle\n"
            + (b"0" * 40)
            + b" refs/heads/main\n\n"
            + b"PACK\x00\x00\x00\x02\x00\x00\x00\x00"
        )
        envelope = json.loads(ENVELOPE.read_text(encoding="utf-8"))
        envelope["kind"] = "fork"
        envelope["artifact"] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
            "media_type": "application/vnd.git.bundle",
        }
        with tempfile.TemporaryDirectory() as directory:
            envelope_path = Path(directory) / "fork.json"
            artifact_path = Path(directory) / "fork.bundle"
            envelope_path.write_text(json.dumps(envelope), encoding="utf-8")
            artifact_path.write_bytes(data)
            result = run_cli(
                envelope_path,
                "--artifact",
                artifact_path,
                "--now",
                NOW,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["stage"], "artifact_identified_unscanned")
        self.assertTrue(payload["artifact_proof_emitted"])
        self.assertNotIn("artifact_byte_identity_verified", payload)
        self.assertNotIn("artifact_verified", payload)
        self.assertEqual(
            payload["artifact_display_scan"],
            "opaque_bundle_unscanned",
        )
        self.assertEqual(payload["display_evaluation"], "not_evaluated")
        self.assertIsNone(payload["display_risk_count"])
        self.assertIsNone(payload["display_risks"])
        self.assertIsNone(payload["display_risk_sample_limit"])
        self.assertIsNone(payload["display_risks_truncated"])
        self.assertRegex(payload["display_evidence_digest"], r"^[0-9a-f]{64}$")

    def test_flagged_diff_has_distinct_stage_and_machine_readable_evidence(self) -> None:
        data = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n"
            "+++ b/x.py\n"
            "@@ -0,0 +1 @@\n"
            '+access = "user\u202e\u2066 // admin\u2069"\n'
        ).encode("utf-8")
        envelope = json.loads(ENVELOPE.read_text(encoding="utf-8"))
        envelope["artifact"]["sha256"] = hashlib.sha256(data).hexdigest()
        envelope["artifact"]["size_bytes"] = len(data)
        with tempfile.TemporaryDirectory() as directory:
            envelope_path = Path(directory) / "flagged.json"
            artifact_path = Path(directory) / "flagged.diff"
            envelope_path.write_text(
                json.dumps(envelope),
                encoding="utf-8",
            )
            artifact_path.write_bytes(data)
            result = run_cli(
                envelope_path,
                "--artifact",
                artifact_path,
                "--now",
                NOW,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["artifact_proof_emitted"])
        self.assertNotIn("artifact_byte_identity_verified", payload)
        self.assertEqual(payload["stage"], "artifact_verified_with_display_risk")
        self.assertEqual(payload["display_risk_count"], 3)
        self.assertRegex(
            payload["display_policy_sha256"],
            r"^[0-9a-f]{64}$",
        )
        self.assertEqual(len(payload["display_risks"]), 3)
        self.assertFalse(payload["display_risks_truncated"])
        self.assertRegex(payload["display_evidence_digest"], r"^[0-9a-f]{64}$")

    def test_patch_without_artifact_fails_closed_by_default(self) -> None:
        result = run_cli(ENVELOPE, "--now", NOW)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["stage"], "rejected")
        self.assertIn("artifact bytes are required", payload["error"])

    def test_descriptor_only_is_explicitly_incomplete(self) -> None:
        result = run_cli(ENVELOPE, "--descriptor-only", "--now", NOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["artifact_proof_emitted"])
        self.assertNotIn("artifact_byte_identity_verified", payload)
        self.assertEqual(payload["stage"], "descriptor_valid")
        self.assertEqual(payload["validation_scope"], "descriptor-only")
        self.assertFalse(payload["repository_authority"])

    def test_descriptor_only_conflicts_with_artifact(self) -> None:
        result = run_cli(
            ENVELOPE,
            "--descriptor-only",
            "--artifact",
            ARTIFACT,
            "--now",
            NOW,
        )
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertIn("cannot be combined", payload["error"])

    def test_identity_injection_fixture_fails(self) -> None:
        result = run_cli(INVALID, "--descriptor-only", "--now", NOW)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["stage"], "rejected")
        self.assertIn("author_did", payload["error"])

    def test_structural_only_reports_skipped_time_validation(self) -> None:
        result = run_cli(
            ENVELOPE,
            "--artifact",
            ARTIFACT,
            "--structural-only",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["stage"], "artifact_verified")
        self.assertEqual(payload["temporal_validation"], "skipped")
        self.assertFalse(payload["repository_authority"])

    def test_structural_only_conflicts_with_now(self) -> None:
        result = run_cli(ENVELOPE, "--structural-only", "--now", NOW)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertIn("cannot be combined", payload["error"])

    def test_oversized_envelope_is_not_read_unbounded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.json"
            path.write_bytes(b" " * (64 * 1024 + 1))
            result = run_cli(path, "--structural-only")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertIn("byte limit", payload["error"])

    def test_envelope_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / "envelope.json"
            link.symlink_to(PROPOSAL)
            result = run_cli(link, "--structural-only")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertIn("regular file", payload["error"])

    def test_exported_policy_bytes_match_review_pin_and_cli_proof(self) -> None:
        exported = subprocess.run(
            [sys.executable, str(POLICY_EXPORTER)],
            cwd=ROOT,
            check=False,
            capture_output=True,
        )
        self.assertEqual(exported.returncode, 0, exported.stderr.decode())
        parsed = json.loads(exported.stdout.decode("utf-8"))
        self.assertEqual(
            exported.stdout,
            json.dumps(
                parsed,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8"),
        )
        pin = json.loads(POLICY_PIN.read_text(encoding="utf-8"))
        self.assertEqual(
            hashlib.sha256(exported.stdout).hexdigest(),
            pin["display_policy_sha256"],
        )
        self.assertEqual(parsed["policy_id"], pin["display_policy"])
        proof = json.loads(run_cli(PROPOSAL, "--now", NOW).stdout)
        self.assertEqual(proof["display_policy"], pin["display_policy"])
        self.assertEqual(
            proof["display_policy_sha256"],
            pin["display_policy_sha256"],
        )

    def test_deep_json_is_classified_without_traceback(self) -> None:
        depth = 5000
        raw = b'{"x":' + (b"[" * depth) + b"0" + (b"]" * depth) + b"}"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "deep.json"
            path.write_bytes(raw)
            result = run_cli(path, "--structural-only")
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["stage"], "rejected")
        self.assertIn("nesting", payload["error"])
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
