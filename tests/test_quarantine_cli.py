from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from codehouse import (
    MAX_ENVELOPE_BYTES,
    MAX_INTAKE_ARTIFACT_BYTES,
    MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES,
)

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/quarantine_submission.py"
FIXTURE = ROOT / "fixtures/valid/anonymous_proposal.json"
PATCH_FIXTURE = ROOT / "fixtures/valid/anonymous_patch.json"


class QuarantineCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.temp = Path(self.temporary.name)
        self.store = self.temp / "store"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_tool(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(TOOL),
                "--root",
                str(self.store),
                *extra,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_valid_proposal_is_stored_with_path_free_json_output(self) -> None:
        completed = self.run_tool(
            "--envelope",
            str(FIXTURE),
            "--now",
            "2026-07-27T01:00:00Z",
            "--json",
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(
            result["ingest"]["final_stage"],
            "descriptor_valid",
        )
        self.assertEqual(
            result["schema"],
            "codehouse.atomic_admission.v0",
        )
        self.assertNotIn(str(self.store), completed.stdout)
        self.assertNotIn(str(FIXTURE), completed.stdout)

    def test_default_current_time_with_microseconds_replays_cleanly(self) -> None:
        value = json.loads(FIXTURE.read_text("utf-8"))
        current = datetime.now(timezone.utc)
        value["created_at"] = (
            (current - timedelta(minutes=1))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        value["expires_at"] = (
            (current + timedelta(days=1))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        envelope = self.temp / "current-proposal.json"
        envelope.write_text(json.dumps(value), "utf-8")

        completed = self.run_tool(
            "--envelope",
            str(envelope),
            "--json",
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(
            result["ingest"]["final_stage"],
            "descriptor_valid",
        )

    def test_malformed_envelope_is_a_successful_needs_repair_intake(self) -> None:
        malformed = self.temp / "malformed.json"
        malformed.write_bytes(b'{"schema":')
        completed = self.run_tool(
            "--envelope",
            str(malformed),
            "--now",
            "2026-07-27T01:00:00Z",
            "--json",
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(
            result["ingest"]["final_stage"],
            "needs_repair",
        )
        self.assertTrue((self.store / "objects").is_dir())

    def test_oversized_envelope_is_rejected_without_store_creation(self) -> None:
        oversized = self.temp / "oversized.json"
        oversized.write_bytes(b"x" * (MAX_ENVELOPE_BYTES + 1))
        completed = self.run_tool(
            "--envelope",
            str(oversized),
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("exceeds the byte limit", completed.stderr)
        self.assertFalse(self.store.exists())

    def test_symlink_input_is_rejected(self) -> None:
        link = self.temp / "proposal-link.json"
        link.symlink_to(FIXTURE)
        completed = self.run_tool(
            "--envelope",
            str(link),
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("unreadable", completed.stderr)
        self.assertFalse(self.store.exists())

    def test_capacity_denial_is_distinct_and_writes_no_payload(self) -> None:
        completed = self.run_tool(
            "--envelope",
            str(FIXTURE),
            "--now",
            "2026-07-27T01:00:00Z",
            "--max-bytes",
            "0",
            "--max-objects",
            "0",
            "--max-receipts",
            "0",
            "--max-entries",
            "0",
            "--max-directories",
            "1",
            "--json",
        )

        self.assertEqual(completed.returncode, 3, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertFalse(result["committed"])
        self.assertEqual(result["status"], "blocked_capacity")
        payload_files = [
            path
            for path in self.store.rglob("*")
            if path.is_file()
        ]
        self.assertEqual(payload_files, [])

    def test_over_storage_limit_artifact_gets_bounded_repair_receipt(self) -> None:
        artifact = self.temp / "oversized.diff"
        artifact.write_bytes(
            b"x" * (MAX_INTAKE_ARTIFACT_BYTES + 1)
        )
        completed = self.run_tool(
            "--envelope",
            str(PATCH_FIXTURE),
            "--artifact",
            str(artifact),
            "--now",
            "2026-07-27T01:00:00Z",
            "--json",
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        ingest = result["ingest"]
        self.assertEqual(ingest["final_stage"], "needs_repair")
        self.assertIsNone(ingest["artifact_object"])

    def test_over_evidence_limit_json_failure_remains_machine_readable(
        self,
    ) -> None:
        artifact = self.temp / "over-evidence.diff"
        artifact.write_bytes(
            b"x" * (MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES + 1)
        )
        completed = self.run_tool(
            "--envelope",
            str(PATCH_FIXTURE),
            "--artifact",
            str(artifact),
            "--json",
        )

        self.assertEqual(completed.returncode, 2)
        result = json.loads(completed.stdout)
        self.assertEqual(result["schema"], "codehouse.cli_error.v0")
        self.assertEqual(result["tool"], "quarantine_submission")
        self.assertEqual(result["status"], "blocked_request")
        self.assertEqual(completed.stderr, "")
        self.assertFalse(self.store.exists())


if __name__ == "__main__":
    unittest.main()
