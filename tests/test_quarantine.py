from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import codehouse.envelope as envelope_module
from codehouse import (
    MAX_ENVELOPE_BYTES,
    MAX_INTAKE_ARTIFACT_BYTES,
    IntakeLimitError,
    PolicyIntegrityError,
    QuarantineError,
    QuarantineStore,
    StoreCorruptionError,
)

FIXED_NOW = datetime(2026, 7, 27, 1, 0, tzinfo=timezone.utc)
BASE_REVISION = "0123456789abcdef0123456789abcdef01234567"
PATCH = b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n+new\n"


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


def patch(artifact: bytes = PATCH) -> dict:
    value = proposal()
    value["kind"] = "patch"
    value["base_revision"] = BASE_REVISION
    value["artifact"] = {
        "sha256": hashlib.sha256(artifact).hexdigest(),
        "size_bytes": len(artifact),
        "media_type": "text/x-diff",
    }
    return value


def raw(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


class QuarantineStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "quarantine"
        self.store = QuarantineStore._for_writer(self.root)

    def tearDown(self) -> None:
        self.store.close()
        self.temporary.cleanup()

    def receipt_values(self, result) -> list[dict]:
        return [
            self.store.read_receipt(receipt.sha256)
            for receipt in result.receipts
        ]

    def test_malformed_envelope_is_retained_as_needs_repair(self) -> None:
        envelope = b'{"schema":'
        result = self.store.ingest(envelope, now=FIXED_NOW)

        self.assertEqual(result.final_stage, "needs_repair")
        self.assertEqual(
            [receipt.stage for receipt in result.receipts],
            ["received", "needs_repair"],
        )
        self.assertEqual(
            self.store.read_object(result.envelope_object.sha256),
            envelope,
        )
        repair = self.store.read_receipt(result.receipts[-1].sha256)
        self.assertEqual(repair["phase"], "descriptor")
        self.assertEqual(repair["diagnostic_code"], "descriptor_invalid")

    def test_empty_envelope_is_retained(self) -> None:
        result = self.store.ingest(b"", now=FIXED_NOW)
        self.assertEqual(result.final_stage, "needs_repair")
        self.assertEqual(
            self.store.read_object(result.envelope_object.sha256),
            b"",
        )

    def test_valid_proposal_stops_at_descriptor_valid(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        self.assertEqual(result.final_stage, "descriptor_valid")
        self.assertEqual(
            [receipt.stage for receipt in result.receipts],
            ["received", "descriptor_valid"],
        )
        descriptor = self.store.read_receipt(result.receipts[-1].sha256)
        self.assertEqual(descriptor["kind"], "proposal")
        self.assertIsNone(descriptor["artifact_sha256"])

    def test_open_existing_mode_never_creates_a_missing_root(self) -> None:
        missing = Path(self.temporary.name) / "missing"
        with self.assertRaises(QuarantineError):
            QuarantineStore(missing, create=False)
        self.assertFalse(missing.exists())

    def test_chain_can_verify_content_without_submission_refs(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        submission_root = (
            self.root
            / "submissions"
            / "sha256"
            / result.submission_sha256[:2]
            / result.submission_sha256
        )
        shutil.rmtree(submission_root)

        values = self.store.verify_chain(
            [receipt.sha256 for receipt in result.receipts],
            require_refs=False,
        )

        self.assertEqual(values[-1]["stage"], "descriptor_valid")
        with self.assertRaises(StoreCorruptionError):
            self.store.verify_chain(
                [receipt.sha256 for receipt in result.receipts]
            )

    def test_valid_patch_advances_to_quarantined(self) -> None:
        result = self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)
        self.assertEqual(result.final_stage, "quarantined")
        self.assertEqual(
            [receipt.stage for receipt in result.receipts],
            [
                "received",
                "descriptor_valid",
                "artifact_verified",
                "quarantined",
            ],
        )
        final = self.store.read_receipt(result.receipts[-1].sha256)
        self.assertEqual(final["artifact_object"]["sha256"], hashlib.sha256(PATCH).hexdigest())
        self.assertEqual(final["storage"], "content_addressed_sha256")

    def test_display_risk_stage_is_preserved(self) -> None:
        artifact = "diff --git a/a b/a\n+\u202eevil\n".encode("utf-8")
        result = self.store.ingest(raw(patch(artifact)), artifact, now=FIXED_NOW)
        self.assertEqual(result.final_stage, "quarantined")
        self.assertEqual(
            result.receipts[-2].stage,
            "artifact_verified_with_display_risk",
        )
        proof = self.store.read_receipt(result.receipts[-2].sha256)
        self.assertEqual(proof["display_risk_count"], 1)

    def test_missing_artifact_becomes_needs_repair(self) -> None:
        result = self.store.ingest(raw(patch()), now=FIXED_NOW)
        self.assertEqual(result.final_stage, "needs_repair")
        repair = self.store.read_receipt(result.receipts[-1].sha256)
        self.assertEqual(repair["diagnostic_code"], "artifact_missing")

    def test_mismatched_artifact_is_retained_but_not_quarantined(self) -> None:
        wrong = b"diff --git a/x b/x\n-wrong\n+bytes\n"
        result = self.store.ingest(raw(patch()), wrong, now=FIXED_NOW)
        self.assertEqual(result.final_stage, "needs_repair")
        self.assertIsNotNone(result.artifact_object)
        self.assertEqual(
            self.store.read_object(result.artifact_object.sha256),
            wrong,
        )
        repair = self.store.read_receipt(result.receipts[-1].sha256)
        self.assertEqual(repair["diagnostic_code"], "artifact_invalid")

    def test_unexpected_proposal_artifact_is_not_silently_ignored(self) -> None:
        result = self.store.ingest(raw(proposal()), PATCH, now=FIXED_NOW)
        self.assertEqual(result.final_stage, "needs_repair")
        repair = self.store.read_receipt(result.receipts[-1].sha256)
        self.assertEqual(repair["diagnostic_code"], "artifact_unexpected")
        self.assertIsNotNone(result.artifact_object)

    def test_same_input_and_evaluation_are_idempotent(self) -> None:
        first = self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)
        second = self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)

        self.assertEqual(first.as_dict(), second.as_dict())
        refs = list(
            (
                self.root
                / "submissions"
                / "sha256"
                / first.submission_sha256[:2]
                / first.submission_sha256
                / "receipts"
            ).glob("*.ref")
        )
        self.assertEqual(len(refs), len(first.receipts))

    def test_concurrent_identical_ingest_is_idempotent(self) -> None:
        envelope = raw(patch())

        def ingest_once(_index: int):
            return self.store.ingest(envelope, PATCH, now=FIXED_NOW).as_dict()

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(ingest_once, range(24)))
        self.assertTrue(all(result == results[0] for result in results))
        self.assertEqual(list(self.root.rglob(".incoming-*")), [])

    def test_raw_serializations_have_distinct_submission_handles(self) -> None:
        value = proposal()
        compact = json.dumps(value, separators=(",", ":")).encode()
        indented = json.dumps(value, indent=2).encode()
        first = self.store.ingest(compact, now=FIXED_NOW)
        second = self.store.ingest(indented, now=FIXED_NOW)

        self.assertNotEqual(first.submission_sha256, second.submission_sha256)
        first_descriptor = self.store.read_receipt(first.receipts[-1].sha256)
        second_descriptor = self.store.read_receipt(second.receipts[-1].sha256)
        self.assertEqual(
            first_descriptor["contribution_digest"],
            second_descriptor["contribution_digest"],
        )

    def test_same_envelope_with_different_artifacts_has_distinct_attempts(self) -> None:
        envelope = raw(patch())
        correct = self.store.ingest(envelope, PATCH, now=FIXED_NOW)
        wrong = self.store.ingest(
            envelope,
            b"diff --git a/x b/x\n-wrong\n+bytes\n",
            now=FIXED_NOW,
        )

        self.assertNotEqual(
            correct.submission_sha256,
            wrong.submission_sha256,
        )
        with self.assertRaises(StoreCorruptionError):
            self.store.verify_chain(
                [
                    correct.receipts[0].sha256,
                    wrong.receipts[1].sha256,
                ]
            )

    def test_receipt_chain_is_explicit_and_immutable(self) -> None:
        result = self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)
        values = self.receipt_values(result)

        self.assertIsNone(values[0]["parent_receipt_sha256"])
        for previous, current in zip(result.receipts, values[1:]):
            self.assertEqual(current["parent_receipt_sha256"], previous.sha256)
        for receipt, value in zip(result.receipts, values):
            self.assertEqual(receipt.stage, value["stage"])

    def test_repair_receipt_cannot_attach_to_the_wrong_phase(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        forged = {
            "schema": "codehouse.quarantine_receipt.v0",
            "stage": "needs_repair",
            "submission_sha256": result.submission_sha256,
            "parent_receipt_sha256": result.receipts[-1].sha256,
            "phase": "descriptor",
            "diagnostic_code": "descriptor_invalid",
            "temporal_validation": "checked",
            "evaluated_at": "2026-07-27T01:00:00Z",
        }
        with self.store.writer_transaction():
            forged_receipt = self.store._write_receipt(  # noqa: SLF001
                result.submission_sha256,
                forged,
            )
        with self.assertRaisesRegex(
            StoreCorruptionError,
            "wrong phase",
        ):
            self.store.verify_chain(
                [
                    *(receipt.sha256 for receipt in result.receipts),
                    forged_receipt.sha256,
                ]
            )

    def test_false_descriptor_diagnosis_is_rejected(self) -> None:
        envelope = raw(proposal())
        valid = self.store.ingest(envelope, now=FIXED_NOW)
        received = valid.receipts[0]
        forged = {
            "schema": "codehouse.quarantine_receipt.v0",
            "stage": "needs_repair",
            "submission_sha256": valid.submission_sha256,
            "parent_receipt_sha256": received.sha256,
            "phase": "descriptor",
            "diagnostic_code": "descriptor_invalid",
            "temporal_validation": "checked",
            "evaluated_at": "2026-07-27T01:00:00Z",
        }
        with self.store.writer_transaction():
            forged_receipt = self.store._write_receipt(  # noqa: SLF001
                valid.submission_sha256,
                forged,
            )
        with self.assertRaisesRegex(
            StoreCorruptionError,
            "claims valid input",
        ):
            self.store.verify_chain(
                [received.sha256, forged_receipt.sha256]
            )

    def test_descriptor_temporal_claim_is_reproduced(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        descriptor = self.store.read_receipt(result.receipts[-1].sha256)
        descriptor["evaluated_at"] = "2026-07-26T00:00:00Z"
        with self.store.writer_transaction():
            forged = self.store._write_receipt(  # noqa: SLF001
                result.submission_sha256,
                descriptor,
            )
        with self.assertRaisesRegex(
            StoreCorruptionError,
            "cannot be reproduced",
        ):
            self.store.verify_chain(
                [result.receipts[0].sha256, forged.sha256]
            )

    def test_runtime_unicode_annotation_does_not_break_replay(self) -> None:
        proposal_result = self.store.ingest(
            raw(proposal()),
            now=FIXED_NOW,
        )
        patch_result = self.store.ingest(
            raw(patch()),
            PATCH,
            now=FIXED_NOW,
        )

        with mock.patch.object(
            envelope_module,
            "UNICODE_DATA_VERSION",
            "future-runtime-test",
        ):
            self.store.verify_chain(
                [receipt.sha256 for receipt in proposal_result.receipts]
            )
            self.store.verify_chain(
                [receipt.sha256 for receipt in patch_result.receipts]
            )

    def test_artifact_repair_code_must_match_retained_input(self) -> None:
        result = self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)
        forged = {
            "schema": "codehouse.quarantine_receipt.v0",
            "stage": "needs_repair",
            "submission_sha256": result.submission_sha256,
            "parent_receipt_sha256": result.receipts[1].sha256,
            "phase": "artifact",
            "diagnostic_code": "artifact_missing",
            "temporal_validation": "checked",
            "evaluated_at": "2026-07-27T01:00:00Z",
        }
        with self.store.writer_transaction():
            forged_receipt = self.store._write_receipt(  # noqa: SLF001
                result.submission_sha256,
                forged,
            )
        with self.assertRaisesRegex(
            StoreCorruptionError,
            "cannot be reproduced",
        ):
            self.store.verify_chain(
                [
                    result.receipts[0].sha256,
                    result.receipts[1].sha256,
                    forged_receipt.sha256,
                ]
            )

    def test_receipts_do_not_contain_local_paths_or_parser_echoes(self) -> None:
        marker = "super-private-dynamic-key"
        malformed = (
            '{"schema":"x","'
            + marker
            + '":1,"'
            + marker
            + '":2}'
        ).encode()
        result = self.store.ingest(malformed, now=FIXED_NOW)

        for receipt in result.receipts:
            path = (
                self.root
                / "receipts"
                / "sha256"
                / receipt.sha256[:2]
                / receipt.sha256
            )
            receipt_text = path.read_text("utf-8")
            self.assertNotIn(marker, receipt_text)
            self.assertNotIn(str(self.root), receipt_text)
            self.assertNotIn("/Users/", receipt_text)

    def test_oversized_envelope_is_rejected_before_storage(self) -> None:
        with self.assertRaises(IntakeLimitError):
            self.store.ingest(b"x" * (MAX_ENVELOPE_BYTES + 1), now=FIXED_NOW)
        self.assertEqual(list((self.root / "objects").rglob("*")), [])

    def test_oversized_artifact_keeps_the_envelope_only(self) -> None:
        oversized = b"x" * (MAX_INTAKE_ARTIFACT_BYTES + 1)
        result = self.store.ingest(raw(patch()), oversized, now=FIXED_NOW)

        self.assertEqual(result.final_stage, "needs_repair")
        self.assertIsNone(result.artifact_object)
        received = self.store.read_receipt(result.receipts[0].sha256)
        self.assertEqual(
            received["artifact_input"],
            {
                "status": "rejected_limit",
                "sha256": hashlib.sha256(oversized).hexdigest(),
                "size_bytes": len(oversized),
            },
        )
        repair = self.store.read_receipt(result.receipts[-1].sha256)
        self.assertEqual(repair["diagnostic_code"], "artifact_limit_exceeded")

    def test_different_oversized_artifacts_have_distinct_attempts(self) -> None:
        first_bytes = b"a" * (MAX_INTAKE_ARTIFACT_BYTES + 1)
        second_bytes = b"b" * (MAX_INTAKE_ARTIFACT_BYTES + 1)
        first = self.store.ingest(
            raw(patch()),
            first_bytes,
            now=FIXED_NOW,
        )
        second = self.store.ingest(
            raw(patch()),
            second_bytes,
            now=FIXED_NOW,
        )
        self.assertNotEqual(
            first.submission_sha256,
            second.submission_sha256,
        )
        self.assertNotEqual(
            first.receipts[0].sha256,
            second.receipts[0].sha256,
        )

    def test_symlink_root_is_rejected(self) -> None:
        target = Path(self.temporary.name) / "real"
        target.mkdir()
        link = Path(self.temporary.name) / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(QuarantineError):
            QuarantineStore(link)

    def test_symlink_at_content_addressed_path_is_rejected(self) -> None:
        data = b"same bytes"
        digest = hashlib.sha256(data).hexdigest()
        target = self.root / "objects" / "sha256" / digest[:2] / digest
        target.parent.mkdir(parents=True)
        decoy = self.root / "decoy"
        decoy.write_bytes(data)
        target.symlink_to(decoy)

        with self.assertRaises(StoreCorruptionError):
            self.store.put_object(data)

    def test_existing_corrupt_object_is_detected(self) -> None:
        stored = self.store.put_object(b"expected")
        path = (
            self.root
            / "objects"
            / "sha256"
            / stored.sha256[:2]
            / stored.sha256
        )
        path.write_bytes(b"corrupt")
        with self.assertRaises(StoreCorruptionError):
            self.store.read_object(stored.sha256)
        with self.assertRaises(StoreCorruptionError):
            self.store.put_object(b"expected")

    def test_existing_corrupt_receipt_is_detected(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        digest = result.receipts[-1].sha256
        path = (
            self.root
            / "receipts"
            / "sha256"
            / digest[:2]
            / digest
        )
        path.write_bytes(b"{}")
        with self.assertRaises(StoreCorruptionError):
            self.store.read_receipt(digest)

    def test_api_type_errors_do_not_create_objects(self) -> None:
        with self.assertRaises(QuarantineError):
            self.store.ingest("not bytes", now=FIXED_NOW)  # type: ignore[arg-type]
        with self.assertRaises(QuarantineError):
            self.store.ingest(b"{}", "not bytes", now=FIXED_NOW)  # type: ignore[arg-type]
        self.assertEqual(list((self.root / "objects").rglob("*")), [])

    def test_invalid_operator_clock_is_not_a_contributor_repair(self) -> None:
        with self.assertRaisesRegex(QuarantineError, "validation time"):
            self.store.ingest(raw(proposal()), now=object())
        self.assertEqual(list((self.root / "objects").rglob("*")), [])

    def test_policy_integrity_failure_is_operational(self) -> None:
        with mock.patch.object(
            envelope_module,
            "DISPLAY_POLICY_SHA256",
            "0" * 64,
        ):
            with self.assertRaisesRegex(
                QuarantineError,
                "validation context",
            ):
                self.store.ingest(raw(proposal()), now=FIXED_NOW)

        receipt_paths = [
            path
            for path in (self.root / "receipts").rglob("*")
            if path.is_file()
        ]
        stages = {
            self.store.read_receipt(path.name)["stage"]
            for path in receipt_paths
        }
        self.assertEqual(stages, {"received"})

    def test_rebind_policy_failure_is_not_artifact_invalid(self) -> None:
        original = envelope_module._assert_active_display_policy
        calls = 0

        def fail_during_rebind() -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                raise PolicyIntegrityError("injected rebind policy failure")
            original()

        with mock.patch.object(
            envelope_module,
            "_assert_active_display_policy",
            side_effect=fail_during_rebind,
        ):
            with self.assertRaisesRegex(
                QuarantineError,
                "artifact validation policy",
            ):
                self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)

        receipt_paths = [
            path
            for path in (self.root / "receipts").rglob("*")
            if path.is_file()
        ]
        stages = {
            self.store.read_receipt(path.name)["stage"]
            for path in receipt_paths
        }
        self.assertEqual(stages, {"received", "descriptor_valid"})

    def test_existing_object_reuse_syncs_its_directory(self) -> None:
        self.store.put_object(b"already present")
        original = self.store._fsync_directory_fd  # noqa: SLF001
        with mock.patch.object(
            self.store,
            "_fsync_directory_fd",
            wraps=original,
        ) as sync:
            self.store.put_object(b"already present")
        self.assertGreaterEqual(sync.call_count, 1)

    def test_new_root_syncs_its_parent(self) -> None:
        root = Path(self.temporary.name) / "second-root"
        original = QuarantineStore._fsync_directory_fd  # noqa: SLF001
        with mock.patch.object(
            QuarantineStore,
            "_fsync_directory_fd",
            wraps=original,
        ) as sync:
            other = QuarantineStore._for_writer(root)
        try:
            self.assertGreaterEqual(sync.call_count, 1)
        finally:
            other.close()

    def test_corrupt_stored_envelope_cannot_emit_descriptor_proof(self) -> None:
        original_put = self.store.put_object
        calls = 0

        def corrupt_after_put(data: bytes):
            nonlocal calls
            stored = original_put(data)
            calls += 1
            if calls == 1:
                path = (
                    self.root
                    / "objects"
                    / "sha256"
                    / stored.sha256[:2]
                    / stored.sha256
                )
                path.write_bytes(b"corrupt")
            return stored

        with mock.patch.object(
            self.store,
            "put_object",
            side_effect=corrupt_after_put,
        ):
            with self.assertRaises(StoreCorruptionError):
                self.store.ingest(raw(proposal()), now=FIXED_NOW)

        receipt_paths = [
            path
            for path in (self.root / "receipts").rglob("*")
            if path.is_file()
        ]
        stages = {
            self.store.read_receipt(path.name)["stage"]
            for path in receipt_paths
        }
        self.assertEqual(stages, {"received"})

    def test_corrupt_stored_artifact_cannot_emit_artifact_proof(self) -> None:
        original_put = self.store.put_object
        calls = 0

        def corrupt_second_object(data: bytes):
            nonlocal calls
            stored = original_put(data)
            calls += 1
            if calls == 2:
                path = (
                    self.root
                    / "objects"
                    / "sha256"
                    / stored.sha256[:2]
                    / stored.sha256
                )
                path.write_bytes(b"corrupt")
            return stored

        with mock.patch.object(
            self.store,
            "put_object",
            side_effect=corrupt_second_object,
        ):
            with self.assertRaises(StoreCorruptionError):
                self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)

        receipt_paths = [
            path
            for path in (self.root / "receipts").rglob("*")
            if path.is_file()
        ]
        stages = {
            self.store.read_receipt(path.name)["stage"]
            for path in receipt_paths
        }
        self.assertEqual(stages, {"received", "descriptor_valid"})

    def test_noncanonical_and_duplicate_key_receipts_are_rejected(self) -> None:
        for malicious in (
            b'{"schema":"codehouse.quarantine_receipt.v0"}\n',
            (
                b'{"schema":"codehouse.quarantine_receipt.v0",'
                b'"stage":"received","stage":"authorized"}'
            ),
        ):
            digest = hashlib.sha256(malicious).hexdigest()
            path = (
                self.root
                / "receipts"
                / "sha256"
                / digest[:2]
                / digest
            )
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(malicious)
            with self.subTest(malicious=malicious):
                with self.assertRaises(StoreCorruptionError):
                    self.store.read_receipt(digest)

    def test_direct_object_write_is_bounded(self) -> None:
        with self.assertRaises(IntakeLimitError):
            self.store.put_object(
                b"x" * (MAX_INTAKE_ARTIFACT_BYTES + 1)
            )

    def test_fifo_at_object_path_fails_without_blocking(self) -> None:
        digest = "a" * 64
        path = (
            self.root
            / "objects"
            / "sha256"
            / digest[:2]
            / digest
        )
        path.parent.mkdir(parents=True)
        path.unlink(missing_ok=True)
        import os

        os.mkfifo(path)
        with self.assertRaises(StoreCorruptionError):
            self.store.read_object(digest)

    def test_open_root_fd_rejects_late_path_redirection(self) -> None:
        anchored = self.root.with_name("anchored")
        self.root.rename(anchored)
        outside = self.root.with_name("outside")
        outside.mkdir()
        self.root.symlink_to(outside, target_is_directory=True)

        with self.assertRaisesRegex(
            QuarantineError,
            "root namespace changed",
        ):
            self.store.put_object(b"must not be written")
        self.assertEqual(list(anchored.rglob("*")), [])
        self.assertEqual(list(outside.rglob("*")), [])


if __name__ == "__main__":
    unittest.main()
