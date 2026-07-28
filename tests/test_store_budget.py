from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import codehouse.quarantine as quarantine_module
from codehouse.quarantine import QuarantineStore
from codehouse.store_budget import (
    CapacityPolicy,
    StoreBudget,
    audit_store,
)

FIXED_NOW = datetime(2026, 7, 27, 1, 0, tzinfo=timezone.utc)
BASE_REVISION = "0123456789abcdef0123456789abcdef01234567"
PATCH = (
    b"diff --git a/a.txt b/a.txt\n"
    b"--- a/a.txt\n"
    b"+++ b/a.txt\n"
    b"@@ -1 +1 @@\n"
    b"-old\n"
    b"+new\n"
)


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


def raw(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


class StoreBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "quarantine"
        self.store = QuarantineStore._for_writer(self.root)

    def tearDown(self) -> None:
        self.store.close()
        self.temporary.cleanup()

    def generous_budget(self) -> StoreBudget:
        return StoreBudget(
            self.root,
            CapacityPolicy(
                max_bytes=64 * 1024 * 1024,
                max_objects=1000,
                max_receipts=1000,
                max_entries=10000,
                max_directories=5000,
            ),
        )

    def object_path(self, digest: str) -> Path:
        return (
            self.root
            / "objects"
            / "sha256"
            / digest[:2]
            / digest
        )

    def receipt_path(self, digest: str) -> Path:
        return (
            self.root
            / "receipts"
            / "sha256"
            / digest[:2]
            / digest
        )

    def test_audit_counts_and_verifies_every_indexed_leaf(self) -> None:
        first = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        second = self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)

        report = audit_store(self.root)

        self.assertTrue(report.complete)
        self.assertEqual(report.state, "healthy")
        self.assertEqual(report.object_count, 3)
        self.assertEqual(report.receipt_count, 6)
        self.assertEqual(report.index_ref_count, 6)
        self.assertEqual(
            report.indexed_leaf_receipts,
            tuple(
                sorted(
                    (
                        first.receipts[-1].sha256,
                        second.receipts[-1].sha256,
                    )
                )
            ),
        )
        self.assertEqual(
            report.verified_leaf_receipts,
            report.indexed_leaf_receipts,
        )
        self.assertEqual(report.incomplete_leaf_receipts, ())
        self.assertEqual(report.failed_leaf_receipts, ())
        self.assertEqual(report.orphan_objects, ())
        self.assertEqual(report.orphan_receipts, ())
        self.assertEqual(report.other_bytes, 0)
        self.assertEqual(
            report.total_bytes,
            sum(
                path.stat().st_size
                for path in self.root.rglob("*")
                if path.is_file()
            ),
        )

    def test_report_is_deterministic(self) -> None:
        self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)

        first = audit_store(self.root).as_dict()
        second = audit_store(self.root).as_dict()

        self.assertEqual(first, second)

    def test_each_indexed_leaf_is_verified_by_quarantine_store(self) -> None:
        first = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        second = self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)
        expected_leaves = {
            first.receipts[-1].sha256,
            second.receipts[-1].sha256,
        }
        original = QuarantineStore.verify_chain
        verified: list[tuple[str, ...]] = []

        def record_chain(store, receipt_digests, **kwargs):
            verified.append(tuple(receipt_digests))
            return original(store, receipt_digests, **kwargs)

        with mock.patch.object(
            QuarantineStore,
            "verify_chain",
            new=record_chain,
        ):
            report = audit_store(self.root)

        self.assertEqual(
            {chain[-1] for chain in verified},
            expected_leaves,
        )
        self.assertEqual(len(verified), len(expected_leaves))
        self.assertEqual(
            set(report.verified_leaf_receipts),
            expected_leaves,
        )

    def test_branched_submission_verifies_both_leaves(self) -> None:
        envelope = raw(proposal())
        first = self.store.ingest(envelope, now=FIXED_NOW)
        second = self.store.ingest(
            envelope,
            now=FIXED_NOW.replace(hour=2),
        )

        report = audit_store(self.root)

        expected = tuple(
            sorted(
                (
                    first.receipts[-1].sha256,
                    second.receipts[-1].sha256,
                )
            )
        )
        self.assertNotEqual(expected[0], expected[1])
        self.assertEqual(report.indexed_leaf_receipts, expected)
        self.assertEqual(report.verified_leaf_receipts, expected)
        self.assertEqual(report.state, "healthy")

    def test_audit_is_read_only(self) -> None:
        self.store.ingest(raw(patch()), PATCH, now=FIXED_NOW)

        def snapshot() -> tuple[tuple[str, bytes], ...]:
            return tuple(
                sorted(
                    (
                        str(path.relative_to(self.root)),
                        path.read_bytes(),
                    )
                    for path in self.root.rglob("*")
                    if path.is_file()
                )
            )

        before = snapshot()
        audit_store(self.root)
        after = snapshot()

        self.assertEqual(after, before)

    def test_orphans_are_scars_and_do_not_block_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        submission_root = (
            self.root
            / "submissions"
            / "sha256"
            / result.submission_sha256[:2]
            / result.submission_sha256
        )
        shutil.rmtree(submission_root)

        report = audit_store(self.root)
        decision = self.generous_budget().can_admit(
            1,
            1,
            1,
            extra_entries=2,
            extra_directories=1,
        )

        self.assertEqual(report.state, "healthy_with_scars")
        self.assertEqual(report.orphan_objects, ())
        self.assertEqual(
            report.orphan_receipts,
            tuple(sorted(receipt.sha256 for receipt in result.receipts)),
        )
        self.assertEqual(
            report.verified_orphan_receipts,
            report.orphan_receipts,
        )
        self.assertEqual(report.incomplete_orphan_receipts, ())
        self.assertEqual(report.corrupt_orphan_receipts, ())
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.status, "admit")

    def test_orphan_chain_with_missing_object_blocks_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        submission_root = (
            self.root
            / "submissions"
            / "sha256"
            / result.submission_sha256[:2]
            / result.submission_sha256
        )
        shutil.rmtree(submission_root)
        self.object_path(result.envelope_object.sha256).unlink()

        report = audit_store(self.root)
        decision = self.generous_budget().can_admit(
            0, 0, 0, extra_entries=0, extra_directories=0
        )

        self.assertEqual(report.state, "blocked")
        self.assertEqual(
            report.missing_objects,
            (result.envelope_object.sha256,),
        )
        self.assertTrue(report.corrupt_orphan_receipts)
        self.assertFalse(decision.allowed)

    def test_disconnected_orphan_receipt_blocks_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        submission_root = (
            self.root
            / "submissions"
            / "sha256"
            / result.submission_sha256[:2]
            / result.submission_sha256
        )
        shutil.rmtree(submission_root)
        self.receipt_path(result.receipts[0].sha256).unlink()

        report = audit_store(self.root)

        self.assertEqual(report.state, "blocked")
        self.assertIn(
            result.receipts[-1].sha256,
            report.corrupt_orphan_receipts,
        )
        self.assertFalse(
            self.generous_budget().can_admit(
                0, 0, 0, extra_entries=0, extra_directories=0
            ).allowed
        )

    def test_missing_referenced_object_blocks_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        self.object_path(result.envelope_object.sha256).unlink()

        report = audit_store(self.root)
        decision = self.generous_budget().can_admit(
            0, 0, 0, extra_entries=0, extra_directories=0
        )

        self.assertEqual(report.state, "blocked")
        self.assertEqual(
            report.missing_objects,
            (result.envelope_object.sha256,),
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, "blocked_audit")

    def test_missing_referenced_receipt_blocks_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        missing = result.receipts[-1].sha256
        self.receipt_path(missing).unlink()

        report = audit_store(self.root)
        decision = self.generous_budget().can_admit(
            0, 0, 0, extra_entries=0, extra_directories=0
        )

        self.assertEqual(report.state, "blocked")
        self.assertEqual(report.missing_receipts, (missing,))
        self.assertFalse(decision.allowed)

    def test_corrupt_object_blocks_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        path = self.object_path(result.envelope_object.sha256)
        original = path.read_bytes()
        path.write_bytes(b"x" * len(original))

        report = audit_store(self.root)
        decision = self.generous_budget().can_admit(
            0, 0, 0, extra_entries=0, extra_directories=0
        )

        self.assertEqual(
            report.corrupt_objects,
            (result.envelope_object.sha256,),
        )
        self.assertEqual(report.state, "blocked")
        self.assertFalse(decision.allowed)

    def test_corrupt_receipt_and_ref_each_block_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        receipt = result.receipts[-1].sha256
        receipt_path = self.receipt_path(receipt)
        original = receipt_path.read_bytes()
        receipt_path.write_bytes(b"x" * len(original))

        receipt_report = audit_store(self.root)

        self.assertIn(receipt, receipt_report.corrupt_receipts)
        self.assertEqual(receipt_report.state, "blocked")

        receipt_path.write_bytes(original)
        ref_path = (
            self.root
            / "submissions"
            / "sha256"
            / result.submission_sha256[:2]
            / result.submission_sha256
            / "receipts"
            / f"{receipt}.ref"
        )
        ref_path.write_text("0" * 64 + "\n", encoding="ascii")

        ref_report = audit_store(self.root)

        self.assertEqual(
            ref_report.corrupt_refs,
            (str(ref_path.relative_to(self.root)),),
        )
        self.assertEqual(ref_report.state, "blocked")
        self.assertFalse(
            self.generous_budget().can_admit(
                0, 0, 0, extra_entries=0, extra_directories=0
            ).allowed
        )

    def test_impossible_over_evidence_receipt_blocks_restart_audit(self) -> None:
        envelope_raw = b"{}"
        with self.store.writer_transaction():
            envelope_object = self.store.put_object(envelope_raw)
            artifact_input = {
                "status": "rejected_limit",
                "sha256": "a" * 64,
                "size_bytes": (
                    quarantine_module.MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES + 1
                ),
            }
            submission = quarantine_module._intake_attempt_digest(
                envelope_object,
                artifact_input,
            )
            received = {
                "schema": quarantine_module.QUARANTINE_RECEIPT_SCHEMA,
                "stage": "received",
                "submission_sha256": submission,
                "parent_receipt_sha256": None,
                "envelope_object": envelope_object.as_dict(),
                "artifact_input": artifact_input,
            }
            received_raw = quarantine_module._canonical_json_bytes(received)
            received_digest = hashlib.sha256(received_raw).hexdigest()
            repair = {
                "schema": quarantine_module.QUARANTINE_RECEIPT_SCHEMA,
                "stage": "needs_repair",
                "submission_sha256": submission,
                "parent_receipt_sha256": received_digest,
                "phase": "descriptor",
                "diagnostic_code": "descriptor_invalid",
                "temporal_validation": "checked",
                "evaluated_at": "2026-07-27T01:00:00Z",
            }
            repair_raw = quarantine_module._canonical_json_bytes(repair)
            repair_digest = hashlib.sha256(repair_raw).hexdigest()

            for digest, receipt_raw in (
                (received_digest, received_raw),
                (repair_digest, repair_raw),
            ):
                self.store._write_once(
                    self.store._receipt_path(digest),
                    receipt_raw,
                )
                self.store._write_once(
                    self.store._submission_receipt_ref(
                        submission,
                        digest,
                    ),
                    (digest + "\n").encode("ascii"),
                )

        report = audit_store(self.root)

        self.assertFalse(report.admission_safe)
        self.assertIn(
            "receipt_corrupt",
            {issue.code for issue in report.issues},
        )

    def test_symlink_is_never_followed_and_blocks_admission(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        path = self.object_path(result.envelope_object.sha256)
        outside = Path(self.temporary.name) / "outside"
        outside.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(outside)

        report = audit_store(self.root)

        self.assertIn(
            str(path.relative_to(self.root)),
            report.unsafe_entries,
        )
        self.assertIn(
            result.envelope_object.sha256,
            report.missing_objects,
        )
        self.assertEqual(report.state, "blocked")
        self.assertFalse(
            self.generous_budget().can_admit(
                0, 0, 0, extra_entries=0, extra_directories=0
            ).allowed
        )

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires mkfifo")
    def test_non_regular_entry_blocks_admission(self) -> None:
        directory = self.root / "objects" / "sha256" / "aa"
        directory.mkdir(parents=True)
        fifo = directory / ("a" * 64)
        os.mkfifo(fifo)

        report = audit_store(self.root)

        self.assertIn(
            str(fifo.relative_to(self.root)),
            report.unsafe_entries,
        )
        self.assertEqual(report.state, "blocked")
        self.assertFalse(
            self.generous_budget().can_admit(
                0, 0, 0, extra_entries=0, extra_directories=0
            ).allowed
        )

    def test_incomplete_leaf_fails_closed(self) -> None:
        result = self.store.ingest(raw(proposal()), now=FIXED_NOW)
        leaf = result.receipts[-1].sha256
        ref = (
            self.root
            / "submissions"
            / "sha256"
            / result.submission_sha256[:2]
            / result.submission_sha256
            / "receipts"
            / f"{leaf}.ref"
        )
        ref.unlink()

        report = audit_store(self.root)

        self.assertEqual(
            report.incomplete_leaf_receipts,
            (result.receipts[0].sha256,),
        )
        self.assertEqual(report.state, "blocked")
        self.assertFalse(
            self.generous_budget().can_admit(
                0, 0, 0, extra_entries=0, extra_directories=0
            ).allowed
        )

    def test_exact_capacity_boundary_is_admitted(self) -> None:
        self.store.ingest(raw(proposal()), now=FIXED_NOW)
        report = audit_store(self.root)
        exact = StoreBudget(
            self.root,
            CapacityPolicy(
                max_bytes=report.total_bytes + 11,
                max_objects=report.object_count + 2,
                max_receipts=report.receipt_count + 3,
                max_entries=report.entry_count + 4,
                max_directories=report.directory_count + 1,
            ),
        )

        admitted = exact.can_admit(
            11,
            2,
            3,
            extra_entries=4,
            extra_directories=1,
        )
        over = exact.can_admit(
            12,
            2,
            3,
            extra_entries=4,
            extra_directories=1,
        )

        self.assertTrue(admitted.allowed)
        self.assertEqual(admitted.status, "admit")
        self.assertFalse(over.allowed)
        self.assertEqual(over.status, "blocked_capacity")
        self.assertEqual(
            over.reason_codes,
            ("bytes_limit_exceeded",),
        )

    def test_all_capacity_dimensions_are_reported(self) -> None:
        self.store.ingest(raw(proposal()), now=FIXED_NOW)
        report = audit_store(self.root)
        budget = StoreBudget(
            self.root,
            CapacityPolicy(
                max_bytes=report.total_bytes,
                max_objects=report.object_count,
                max_receipts=report.receipt_count,
                max_entries=report.entry_count,
                max_directories=report.directory_count,
            ),
        )

        decision = budget.can_admit(
            1,
            1,
            1,
            extra_entries=1,
            extra_directories=1,
        )

        self.assertEqual(
            decision.reason_codes,
            (
                "bytes_limit_exceeded",
                "objects_limit_exceeded",
                "receipts_limit_exceeded",
                "entries_limit_exceeded",
                "directories_limit_exceeded",
            ),
        )

    def test_invalid_projection_is_an_operational_denial(self) -> None:
        decision = self.generous_budget().can_admit(
            -1,
            True,
            0,
            extra_entries=0,
            extra_directories=0,
        )

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, "blocked_request")
        self.assertEqual(
            decision.reason_codes,
            ("invalid_extra_capacity",),
        )
        self.assertIsNone(decision.projected_bytes)

    def test_missing_root_is_reported_without_creating_it(self) -> None:
        self.store.close()
        shutil.rmtree(self.root)

        report = audit_store(self.root)
        decision = self.generous_budget().can_admit(
            0, 0, 0, extra_entries=0, extra_directories=0
        )

        self.assertFalse(self.root.exists())
        self.assertFalse(report.complete)
        self.assertEqual(report.state, "blocked")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.status, "blocked_audit")

    def test_root_removed_after_inventory_is_not_recreated(self) -> None:
        self.store.ingest(raw(proposal()), now=FIXED_NOW)
        from codehouse import store_budget as module

        original_scan = module._scan_store

        def scan_then_remove(root):
            inventory, root_fd = original_scan(root)
            shutil.rmtree(root)
            return inventory, root_fd

        with mock.patch.object(
            module,
            "_scan_store",
            side_effect=scan_then_remove,
        ):
            report = audit_store(self.root)

        self.assertEqual(report.state, "blocked")
        self.assertFalse(self.root.exists())

    def test_unknown_deep_subtree_is_a_structured_blocker(self) -> None:
        unknown = self.root / "unknown"
        unknown.mkdir()
        current_fd = os.open(unknown, os.O_RDONLY)
        try:
            for _ in range(150):
                os.mkdir("x", dir_fd=current_fd)
                following = os.open(
                    "x",
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                    dir_fd=current_fd,
                )
                os.close(current_fd)
                current_fd = following
        finally:
            os.close(current_fd)

        previous_limit = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(100)
            report = audit_store(self.root)
        finally:
            sys.setrecursionlimit(previous_limit)

        self.assertEqual(report.state, "blocked")
        self.assertIn("unknown", report.unexpected_entries)

    def test_empty_canonical_directories_count_against_capacity(self) -> None:
        for index in range(20):
            digest = f"{index:02x}" + ("0" * 62)
            (
                self.root
                / "submissions"
                / "sha256"
                / digest[:2]
                / digest
            ).mkdir(parents=True)

        report = audit_store(self.root)
        budget = StoreBudget(
            self.root,
            CapacityPolicy(
                max_bytes=report.total_bytes,
                max_objects=report.object_count,
                max_receipts=report.receipt_count,
                max_entries=report.entry_count - 1,
                max_directories=report.directory_count - 1,
            ),
        )
        decision = budget.can_admit(
            0,
            0,
            0,
            extra_entries=0,
            extra_directories=0,
        )

        self.assertEqual(report.state, "healthy")
        self.assertGreaterEqual(report.directory_count, 43)
        self.assertFalse(decision.allowed)
        self.assertEqual(
            decision.reason_codes,
            (
                "entries_limit_exceeded",
                "directories_limit_exceeded",
            ),
        )


if __name__ == "__main__":
    unittest.main()
