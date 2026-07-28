from __future__ import annotations

import errno
import hashlib
import json
import multiprocessing
import os
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from codehouse import (
    AdmissionController,
    CapacityPolicy,
    QuarantineError,
    QuarantineStore,
    WriterLockTimeout,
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


def proposal(project: str = "sample-project") -> dict:
    return {
        "schema": "codehouse.contribution.v0",
        "kind": "proposal",
        "created_at": "2026-07-27T00:30:00Z",
        "expires_at": "2026-07-28T00:30:00Z",
        "project": project,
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


def generous_policy() -> CapacityPolicy:
    return CapacityPolicy(
        max_bytes=64 * 1024 * 1024,
        max_objects=10_000,
        max_receipts=40_000,
        max_entries=100_000,
        max_directories=50_000,
    )


def _crash_while_locked(root: str, ready: object) -> None:
    store = QuarantineStore._for_writer(root)
    with store.writer_transaction():
        ready.send("locked")
        ready.close()
        os._exit(0)


def _concurrent_admit(
    root: str,
    policy_values: tuple[int, int, int, int, int],
    envelope: bytes,
    start: object,
    results: object,
) -> None:
    policy = CapacityPolicy(*policy_values)
    start.wait()
    try:
        result = AdmissionController(root, policy).admit(
            envelope,
            now=FIXED_NOW,
        )
        results.put((result.status, result.committed))
    except Exception as exc:  # pragma: no cover - surfaced in parent
        results.put(("error", f"{type(exc).__name__}: {exc}"))


class AdmissionControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "quarantine"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def controller(
        self,
        policy: CapacityPolicy | None = None,
    ) -> AdmissionController:
        return AdmissionController(
            self.root,
            policy or generous_policy(),
        )

    def test_public_quarantine_store_has_no_mutation_authority(self) -> None:
        self.root.mkdir()
        with QuarantineStore(self.root) as store:
            with self.assertRaisesRegex(
                QuarantineError,
                "AdmissionController",
            ):
                store.ingest(raw(proposal()), now=FIXED_NOW)
            with self.assertRaisesRegex(
                QuarantineError,
                "AdmissionController",
            ):
                store.put_object(b"quota bypass")

        report = audit_store(self.root)
        self.assertEqual(report.total_bytes, 0)
        self.assertEqual(report.entry_count, 0)

    def test_valid_and_malformed_submissions_are_both_preserved(self) -> None:
        valid = self.controller().admit(
            raw(proposal()),
            now=FIXED_NOW,
        )
        malformed = self.controller().admit(b"{", now=FIXED_NOW)

        self.assertTrue(valid.committed)
        self.assertEqual(
            valid.ingest_result.final_stage,
            "descriptor_valid",
        )
        self.assertTrue(malformed.committed)
        self.assertEqual(
            malformed.ingest_result.final_stage,
            "needs_repair",
        )
        self.assertTrue(malformed.after.admission_safe)

    def test_implicit_now_is_frozen_across_plan_and_commit(self) -> None:
        result = self.controller().admit(raw(proposal()))

        self.assertTrue(result.committed)
        self.assertEqual(
            result.ingest_result.as_dict(),
            result.plan.ingest_result.as_dict(),
        )

    def test_exact_replay_has_zero_disk_delta(self) -> None:
        controller = self.controller()
        first = controller.admit(raw(proposal()), now=FIXED_NOW)
        second = controller.admit(raw(proposal()), now=FIXED_NOW)

        self.assertTrue(first.committed)
        self.assertTrue(second.committed)
        self.assertEqual(second.plan.committed_bytes, 0)
        self.assertEqual(second.plan.committed_entries, 0)
        self.assertEqual(second.before.as_dict(), second.after.as_dict())

    def test_new_evaluation_time_adds_a_bounded_evidence_branch(self) -> None:
        controller = self.controller()
        first = controller.admit(raw(proposal()), now=FIXED_NOW)
        second = controller.admit(
            raw(proposal()),
            now=FIXED_NOW.replace(hour=2),
        )

        self.assertTrue(second.committed)
        self.assertEqual(
            first.ingest_result.submission_sha256,
            second.ingest_result.submission_sha256,
        )
        self.assertGreater(second.plan.committed_bytes, 0)
        self.assertEqual(second.plan.committed_objects, 0)
        self.assertLessEqual(
            second.plan.committed_bytes,
            second.plan.reserved_bytes,
        )

    def test_capacity_denial_does_not_mutate_store(self) -> None:
        zero = CapacityPolicy(0, 0, 0, 0, 1)
        result = self.controller(zero).admit(
            raw(proposal()),
            now=FIXED_NOW,
        )

        self.assertFalse(result.committed)
        self.assertEqual(result.status, "blocked_capacity")
        self.assertIsNotNone(result.plan)
        report = audit_store(self.root)
        self.assertEqual(report.total_bytes, 0)
        self.assertEqual(report.entry_count, 0)

    def test_zero_directory_policy_does_not_bootstrap_store(self) -> None:
        result = self.controller(CapacityPolicy(0, 0, 0, 0, 0)).admit(
            raw(proposal()),
            now=FIXED_NOW,
        )

        self.assertFalse(result.committed)
        self.assertEqual(result.status, "blocked_capacity")
        self.assertEqual(
            result.reason_codes,
            ("directories_limit_exceeded",),
        )
        self.assertFalse(self.root.exists())
        sidecar = (
            self.root.parent
            / f".{self.root.name}.codehouse-writer.lock"
        )
        self.assertFalse(sidecar.exists())

    def test_exact_reserved_boundary_is_admitted(self) -> None:
        denied = self.controller(CapacityPolicy(0, 0, 0, 0, 1)).admit(
            raw(patch()),
            PATCH,
            now=FIXED_NOW,
        )
        plan = denied.plan
        policy = CapacityPolicy(
            denied.before.total_bytes + plan.reserved_bytes,
            denied.before.object_count + plan.reserved_objects,
            denied.before.receipt_count + plan.reserved_receipts,
            denied.before.entry_count + plan.reserved_entries,
            denied.before.directory_count + plan.reserved_directories,
        )
        admitted = self.controller(policy).admit(
            raw(patch()),
            PATCH,
            now=FIXED_NOW,
        )

        self.assertTrue(admitted.committed)
        self.assertEqual(admitted.status, "admitted")

    def test_every_ingest_branch_stays_within_exact_reservation(self) -> None:
        oversized = b"x" * (8 * 1024 * 1024 + 1)
        cases = (
            (b"{", None),
            (raw(proposal()), None),
            (raw(patch()), PATCH),
            (raw(patch()), None),
            (raw(patch()), b"wrong"),
            (raw(proposal()), PATCH),
            (raw(patch()), oversized),
        )
        for index, (envelope, artifact) in enumerate(cases):
            with self.subTest(index=index):
                root = Path(self.temporary.name) / f"branch-{index}"
                result = AdmissionController(
                    root,
                    generous_policy(),
                ).admit(envelope, artifact, now=FIXED_NOW)
                plan = result.plan
                self.assertTrue(result.committed)
                self.assertLessEqual(
                    plan.committed_bytes,
                    plan.reserved_bytes,
                )
                self.assertLessEqual(
                    plan.committed_entries,
                    plan.reserved_entries,
                )
                self.assertEqual(
                    result.after.total_bytes - result.before.total_bytes,
                    plan.committed_bytes,
                )
                self.assertEqual(
                    result.after.entry_count - result.before.entry_count,
                    plan.committed_entries,
                )

    def test_staging_cleanup_failure_is_not_reported_as_success(self) -> None:
        controller = self.controller()
        original_unlink = os.unlink
        armed = False
        captured_plan = None
        original_build = controller._build_plan

        def build_then_arm(*args, **kwargs):
            nonlocal armed, captured_plan
            captured_plan = original_build(*args, **kwargs)
            armed = True
            return captured_plan

        def fail_live_staging_unlink(path, *args, **kwargs):
            if armed and str(path).startswith(".incoming-"):
                raise OSError(errno.EIO, "injected cleanup failure")
            return original_unlink(path, *args, **kwargs)

        with mock.patch.object(
            controller,
            "_build_plan",
            side_effect=build_then_arm,
        ), mock.patch(
            "codehouse.quarantine.os.unlink",
            side_effect=fail_live_staging_unlink,
        ):
            with self.assertRaisesRegex(
                QuarantineError,
                "staging cleanup failed",
            ):
                controller.admit(raw(proposal()), now=FIXED_NOW)

        report = audit_store(self.root)
        self.assertEqual(report.state, "blocked")
        self.assertTrue(report.unexpected_entries)
        self.assertLessEqual(
            report.total_bytes,
            captured_plan.reserved_bytes,
        )
        self.assertLessEqual(
            report.entry_count,
            captured_plan.reserved_entries,
        )

    def test_retry_repairs_crash_between_each_receipt_and_ref(self) -> None:
        for failed_ref in range(1, 5):
            with self.subTest(failed_ref=failed_ref):
                root = (
                    Path(self.temporary.name)
                    / f"receipt-ref-crash-{failed_ref}"
                )
                store = QuarantineStore._for_writer(root)
                original_write = store._write_once
                ref_count = 0

                def fail_selected_ref(path, data):
                    nonlocal ref_count
                    if path.name.endswith(".ref"):
                        ref_count += 1
                        if ref_count == failed_ref:
                            raise RuntimeError("simulated process death")
                    return original_write(path, data)

                store._write_once = fail_selected_ref
                try:
                    with self.assertRaisesRegex(
                        RuntimeError,
                        "simulated process death",
                    ):
                        store.ingest(
                            raw(patch()),
                            PATCH,
                            now=FIXED_NOW,
                        )
                finally:
                    store.close()
                self.assertFalse(audit_store(root).admission_safe)

                recovered = AdmissionController(
                    root,
                    generous_policy(),
                ).admit(
                    raw(patch()),
                    PATCH,
                    now=FIXED_NOW,
                )
                self.assertTrue(recovered.recovery_performed)
                self.assertTrue(recovered.committed)
                self.assertEqual(
                    recovered.ingest_result.final_stage,
                    "quarantined",
                )
                self.assertTrue(recovered.after.admission_safe)

    def test_retry_repairs_indexed_nonterminal_crash_prefix(self) -> None:
        store = QuarantineStore._for_writer(self.root)
        original_receipt = store._write_receipt
        receipt_count = 0

        def crash_after_second_ref(*args, **kwargs):
            nonlocal receipt_count
            receipt = original_receipt(*args, **kwargs)
            receipt_count += 1
            if receipt_count == 2:
                raise RuntimeError("simulated process death")
            return receipt

        store._write_receipt = crash_after_second_ref
        try:
            with self.assertRaisesRegex(
                RuntimeError,
                "simulated process death",
            ):
                store.ingest(raw(patch()), PATCH, now=FIXED_NOW)
        finally:
            store.close()
        blocked = audit_store(self.root)
        self.assertFalse(blocked.admission_safe)
        self.assertTrue(blocked.incomplete_leaf_receipts)

        recovered = self.controller().admit(
            raw(patch()),
            PATCH,
            now=FIXED_NOW,
        )
        self.assertTrue(recovered.recovery_performed)
        self.assertTrue(recovered.committed)
        self.assertTrue(recovered.after.admission_safe)

    def test_retry_never_repairs_another_submission(self) -> None:
        store = QuarantineStore._for_writer(self.root)
        original_write = store._write_once

        def fail_first_ref(path, data):
            if path.name.endswith(".ref"):
                raise RuntimeError("simulated process death")
            return original_write(path, data)

        store._write_once = fail_first_ref
        try:
            with self.assertRaises(RuntimeError):
                store.ingest(
                    raw(proposal("sample-alpha")),
                    now=FIXED_NOW,
                )
        finally:
            store.close()
        before = audit_store(self.root)

        refused = self.controller().admit(
            raw(proposal("sample-bravo")),
            now=FIXED_NOW,
        )

        self.assertFalse(refused.committed)
        self.assertFalse(refused.recovery_performed)
        self.assertEqual(refused.status, "blocked_audit")
        self.assertEqual(before.as_dict(), audit_store(self.root).as_dict())

    def test_partial_repair_is_disclosed_while_other_submission_blocks(
        self,
    ) -> None:
        def leave_first_receipt_orphan(envelope: bytes) -> None:
            store = QuarantineStore._for_writer(self.root)
            original_write = store._write_once

            def fail_first_ref(path, data):
                if path.name.endswith(".ref"):
                    raise RuntimeError("simulated process death")
                return original_write(path, data)

            store._write_once = fail_first_ref
            try:
                with self.assertRaises(RuntimeError):
                    store.ingest(envelope, now=FIXED_NOW)
            finally:
                store.close()

        alpha = raw(proposal("sample-alpha"))
        bravo = raw(proposal("sample-bravo"))
        leave_first_receipt_orphan(alpha)
        leave_first_receipt_orphan(bravo)
        before = audit_store(self.root)
        self.assertEqual(len(before.orphan_receipts), 2)

        refused = self.controller().admit(alpha, now=FIXED_NOW)
        after = audit_store(self.root)

        self.assertFalse(refused.committed)
        self.assertTrue(refused.recovery_performed)
        self.assertEqual(refused.status, "blocked_audit")
        self.assertGreater(after.entry_count, before.entry_count)
        self.assertEqual(len(after.orphan_receipts), 1)
        self.assertFalse(after.admission_safe)

    def test_two_store_instances_share_one_local_writer_mutex(self) -> None:
        first = QuarantineStore._for_writer(self.root)
        second = QuarantineStore._for_writer(self.root)
        entered = threading.Event()
        release = threading.Event()
        outcome: list[str] = []

        def hold_first() -> None:
            with first.writer_transaction():
                entered.set()
                release.wait(5)

        thread = threading.Thread(target=hold_first)
        thread.start()
        self.assertTrue(entered.wait(5))
        try:
            with self.assertRaises(WriterLockTimeout):
                with second.writer_transaction(timeout=0.01):
                    outcome.append("entered")
        finally:
            release.set()
            thread.join(5)
            first.close()
            second.close()
        self.assertEqual(outcome, [])

    @unittest.skipUnless(hasattr(os, "fork"), "requires os.fork")
    def test_forked_child_cannot_use_inherited_writer_capability(self) -> None:
        store = QuarantineStore._for_writer(self.root)
        read_fd, write_fd = os.pipe()
        try:
            with store.writer_transaction():
                child = os.fork()
                if child == 0:  # pragma: no cover - child process
                    os.close(read_fd)
                    try:
                        store._ingest_locked(
                            raw(proposal()),
                            now=FIXED_NOW,
                        )
                    except QuarantineError as exc:
                        os.write(write_fd, str(exc).encode("utf-8"))
                        os._exit(0)
                    os._exit(7)
                os.close(write_fd)
                message = os.read(read_fd, 4096).decode("utf-8")
                _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertIn("reopened after fork", message)
        finally:
            try:
                os.close(read_fd)
            except OSError:
                pass
            try:
                os.close(write_fd)
            except OSError:
                pass
            store.close()
        self.assertEqual(audit_store(self.root).entry_count, 0)

    def test_process_death_releases_kernel_writer_lock(self) -> None:
        context = multiprocessing.get_context("spawn")
        receiver, sender = context.Pipe(duplex=False)
        process = context.Process(
            target=_crash_while_locked,
            args=(str(self.root), sender),
        )
        process.start()
        sender.close()
        self.assertEqual(receiver.recv(), "locked")
        process.join(10)
        self.assertFalse(process.is_alive())

        result = self.controller().admit(
            raw(proposal()),
            now=FIXED_NOW,
        )
        self.assertTrue(result.committed)

    def test_unsafe_sidecar_is_rejected(self) -> None:
        self.root.mkdir()
        sidecar = (
            self.root.parent
            / f".{self.root.name}.codehouse-writer.lock"
        )
        sidecar.write_text("unsafe", encoding="utf-8")
        sidecar.chmod(0o644)

        with self.assertRaisesRegex(QuarantineError, "lock is unsafe"):
            self.controller().admit(raw(proposal()), now=FIXED_NOW)

    def test_sidecar_symlink_is_rejected(self) -> None:
        self.root.mkdir()
        decoy = self.root.parent / "decoy"
        decoy.write_text("decoy", encoding="utf-8")
        sidecar = (
            self.root.parent
            / f".{self.root.name}.codehouse-writer.lock"
        )
        sidecar.symlink_to(decoy)

        with self.assertRaisesRegex(
            QuarantineError,
            "cannot open quarantine writer lock",
        ):
            self.controller().admit(raw(proposal()), now=FIXED_NOW)
        self.assertEqual(decoy.read_text(encoding="utf-8"), "decoy")

    def test_root_replacement_after_plan_fails_before_live_write(self) -> None:
        controller = self.controller()
        original_build = controller._build_plan
        moved = self.root.with_name("moved-quarantine")

        def build_then_replace(*args, **kwargs):
            plan = original_build(*args, **kwargs)
            self.root.rename(moved)
            self.root.mkdir()
            return plan

        with mock.patch.object(
            controller,
            "_build_plan",
            side_effect=build_then_replace,
        ):
            with self.assertRaisesRegex(
                QuarantineError,
                "root namespace changed",
            ):
                controller.admit(raw(proposal()), now=FIXED_NOW)

        self.assertEqual(audit_store(moved).entry_count, 0)
        self.assertEqual(audit_store(self.root).entry_count, 0)

    def test_parent_replacement_after_plan_fails_before_live_write(self) -> None:
        parent = Path(self.temporary.name) / "live-parent"
        parent.mkdir()
        root = parent / "quarantine"
        moved_parent = parent.with_name("moved-parent")
        controller = AdmissionController(root, generous_policy())
        original_build = controller._build_plan

        def build_then_replace(*args, **kwargs):
            plan = original_build(*args, **kwargs)
            parent.rename(moved_parent)
            parent.mkdir()
            root.mkdir()
            return plan

        with mock.patch.object(
            controller,
            "_build_plan",
            side_effect=build_then_replace,
        ):
            with self.assertRaisesRegex(
                QuarantineError,
                "parent namespace changed",
            ):
                controller.admit(raw(proposal()), now=FIXED_NOW)

        self.assertEqual(
            audit_store(moved_parent / "quarantine").entry_count,
            0,
        )
        self.assertEqual(audit_store(root).entry_count, 0)

    def test_sidecar_replacement_after_plan_fails_before_live_write(self) -> None:
        controller = self.controller()
        original_build = controller._build_plan

        def build_then_replace(*args, **kwargs):
            plan = original_build(*args, **kwargs)
            sidecar = (
                self.root.parent
                / f".{self.root.name}.codehouse-writer.lock"
            )
            sidecar.unlink()
            sidecar.write_bytes(b"replacement")
            sidecar.chmod(0o600)
            return plan

        with mock.patch.object(
            controller,
            "_build_plan",
            side_effect=build_then_replace,
        ):
            with self.assertRaisesRegex(
                QuarantineError,
                "lock namespace changed",
            ):
                controller.admit(raw(proposal()), now=FIXED_NOW)

        self.assertEqual(audit_store(self.root).entry_count, 0)

    def test_failed_final_namespace_check_clears_writer_capability(self) -> None:
        store = QuarantineStore._for_writer(self.root)
        sidecar = (
            self.root.parent
            / f".{self.root.name}.codehouse-writer.lock"
        )
        try:
            with self.assertRaisesRegex(
                QuarantineError,
                "lock namespace changed",
            ):
                with store.writer_transaction():
                    sidecar.unlink()
                    sidecar.write_bytes(b"replacement")
                    sidecar.chmod(0o600)

            self.assertEqual(store._writer_depth, 0)
            self.assertIsNone(store._writer_lock_fd)
            with store.writer_transaction(timeout=0.1):
                store._verify_writer_namespace()
        finally:
            store.close()

    @unittest.skipUnless(hasattr(os, "fork"), "requires os.fork")
    def test_closed_store_fork_hook_cannot_close_reused_descriptors(self) -> None:
        store = QuarantineStore._for_writer(self.root)
        stale_descriptors = {
            store._root_fd,
            *[anchor[0] for anchor in store._directory_anchors],
        }
        store.close()
        read_fd, write_fd = os.pipe()
        self.assertTrue({read_fd, write_fd} & stale_descriptors)
        try:
            child = os.fork()
            if child == 0:  # pragma: no cover - child process
                os.close(read_fd)
                try:
                    os.write(write_fd, b"open")
                except OSError:
                    os._exit(9)
                os._exit(0)
            os.close(write_fd)
            payload = os.read(read_fd, 4)
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(payload, b"open")
        finally:
            try:
                os.close(read_fd)
            except OSError:
                pass
            try:
                os.close(write_fd)
            except OSError:
                pass

    @unittest.skipUnless(
        hasattr(os, "fork") and hasattr(os, "register_at_fork"),
        "requires register_at_fork",
    )
    def test_fork_waits_until_close_finishes_descriptor_lifecycle(self) -> None:
        store = QuarantineStore._for_writer(self.root)
        descriptors = {
            store._root_fd,
            *[anchor[0] for anchor in store._directory_anchors],
        }
        entered_close = threading.Event()
        release_close = threading.Event()
        original_close = os.close
        blocked_once = False

        def blocked_close(descriptor):
            nonlocal blocked_once
            if descriptor in descriptors and not blocked_once:
                blocked_once = True
                entered_close.set()
                if not release_close.wait(timeout=5):
                    raise RuntimeError("test close release timed out")
            return original_close(descriptor)

        def release_after_fork_starts() -> None:
            time.sleep(0.1)
            release_close.set()

        with mock.patch(
            "codehouse.quarantine.os.close",
            side_effect=blocked_close,
        ):
            closer = threading.Thread(target=store.close)
            closer.start()
            self.assertTrue(entered_close.wait(timeout=5))
            releaser = threading.Thread(target=release_after_fork_starts)
            releaser.start()
            child = os.fork()
            if child == 0:  # pragma: no cover - asserted by parent status
                inherited = False
                for descriptor in descriptors:
                    try:
                        os.fstat(descriptor)
                    except OSError as exc:
                        if exc.errno != errno.EBADF:
                            inherited = True
                    else:
                        inherited = True
                os._exit(1 if inherited else 0)
            _, status = os.waitpid(child, 0)
            closer.join(timeout=5)
            releaser.join(timeout=5)

        self.assertFalse(closer.is_alive())
        self.assertFalse(releaser.is_alive())
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status), 0)

    def test_concurrent_processes_cannot_both_spend_one_slot(self) -> None:
        first_envelope = raw(proposal("sample-alpha"))
        second_envelope = raw(proposal("sample-bravo"))
        first_plan = AdmissionController(
            Path(self.temporary.name) / "plan-a",
            CapacityPolicy(0, 0, 0, 0, 1),
        ).admit(first_envelope, now=FIXED_NOW).plan
        second_plan = AdmissionController(
            Path(self.temporary.name) / "plan-b",
            CapacityPolicy(0, 0, 0, 0, 1),
        ).admit(second_envelope, now=FIXED_NOW).plan
        policy = CapacityPolicy(
            max(first_plan.reserved_bytes, second_plan.reserved_bytes),
            max(first_plan.reserved_objects, second_plan.reserved_objects),
            max(first_plan.reserved_receipts, second_plan.reserved_receipts),
            max(first_plan.reserved_entries, second_plan.reserved_entries),
            1 + max(
                first_plan.reserved_directories,
                second_plan.reserved_directories,
            ),
        )
        policy_values = (
            policy.max_bytes,
            policy.max_objects,
            policy.max_receipts,
            policy.max_entries,
            policy.max_directories,
        )
        context = multiprocessing.get_context("spawn")
        start = context.Event()
        results = context.Queue()
        processes = [
            context.Process(
                target=_concurrent_admit,
                args=(
                    str(self.root),
                    policy_values,
                    envelope,
                    start,
                    results,
                ),
            )
            for envelope in (first_envelope, second_envelope)
        ]
        for process in processes:
            process.start()
        start.set()
        outcomes = [results.get(timeout=20) for _ in processes]
        for process in processes:
            process.join(20)
            self.assertFalse(process.is_alive())
            self.assertEqual(process.exitcode, 0)

        self.assertEqual(
            sorted(outcomes),
            [("admitted", True), ("blocked_capacity", False)],
        )
        self.assertTrue(audit_store(self.root).admission_safe)


if __name__ == "__main__":
    unittest.main()
