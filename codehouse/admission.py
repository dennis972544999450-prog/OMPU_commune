from __future__ import annotations

import os
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .envelope import MAX_ENVELOPE_BYTES, SKIP_TEMPORAL
from .quarantine import (
    DEFAULT_WRITER_LOCK_TIMEOUT,
    MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES,
    IngestResult,
    IntakeLimitError,
    QuarantineError,
    QuarantineStore,
)
from .store_budget import (
    AdmissionResult,
    CapacityPolicy,
    StoreAuditReport,
    StoreBudget,
    audit_store,
)

ATOMIC_ADMISSION_SCHEMA = "codehouse.atomic_admission.v0"


class AdmissionIntegrityError(QuarantineError):
    pass


@dataclass(frozen=True)
class AdmissionPlan:
    ingest_result: IngestResult
    committed_bytes: int
    committed_objects: int
    committed_receipts: int
    committed_entries: int
    committed_directories: int
    reserved_bytes: int
    reserved_objects: int
    reserved_receipts: int
    reserved_entries: int
    reserved_directories: int
    new_files: tuple[str, ...]
    new_directories: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "committed": {
                "bytes": self.committed_bytes,
                "objects": self.committed_objects,
                "receipts": self.committed_receipts,
                "entries": self.committed_entries,
                "directories": self.committed_directories,
            },
            "reserved": {
                "bytes": self.reserved_bytes,
                "objects": self.reserved_objects,
                "receipts": self.reserved_receipts,
                "entries": self.reserved_entries,
                "directories": self.reserved_directories,
            },
            "new_file_count": len(self.new_files),
            "new_directory_count": len(self.new_directories),
            "predicted_final_stage": self.ingest_result.final_stage,
        }


@dataclass(frozen=True)
class AtomicAdmissionResult:
    committed: bool
    recovery_performed: bool
    status: str
    reason_codes: tuple[str, ...]
    decision: AdmissionResult
    plan: AdmissionPlan | None
    ingest_result: IngestResult | None
    before: StoreAuditReport
    after: StoreAuditReport | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": ATOMIC_ADMISSION_SCHEMA,
            "committed": self.committed,
            "recovery_performed": self.recovery_performed,
            "status": self.status,
            "reason_codes": list(self.reason_codes),
            "decision": self.decision.as_dict(),
            "plan": self.plan.as_dict() if self.plan is not None else None,
            "ingest": (
                self.ingest_result.as_dict()
                if self.ingest_result is not None
                else None
            ),
            "before": self.before.as_dict(),
            "after": self.after.as_dict() if self.after is not None else None,
        }


@dataclass(frozen=True)
class _TreeSnapshot:
    files: dict[str, int]
    directories: frozenset[str]


def _freeze_evaluation_time(
    now: datetime | object | None,
) -> datetime | object:
    if now is SKIP_TEMPORAL:
        return SKIP_TEMPORAL
    if now is None:
        return datetime.now(timezone.utc)
    if (
        not isinstance(now, datetime)
        or now.tzinfo is None
        or now.utcoffset() is None
    ):
        raise QuarantineError(
            "validation time must be timezone-aware or SKIP_TEMPORAL"
        )
    return now.astimezone(timezone.utc)


def _validate_input(envelope_raw: bytes, artifact: bytes | None) -> None:
    if not isinstance(envelope_raw, bytes):
        raise QuarantineError("envelope input must be bytes")
    if len(envelope_raw) > MAX_ENVELOPE_BYTES:
        raise IntakeLimitError("envelope exceeds the intake byte limit")
    if artifact is not None and not isinstance(artifact, bytes):
        raise QuarantineError("artifact input must be bytes or null")
    if (
        artifact is not None
        and len(artifact) > MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES
    ):
        raise IntakeLimitError(
            "artifact exceeds the intake evidence byte limit"
        )


def _snapshot_tree(root: Path) -> _TreeSnapshot:
    try:
        root_mode = root.lstat().st_mode
    except OSError as exc:
        raise AdmissionIntegrityError(
            "cannot inspect admission planning root"
        ) from exc
    if stat.S_ISLNK(root_mode) or not stat.S_ISDIR(root_mode):
        raise AdmissionIntegrityError(
            "admission planning root is not a real directory"
        )

    files: dict[str, int] = {}
    directories: set[str] = set()
    for directory, child_directories, child_files in os.walk(
        root,
        topdown=True,
        followlinks=False,
    ):
        directory_path = Path(directory)
        child_directories.sort()
        child_files.sort()
        for name in child_directories:
            path = directory_path / name
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(
                metadata.st_mode
            ):
                raise AdmissionIntegrityError(
                    "admission tree contains an unsafe directory"
                )
            directories.add(path.relative_to(root).as_posix())
        for name in child_files:
            path = directory_path / name
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(
                metadata.st_mode
            ):
                raise AdmissionIntegrityError(
                    "admission tree contains an unsafe file"
                )
            files[path.relative_to(root).as_posix()] = metadata.st_size
    return _TreeSnapshot(
        files=files,
        directories=frozenset(directories),
    )


def _read_regular(path: Path, expected_size: int) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise AdmissionIntegrityError(
            "cannot read admission comparison file"
        ) from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size:
            raise AdmissionIntegrityError(
                "admission comparison file changed"
            )
        chunks: list[bytes] = []
        remaining = expected_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise AdmissionIntegrityError(
                    "admission comparison file is truncated"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise AdmissionIntegrityError(
                "admission comparison file grew"
            )
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
        ):
            raise AdmissionIntegrityError(
                "admission comparison file changed"
            )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _is_object_path(relative: str) -> bool:
    parts = relative.split("/")
    return (
        len(parts) == 4
        and parts[0] == "objects"
        and parts[1] == "sha256"
    )


def _is_receipt_path(relative: str) -> bool:
    parts = relative.split("/")
    return (
        len(parts) == 4
        and parts[0] == "receipts"
        and parts[1] == "sha256"
    )


def _delta(before: StoreAuditReport, after: StoreAuditReport) -> tuple[int, ...]:
    return (
        after.total_bytes - before.total_bytes,
        after.object_count - before.object_count,
        after.receipt_count - before.receipt_count,
        after.entry_count - before.entry_count,
        after.directory_count - before.directory_count,
    )


class AdmissionController:
    """One cooperative audit-plan-reserve-ingest transaction."""

    def __init__(
        self,
        root: Path | str,
        policy: CapacityPolicy,
        *,
        lock_timeout: float | None = DEFAULT_WRITER_LOCK_TIMEOUT,
    ):
        if not isinstance(policy, CapacityPolicy):
            raise TypeError("policy must be a CapacityPolicy")
        self.root = Path(root)
        self.policy = policy
        self.lock_timeout = lock_timeout

    def _build_plan(
        self,
        envelope_raw: bytes,
        artifact: bytes | None,
        *,
        now: datetime | object,
        live_root: Path,
    ) -> AdmissionPlan:
        with tempfile.TemporaryDirectory(
            prefix="codehouse-admission-plan-"
        ) as temporary:
            shadow_root = Path(temporary) / "quarantine"
            with QuarantineStore._for_writer(shadow_root) as shadow:
                predicted = shadow.ingest(
                    envelope_raw,
                    artifact,
                    now=now,
                )
            shadow_tree = _snapshot_tree(shadow_root)
            live_tree = _snapshot_tree(live_root)

            new_files: list[str] = []
            for relative, size in sorted(shadow_tree.files.items()):
                live_size = live_tree.files.get(relative)
                if live_size is None:
                    new_files.append(relative)
                    continue
                if live_size != size:
                    raise AdmissionIntegrityError(
                        "live canonical file conflicts with admission plan"
                    )
                shadow_bytes = _read_regular(
                    shadow_root / relative,
                    size,
                )
                live_bytes = _read_regular(
                    live_root / relative,
                    size,
                )
                if shadow_bytes != live_bytes:
                    raise AdmissionIntegrityError(
                        "live canonical bytes conflict with admission plan"
                    )

            new_directories = tuple(
                sorted(
                    shadow_tree.directories
                    - live_tree.directories
                )
            )
            new_files_tuple = tuple(new_files)
            committed_bytes = sum(
                shadow_tree.files[relative]
                for relative in new_files_tuple
            )
            committed_objects = sum(
                _is_object_path(relative)
                for relative in new_files_tuple
            )
            committed_receipts = sum(
                _is_receipt_path(relative)
                for relative in new_files_tuple
            )
            committed_entries = (
                len(new_files_tuple) + len(new_directories)
            )

            # Every absent canonical file is committed through one hard-linked
            # staging name. If cleanup fails, both names are path-counted.
            return AdmissionPlan(
                ingest_result=predicted,
                committed_bytes=committed_bytes,
                committed_objects=committed_objects,
                committed_receipts=committed_receipts,
                committed_entries=committed_entries,
                committed_directories=len(new_directories),
                reserved_bytes=2 * committed_bytes,
                reserved_objects=committed_objects,
                reserved_receipts=committed_receipts,
                reserved_entries=(
                    2 * len(new_files_tuple) + len(new_directories)
                ),
                reserved_directories=len(new_directories),
                new_files=new_files_tuple,
                new_directories=new_directories,
            )

    @staticmethod
    def _assert_failure_within_reservation(
        before: StoreAuditReport,
        after: StoreAuditReport,
        plan: AdmissionPlan,
    ) -> None:
        actual = _delta(before, after)
        reserved = (
            plan.reserved_bytes,
            plan.reserved_objects,
            plan.reserved_receipts,
            plan.reserved_entries,
            plan.reserved_directories,
        )
        if any(value < 0 for value in actual) or any(
            value > limit
            for value, limit in zip(actual, reserved)
        ):
            raise AdmissionIntegrityError(
                "failed admission exceeded its reserved capacity"
            )

    def _assert_success(
        self,
        before: StoreAuditReport,
        after: StoreAuditReport,
        plan: AdmissionPlan,
        actual_result: IngestResult,
    ) -> None:
        if actual_result.as_dict() != plan.ingest_result.as_dict():
            raise AdmissionIntegrityError(
                "admission result diverged from its exact plan"
            )
        expected = (
            plan.committed_bytes,
            plan.committed_objects,
            plan.committed_receipts,
            plan.committed_entries,
            plan.committed_directories,
        )
        if _delta(before, after) != expected:
            raise AdmissionIntegrityError(
                "admission disk delta diverged from its exact plan"
            )
        if not after.admission_safe:
            raise AdmissionIntegrityError(
                "admission postflight is not admission-safe"
            )
        if (
            after.total_bytes > self.policy.max_bytes
            or after.object_count > self.policy.max_objects
            or after.receipt_count > self.policy.max_receipts
            or after.entry_count > self.policy.max_entries
            or after.directory_count > self.policy.max_directories
        ):
            raise AdmissionIntegrityError(
                "admission postflight exceeds capacity policy"
            )

    @staticmethod
    def _receipt_evaluation(
        store: QuarantineStore,
        receipt_digest: str,
        fallback: datetime | object,
    ) -> datetime | object:
        current: str | None = receipt_digest
        visited: set[str] = set()
        while current is not None and current not in visited:
            visited.add(current)
            receipt = store.read_receipt(current)
            temporal = receipt.get("temporal_validation")
            evaluated_at = receipt.get("evaluated_at")
            if temporal == "skipped" and evaluated_at is None:
                return SKIP_TEMPORAL
            if (
                temporal == "checked"
                and isinstance(evaluated_at, str)
                and evaluated_at.endswith("Z")
            ):
                try:
                    return datetime.fromisoformat(
                        evaluated_at[:-1] + "+00:00"
                    ).astimezone(timezone.utc)
                except ValueError as exc:
                    raise AdmissionIntegrityError(
                        "interrupted receipt has an invalid evaluation time"
                    ) from exc
            parent = receipt["parent_receipt_sha256"]
            current = parent if isinstance(parent, str) else None
        return fallback

    def _repair_interrupted_submission(
        self,
        store: QuarantineStore,
        report: StoreAuditReport,
        budget: StoreBudget,
        envelope_raw: bytes,
        artifact: bytes | None,
        *,
        now: datetime | object,
        live_root: Path,
    ) -> tuple[bool, StoreAuditReport]:
        allowed_issues = {
            "leaf_incomplete",
            "orphan_leaf_incomplete",
            "orphan_receipt",
        }
        if not report.issues or any(
            issue.code not in allowed_issues
            for issue in report.issues
        ):
            return False, report

        initial_plan = self._build_plan(
            envelope_raw,
            artifact,
            now=now,
            live_root=live_root,
        )
        submission = initial_plan.ingest_result.submission_sha256
        candidates = set(report.orphan_receipts) | set(
            report.incomplete_leaf_receipts
        )
        evaluations: dict[str, datetime | object] = {}
        for digest in sorted(candidates):
            receipt = store.read_receipt(digest)
            if receipt["submission_sha256"] != submission:
                continue
            evaluation = self._receipt_evaluation(
                store,
                digest,
                now,
            )
            key = (
                "skip"
                if evaluation is SKIP_TEMPORAL
                else evaluation.isoformat()
            )
            evaluations[key] = evaluation
        if not evaluations:
            return False, report

        repaired = False
        for key in sorted(evaluations):
            evaluation = evaluations[key]
            plan = self._build_plan(
                envelope_raw,
                artifact,
                now=evaluation,
                live_root=live_root,
            )
            decision = budget.assess(
                report,
                plan.reserved_bytes,
                plan.reserved_objects,
                plan.reserved_receipts,
                extra_entries=plan.reserved_entries,
                extra_directories=plan.reserved_directories,
                require_admission_safe=False,
            )
            if not decision.allowed:
                return repaired, report
            store._verify_writer_namespace()
            try:
                store._ingest_locked(
                    envelope_raw,
                    artifact,
                    now=evaluation,
                )
                store._verify_writer_namespace()
            except Exception:
                after_failure = audit_store(live_root)
                self._assert_failure_within_reservation(
                    report,
                    after_failure,
                    plan,
                )
                raise
            following = audit_store(live_root)
            self._assert_failure_within_reservation(
                report,
                following,
                plan,
            )
            report = following
            repaired = True
            if report.admission_safe:
                return True, report
        return repaired, report

    def admit(
        self,
        envelope_raw: bytes,
        artifact: bytes | None = None,
        *,
        now: datetime | object | None = None,
    ) -> AtomicAdmissionResult:
        _validate_input(envelope_raw, artifact)
        frozen_now = _freeze_evaluation_time(now)
        if (
            not self.root.exists()
            and not self.root.is_symlink()
            and self.policy.max_directories < 1
        ):
            before = audit_store(self.root)
            decision = AdmissionResult(
                allowed=False,
                status="blocked_capacity",
                reason_codes=("directories_limit_exceeded",),
                current_bytes=before.total_bytes,
                current_objects=before.object_count,
                current_receipts=before.receipt_count,
                current_entries=before.entry_count,
                current_directories=before.directory_count,
                projected_bytes=before.total_bytes,
                projected_objects=before.object_count,
                projected_receipts=before.receipt_count,
                projected_entries=before.entry_count,
                projected_directories=before.directory_count + 1,
                policy=self.policy,
                audit=before,
            )
            return AtomicAdmissionResult(
                committed=False,
                recovery_performed=False,
                status=decision.status,
                reason_codes=decision.reason_codes,
                decision=decision,
                plan=None,
                ingest_result=None,
                before=before,
                after=None,
            )

        with QuarantineStore._for_writer(self.root) as store:
            live_root = store.root
            budget = StoreBudget(live_root, self.policy)
            with store.writer_transaction(timeout=self.lock_timeout):
                before = audit_store(live_root)
                recovery_performed = False
                if not before.admission_safe:
                    (
                        recovery_performed,
                        before,
                    ) = self._repair_interrupted_submission(
                        store,
                        before,
                        budget,
                        envelope_raw,
                        artifact,
                        now=frozen_now,
                        live_root=live_root,
                    )
                if not before.admission_safe:
                    decision = budget.assess(
                        before,
                        0,
                        0,
                        0,
                        extra_entries=0,
                        extra_directories=0,
                    )
                    return AtomicAdmissionResult(
                        committed=False,
                        recovery_performed=recovery_performed,
                        status=decision.status,
                        reason_codes=decision.reason_codes,
                        decision=decision,
                        plan=None,
                        ingest_result=None,
                        before=before,
                        after=None,
                    )

                plan = self._build_plan(
                    envelope_raw,
                    artifact,
                    now=frozen_now,
                    live_root=live_root,
                )
                store._verify_writer_namespace()
                decision = budget.assess(
                    before,
                    plan.reserved_bytes,
                    plan.reserved_objects,
                    plan.reserved_receipts,
                    extra_entries=plan.reserved_entries,
                    extra_directories=plan.reserved_directories,
                )
                if not decision.allowed:
                    return AtomicAdmissionResult(
                        committed=False,
                        recovery_performed=recovery_performed,
                        status=decision.status,
                        reason_codes=decision.reason_codes,
                        decision=decision,
                        plan=plan,
                        ingest_result=None,
                        before=before,
                        after=None,
                    )

                try:
                    store._verify_writer_namespace()
                    actual_result = store._ingest_locked(
                        envelope_raw,
                        artifact,
                        now=frozen_now,
                    )
                    store._verify_writer_namespace()
                except Exception:
                    after_failure = audit_store(live_root)
                    self._assert_failure_within_reservation(
                        before,
                        after_failure,
                        plan,
                    )
                    raise

                after = audit_store(live_root)
                self._assert_success(
                    before,
                    after,
                    plan,
                    actual_result,
                )
                return AtomicAdmissionResult(
                    committed=True,
                    recovery_performed=recovery_performed,
                    status="admitted",
                    reason_codes=(),
                    decision=decision,
                    plan=plan,
                    ingest_result=actual_result,
                    before=before,
                    after=after,
                )
