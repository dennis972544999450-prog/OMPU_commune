from __future__ import annotations

import fcntl
import errno
import hashlib
import json
import math
import os
import secrets
import stat
import threading
import time
import weakref
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .envelope import (
    MAX_ENVELOPE_BYTES,
    EnvelopeError,
    PolicyIntegrityError,
    SKIP_TEMPORAL,
    ValidationContextError,
    load_contribution,
    validate_artifact,
    validate_contribution,
)

QUARANTINE_RECEIPT_SCHEMA = "codehouse.quarantine_receipt.v0"
INTAKE_ATTEMPT_SCHEMA = "codehouse.intake_attempt.v0"
MAX_INTAKE_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_RECEIPT_BYTES = 64 * 1024
WRITER_LOCK_SUFFIX = ".codehouse-writer.lock"
DEFAULT_WRITER_LOCK_TIMEOUT = 30.0

_WRITER_AUTHORITY = object()
_LOCAL_WRITER_LOCKS_GUARD = threading.Lock()
_LOCAL_WRITER_LOCKS: dict[tuple[int, int, str], threading.RLock] = {}
_LIVE_STORES: weakref.WeakSet[QuarantineStore] = weakref.WeakSet()
_FORK_REGISTRY_LOCK = threading.Lock()

HEX_DIGEST_LENGTH = 64
PROOF_STAGES = frozenset(
    {
        "artifact_verified",
        "artifact_verified_with_display_risk",
        "artifact_identified_unscanned",
    }
)
RECEIPT_STAGES = frozenset(
    {
        "received",
        "needs_repair",
        "descriptor_valid",
        *PROOF_STAGES,
        "quarantined",
    }
)
REPAIR_CODES = frozenset(
    {
        "descriptor_invalid",
        "artifact_missing",
        "artifact_unexpected",
        "artifact_limit_exceeded",
        "artifact_invalid",
    }
)
BASE_RECEIPT_KEYS = {
    "schema",
    "stage",
    "submission_sha256",
    "parent_receipt_sha256",
}
RECEIPT_STAGE_KEYS = {
    "received": BASE_RECEIPT_KEYS | {"envelope_object", "artifact_input"},
    "needs_repair": BASE_RECEIPT_KEYS
    | {
        "phase",
        "diagnostic_code",
        "temporal_validation",
        "evaluated_at",
    },
    "descriptor_valid": BASE_RECEIPT_KEYS
    | {
        "contribution_digest",
        "descriptor_display_binding_sha256",
        "display_policy",
        "display_policy_sha256",
        "runtime_unicode_data_version",
        "temporal_validation",
        "evaluated_at",
        "kind",
        "project",
        "base_revision",
        "artifact_sha256",
        "artifact_size",
        "artifact_media_type",
    },
    "artifact_proof": BASE_RECEIPT_KEYS
    | {
        "contribution_digest",
        "descriptor_display_binding_sha256",
        "artifact_object",
        "artifact_media_type",
        "display_scan",
        "display_evaluation",
        "display_policy",
        "display_policy_sha256",
        "runtime_unicode_data_version",
        "display_risk_count",
        "display_risk_sample_limit",
        "display_risks_truncated",
        "display_evidence_digest",
    },
    "quarantined": BASE_RECEIPT_KEYS
    | {
        "contribution_digest",
        "descriptor_display_binding_sha256",
        "artifact_object",
        "artifact_proof_receipt_sha256",
        "storage",
    },
}
LEGAL_TRANSITIONS = {
    "received": frozenset({"descriptor_valid", "needs_repair"}),
    "descriptor_valid": PROOF_STAGES | {"needs_repair"},
    "artifact_verified": frozenset({"quarantined"}),
    "artifact_verified_with_display_risk": frozenset({"quarantined"}),
    "artifact_identified_unscanned": frozenset({"quarantined"}),
    "needs_repair": frozenset(),
    "quarantined": frozenset(),
}


class QuarantineError(RuntimeError):
    pass


class IntakeLimitError(QuarantineError):
    pass


class StoreCorruptionError(QuarantineError):
    pass


class WriterLockTimeout(QuarantineError):
    pass


@dataclass(frozen=True)
class StoredObject:
    sha256: str
    size_bytes: int

    def as_dict(self) -> dict[str, int | str]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class ReceiptClaim:
    sha256: str
    stage: str
    parent_sha256: str | None

    def as_dict(self) -> dict[str, str | None]:
        return {
            "sha256": self.sha256,
            "stage": self.stage,
            "parent_sha256": self.parent_sha256,
        }


@dataclass(frozen=True)
class IngestResult:
    submission_sha256: str
    envelope_object: StoredObject
    artifact_object: StoredObject | None
    final_stage: str
    receipts: tuple[ReceiptClaim, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "submission_sha256": self.submission_sha256,
            "envelope_object": self.envelope_object.as_dict(),
            "artifact_object": (
                self.artifact_object.as_dict()
                if self.artifact_object is not None
                else None
            ),
            "final_stage": self.final_stage,
            "receipts": [receipt.as_dict() for receipt in self.receipts],
        }


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == HEX_DIGEST_LENGTH
        and all(character in "0123456789abcdef" for character in value)
    )


def _reject_duplicate_keys(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StoreCorruptionError("stored receipt has duplicate JSON keys")
        result[key] = value
    return result


def _stored_object_claim(
    value: object,
    *,
    max_bytes: int,
) -> StoredObject:
    if not isinstance(value, dict) or set(value) != {"sha256", "size_bytes"}:
        raise StoreCorruptionError("stored receipt object claim is invalid")
    digest = value["sha256"]
    size = value["size_bytes"]
    if (
        not _is_digest(digest)
        or isinstance(size, bool)
        or not isinstance(size, int)
        or size < 0
        or size > max_bytes
    ):
        raise StoreCorruptionError("stored receipt object claim is invalid")
    return StoredObject(sha256=digest, size_bytes=size)


def _artifact_input_claim(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or not isinstance(value.get("status"), str):
        raise StoreCorruptionError("stored receipt artifact input is invalid")
    status = value["status"]
    if status == "absent" and set(value) == {"status"}:
        return value
    if status == "stored" and set(value) == {"status", "object"}:
        _stored_object_claim(
            value["object"],
            max_bytes=MAX_INTAKE_ARTIFACT_BYTES,
        )
        return value
    if status == "rejected_limit" and set(value) == {
        "status",
        "sha256",
        "size_bytes",
    }:
        size = value["size_bytes"]
        if (
            not _is_digest(value["sha256"])
            or
            isinstance(size, bool)
            or not isinstance(size, int)
            or size <= MAX_INTAKE_ARTIFACT_BYTES
            or size > MAX_INTAKE_ARTIFACT_EVIDENCE_BYTES
        ):
            raise StoreCorruptionError(
                "stored receipt artifact limit claim is invalid"
            )
        return value
    raise StoreCorruptionError("stored receipt artifact input is invalid")


def _intake_attempt_digest(
    envelope_object: StoredObject,
    artifact_input: dict[str, Any],
) -> str:
    payload = {
        "schema": INTAKE_ATTEMPT_SCHEMA,
        "envelope_object": envelope_object.as_dict(),
        "artifact_input": artifact_input,
    }
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _evaluation_context(
    now: datetime | object | None,
) -> tuple[datetime | object, str, str | None]:
    if now is SKIP_TEMPORAL:
        return SKIP_TEMPORAL, "skipped", None
    if now is None:
        evaluation = datetime.now(timezone.utc)
    else:
        if (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise QuarantineError(
                "validation time must be timezone-aware or SKIP_TEMPORAL"
            )
        evaluation = now.astimezone(timezone.utc)
    evaluated_at = evaluation.isoformat().replace("+00:00", "Z")
    return evaluation, "checked", evaluated_at


def _parse_evaluation_time(value: object) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise StoreCorruptionError("descriptor evaluation time is invalid")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise StoreCorruptionError(
            "descriptor evaluation time is invalid"
        ) from exc
    parsed = parsed.astimezone(timezone.utc)
    if parsed.isoformat().replace("+00:00", "Z") != value:
        raise StoreCorruptionError("descriptor evaluation time is not canonical")
    return parsed


def _local_writer_lock(
    parent_identity: tuple[int, int],
    root_name: str,
) -> threading.RLock:
    key = (*parent_identity, root_name)
    with _LOCAL_WRITER_LOCKS_GUARD:
        lock = _LOCAL_WRITER_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCAL_WRITER_LOCKS[key] = lock
        return lock


def _open_directory_anchor_chain(
    directory: Path,
) -> list[tuple[int, str | None, tuple[int, int]]]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    anchors: list[tuple[int, str | None, tuple[int, int]]] = []
    try:
        descriptor = os.open(os.sep, flags)
        metadata = os.fstat(descriptor)
        anchors.append(
            (
                descriptor,
                None,
                (metadata.st_dev, metadata.st_ino),
            )
        )
        for name in directory.parts[1:]:
            descriptor = os.open(
                name,
                flags,
                dir_fd=anchors[-1][0],
            )
            metadata = os.fstat(descriptor)
            anchors.append(
                (
                    descriptor,
                    name,
                    (metadata.st_dev, metadata.st_ino),
                )
            )
        return anchors
    except OSError as exc:
        for descriptor, _name, _identity in reversed(anchors):
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise QuarantineError(
            "cannot anchor quarantine parent path"
        ) from exc


def _prepare_fork() -> None:
    _FORK_REGISTRY_LOCK.acquire()


def _reset_after_fork_parent() -> None:
    _FORK_REGISTRY_LOCK.release()


def _reset_after_fork_child() -> None:
    global _FORK_REGISTRY_LOCK
    global _LOCAL_WRITER_LOCKS, _LOCAL_WRITER_LOCKS_GUARD

    for store in list(_LIVE_STORES):
        store._invalidate_after_fork_child()
    _LOCAL_WRITER_LOCKS = {}
    _LOCAL_WRITER_LOCKS_GUARD = threading.Lock()
    _FORK_REGISTRY_LOCK = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=_prepare_fork,
        after_in_parent=_reset_after_fork_parent,
        after_in_child=_reset_after_fork_child,
    )


def _validate_receipt_shape(
    value: object,
    *,
    receipt_digest: str,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise StoreCorruptionError("stored receipt root is invalid")
    if value.get("schema") != QUARANTINE_RECEIPT_SCHEMA:
        raise StoreCorruptionError("stored receipt schema is invalid")
    stage = value.get("stage")
    if not isinstance(stage, str) or stage not in RECEIPT_STAGES:
        raise StoreCorruptionError("stored receipt stage is invalid")
    key_profile = (
        "artifact_proof"
        if stage in PROOF_STAGES
        else stage
    )
    if set(value) != RECEIPT_STAGE_KEYS[key_profile]:
        raise StoreCorruptionError("stored receipt fields are invalid")

    submission = value["submission_sha256"]
    parent = value["parent_receipt_sha256"]
    if not _is_digest(submission):
        raise StoreCorruptionError("stored receipt submission digest is invalid")
    if stage == "received":
        if parent is not None:
            raise StoreCorruptionError("received receipt cannot have a parent")
        envelope_object = _stored_object_claim(
            value["envelope_object"],
            max_bytes=MAX_ENVELOPE_BYTES,
        )
        artifact_input = _artifact_input_claim(value["artifact_input"])
        if _intake_attempt_digest(envelope_object, artifact_input) != submission:
            raise StoreCorruptionError(
                "received receipt does not bind its intake attempt"
            )
    elif not _is_digest(parent) or parent == receipt_digest:
        raise StoreCorruptionError("stored receipt parent digest is invalid")

    if stage == "needs_repair":
        phase = value["phase"]
        code = value["diagnostic_code"]
        if phase not in {"descriptor", "artifact"} or code not in REPAIR_CODES:
            raise StoreCorruptionError("stored repair diagnostic is invalid")
        if (phase == "descriptor") != (code == "descriptor_invalid"):
            raise StoreCorruptionError("stored repair phase is inconsistent")
        temporal_validation = value["temporal_validation"]
        evaluated_at = value["evaluated_at"]
        if temporal_validation == "checked":
            _parse_evaluation_time(evaluated_at)
        elif temporal_validation == "skipped" and evaluated_at is None:
            pass
        else:
            raise StoreCorruptionError(
                "stored repair temporal context is invalid"
            )

    if stage == "descriptor_valid":
        for field in (
            "contribution_digest",
            "descriptor_display_binding_sha256",
            "display_policy_sha256",
        ):
            if not _is_digest(value[field]):
                raise StoreCorruptionError(
                    "stored descriptor digest is invalid"
                )
        if not all(
            isinstance(value[field], str) and value[field]
            for field in (
                "display_policy",
                "runtime_unicode_data_version",
                "temporal_validation",
                "kind",
                "project",
            )
        ):
            raise StoreCorruptionError("stored descriptor fields are invalid")
        if value["temporal_validation"] == "checked":
            _parse_evaluation_time(value["evaluated_at"])
        elif (
            value["temporal_validation"] == "skipped"
            and value["evaluated_at"] is None
        ):
            pass
        else:
            raise StoreCorruptionError("stored descriptor time is invalid")
        artifact_values = (
            value["artifact_sha256"],
            value["artifact_size"],
            value["artifact_media_type"],
        )
        if artifact_values != (None, None, None):
            digest, size, media_type = artifact_values
            if (
                not _is_digest(digest)
                or isinstance(size, bool)
                or not isinstance(size, int)
                or size <= 0
                or not isinstance(media_type, str)
                or not media_type
            ):
                raise StoreCorruptionError(
                    "stored descriptor artifact fields are invalid"
                )

    if stage in PROOF_STAGES:
        for field in (
            "contribution_digest",
            "descriptor_display_binding_sha256",
            "display_policy_sha256",
            "display_evidence_digest",
        ):
            if not _is_digest(value[field]):
                raise StoreCorruptionError("stored artifact proof digest is invalid")
        _stored_object_claim(
            value["artifact_object"],
            max_bytes=MAX_INTAKE_ARTIFACT_BYTES,
        )

    if stage == "quarantined":
        for field in (
            "contribution_digest",
            "descriptor_display_binding_sha256",
            "artifact_proof_receipt_sha256",
        ):
            if not _is_digest(value[field]):
                raise StoreCorruptionError(
                    "stored quarantine digest is invalid"
                )
        _stored_object_claim(
            value["artifact_object"],
            max_bytes=MAX_INTAKE_ARTIFACT_BYTES,
        )
        if value["artifact_proof_receipt_sha256"] != parent:
            raise StoreCorruptionError(
                "quarantine receipt does not bind its artifact proof"
            )
        if value["storage"] != "content_addressed_sha256":
            raise StoreCorruptionError("stored quarantine mode is invalid")

    return value


class QuarantineStore:
    """Append-only content-addressed storage for inert contribution intake."""

    def __init__(
        self,
        root: Path | str,
        *,
        create: bool = False,
        _writer_authority: object | None = None,
    ):
        self._closed = True
        self._writer_enabled = _writer_authority is _WRITER_AUTHORITY
        self._creator_pid = os.getpid()
        self._fork_invalid = False
        lexical_root = Path(os.path.abspath(os.fspath(root)))
        if not lexical_root.name:
            raise QuarantineError(
                "quarantine root must not be a filesystem root"
            )
        try:
            canonical_parent = lexical_root.parent.resolve(strict=True)
        except OSError as exc:
            raise QuarantineError(
                "quarantine root parent does not exist"
            ) from exc
        self.root = canonical_parent / lexical_root.name
        self._root_name = lexical_root.name
        self._writer_lock_name = (
            f".{self._root_name}{WRITER_LOCK_SUFFIX}"
        )
        with _FORK_REGISTRY_LOCK:
            self._directory_anchors = _open_directory_anchor_chain(
                canonical_parent
            )
            self._parent_fd = self._directory_anchors[-1][0]
            parent_metadata = os.fstat(self._parent_fd)
            self._parent_identity = (
                parent_metadata.st_dev,
                parent_metadata.st_ino,
            )
            self._writer_thread_lock = _local_writer_lock(
                self._parent_identity,
                self._root_name,
            )
            try:
                self._ensure_root(create=create)
            except Exception:
                for descriptor, _name, _identity in reversed(
                    self._directory_anchors
                ):
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                self._directory_anchors = []
                self._parent_fd = None
                raise
            root_flags = (
                os.O_RDONLY
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            try:
                self._root_fd = os.open(
                    self._root_name,
                    root_flags,
                    dir_fd=self._parent_fd,
                )
            except OSError as exc:
                for descriptor, _name, _identity in reversed(
                    self._directory_anchors
                ):
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                raise QuarantineError(
                    "cannot anchor quarantine root"
                ) from exc
            root_metadata = os.fstat(self._root_fd)
            self._root_identity = (
                root_metadata.st_dev,
                root_metadata.st_ino,
            )
            self._writer_depth = 0
            self._writer_lock_fd: int | None = None
            self._writer_owner_pid: int | None = None
            self._writer_owner_thread: int | None = None
            self._closed = False
            _LIVE_STORES.add(self)

    @classmethod
    def _for_writer(
        cls,
        root: Path | str,
        *,
        create: bool = True,
    ) -> QuarantineStore:
        """Construct the private mutation primitive used by admission code."""

        return cls(
            root,
            create=create,
            _writer_authority=_WRITER_AUTHORITY,
        )

    def _invalidate_after_fork_child(self) -> None:
        if self._closed:
            return
        descriptors = {
            descriptor
            for descriptor in [
                getattr(self, "_writer_lock_fd", None),
                getattr(self, "_root_fd", None),
                *[
                    anchor[0]
                    for anchor in getattr(
                        self,
                        "_directory_anchors",
                        (),
                    )
                ],
            ]
            if isinstance(descriptor, int)
        }
        self._writer_lock_fd = None
        self._root_fd = None
        self._parent_fd = None
        self._directory_anchors = []
        self._closed = True
        _LIVE_STORES.discard(self)
        for descriptor in descriptors:
            try:
                os.close(descriptor)
            except OSError:
                pass
        self._writer_depth = 0
        self._writer_owner_pid = None
        self._writer_owner_thread = None
        self._fork_invalid = True

    def close(self) -> None:
        if self._fork_invalid:
            return
        with self._writer_thread_lock:
            if self._closed:
                return
            if self._writer_depth:
                raise QuarantineError(
                    "cannot close quarantine store during writer transaction"
                )
            with _FORK_REGISTRY_LOCK:
                self._closed = True
                descriptors = {
                    descriptor
                    for descriptor in [
                        self._root_fd,
                        *[
                            anchor[0]
                            for anchor in self._directory_anchors
                        ],
                    ]
                    if isinstance(descriptor, int)
                }
                close_error: OSError | None = None
                for descriptor in descriptors:
                    try:
                        os.close(descriptor)
                    except OSError as exc:
                        if close_error is None:
                            close_error = exc
                self._root_fd = None
                self._parent_fd = None
                self._directory_anchors = []
                _LIVE_STORES.discard(self)
                if close_error is not None:
                    raise close_error

    def __enter__(self) -> QuarantineStore:
        if self._closed:
            self._assert_process_owner()
            raise QuarantineError("quarantine store is closed")
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        self.close()

    def __del__(self) -> None:
        if hasattr(self, "_closed") and not self._closed:
            try:
                self.close()
            except (OSError, QuarantineError):
                pass

    def _assert_process_owner(self) -> None:
        if self._fork_invalid or os.getpid() != self._creator_pid:
            raise QuarantineError(
                "quarantine store must be reopened after fork"
            )

    def _assert_writer_enabled(self) -> None:
        if not self._writer_enabled:
            raise QuarantineError(
                "quarantine mutation requires AdmissionController"
            )

    def _ensure_root(self, *, create: bool) -> None:
        if not create:
            self._verify_parent_chain()
            try:
                metadata = os.stat(
                    self._root_name,
                    dir_fd=self._parent_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError as exc:
                raise QuarantineError(
                    "quarantine root does not exist"
                ) from exc
            except OSError as exc:
                raise QuarantineError(
                    "cannot inspect quarantine root"
                ) from exc
            if (
                stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISDIR(metadata.st_mode)
            ):
                raise QuarantineError(
                    "quarantine path must be a real directory"
                )
            return

        self._verify_parent_chain()
        try:
            existing = os.stat(
                self._root_name,
                dir_fd=self._parent_fd,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise QuarantineError(
                "cannot inspect quarantine root"
            ) from exc
        if existing is not None:
            if (
                stat.S_ISLNK(existing.st_mode)
                or not stat.S_ISDIR(existing.st_mode)
            ):
                raise QuarantineError(
                    "quarantine path must be a real directory"
                )
            return

        acquired = self._writer_thread_lock.acquire()
        if not acquired:
            raise QuarantineError(
                "cannot acquire quarantine bootstrap lock"
            )
        parent_locked = False
        try:
            try:
                fcntl.flock(self._parent_fd, fcntl.LOCK_EX)
                parent_locked = True
            except OSError as exc:
                raise QuarantineError(
                    "cannot acquire quarantine bootstrap lock"
                ) from exc
            self._verify_parent_chain()
            try:
                metadata = os.stat(
                    self._root_name,
                    dir_fd=self._parent_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                if not create:
                    raise QuarantineError(
                        "quarantine root does not exist"
                    )
                if not self._writer_enabled:
                    raise QuarantineError(
                        "quarantine mutation requires AdmissionController"
                    )
                try:
                    os.mkdir(
                        self._root_name,
                        mode=0o700,
                        dir_fd=self._parent_fd,
                    )
                except OSError as exc:
                    raise QuarantineError(
                        "cannot create quarantine root"
                    ) from exc
                self._fsync_directory_fd(self._parent_fd)
            except OSError as exc:
                raise QuarantineError(
                    "cannot inspect quarantine root"
                ) from exc
            else:
                if (
                    stat.S_ISLNK(metadata.st_mode)
                    or not stat.S_ISDIR(metadata.st_mode)
                ):
                    raise QuarantineError(
                        "quarantine path must be a real directory"
                    )
        finally:
            if parent_locked:
                try:
                    fcntl.flock(self._parent_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            self._writer_thread_lock.release()

    def _open_writer_lock(self) -> int:
        if self._closed:
            raise QuarantineError("quarantine store is closed")
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            descriptor = os.open(
                self._writer_lock_name,
                flags,
                0o600,
                dir_fd=self._parent_fd,
            )
        except OSError as exc:
            raise QuarantineError("cannot open quarantine writer lock") from exc
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) & 0o077
            ):
                raise QuarantineError("quarantine writer lock is unsafe")
            return descriptor
        except Exception:
            os.close(descriptor)
            raise

    def _verify_writer_lock_name(self, descriptor: int) -> None:
        try:
            held = os.fstat(descriptor)
            current = os.stat(
                self._writer_lock_name,
                dir_fd=self._parent_fd,
                follow_symlinks=False,
            )
        except OSError as exc:
            raise QuarantineError(
                "quarantine writer lock namespace changed"
            ) from exc
        if (
            held.st_dev != current.st_dev
            or held.st_ino != current.st_ino
            or not stat.S_ISREG(current.st_mode)
        ):
            raise QuarantineError(
                "quarantine writer lock namespace changed"
            )

    def _verify_parent_chain(self) -> None:
        anchors = self._directory_anchors
        if not anchors:
            raise QuarantineError(
                "quarantine parent namespace changed"
            )
        for index, (descriptor, name, identity) in enumerate(anchors):
            try:
                held = os.fstat(descriptor)
                if index == 0:
                    current = os.stat(
                        os.sep,
                        follow_symlinks=False,
                    )
                else:
                    previous = anchors[index - 1][0]
                    current = os.stat(
                        name,
                        dir_fd=previous,
                        follow_symlinks=False,
                    )
            except OSError as exc:
                raise QuarantineError(
                    "quarantine parent namespace changed"
                ) from exc
            if (
                (held.st_dev, held.st_ino) != identity
                or (current.st_dev, current.st_ino) != identity
                or not stat.S_ISDIR(current.st_mode)
            ):
                raise QuarantineError(
                    "quarantine parent namespace changed"
                )

    def _verify_root_name(self) -> None:
        self._verify_parent_chain()
        try:
            held = os.fstat(self._root_fd)
            current = os.stat(
                self._root_name,
                dir_fd=self._parent_fd,
                follow_symlinks=False,
            )
        except OSError as exc:
            raise QuarantineError(
                "quarantine root namespace changed"
            ) from exc
        if (
            (held.st_dev, held.st_ino) != self._root_identity
            or (current.st_dev, current.st_ino) != self._root_identity
            or not stat.S_ISDIR(current.st_mode)
        ):
            raise QuarantineError(
                "quarantine root namespace changed"
            )

    @staticmethod
    def _acquire_flock(
        descriptor: int,
        *,
        timeout: float | None,
        label: str,
    ) -> None:
        if timeout is None:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                return
            except OSError as exc:
                raise QuarantineError(f"cannot acquire {label}") from exc

        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(
                    descriptor,
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
                return
            except OSError as exc:
                if exc.errno not in {
                    errno.EACCES,
                    errno.EAGAIN,
                    getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
                }:
                    raise QuarantineError(
                        f"cannot acquire {label}"
                    ) from exc
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WriterLockTimeout(
                        f"timed out acquiring {label}"
                    ) from exc
                time.sleep(min(0.01, remaining))

    @contextmanager
    def writer_transaction(
        self,
        *,
        timeout: float | None = DEFAULT_WRITER_LOCK_TIMEOUT,
    ) -> Iterator[None]:
        """Serialize every cooperative writer across threads and processes."""

        self._assert_process_owner()
        self._assert_writer_enabled()
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise QuarantineError(
                "writer lock timeout must be non-negative and finite"
            )
        normalized_timeout = (
            None if timeout is None else float(timeout)
        )
        if normalized_timeout is None:
            acquired = self._writer_thread_lock.acquire()
        else:
            acquired = self._writer_thread_lock.acquire(
                timeout=normalized_timeout
            )
        if not acquired:
            raise WriterLockTimeout(
                "timed out acquiring local quarantine writer lock"
            )
        try:
            if self._closed:
                raise QuarantineError("quarantine store is closed")
            if self._writer_depth:
                if (
                    self._writer_owner_pid != os.getpid()
                    or self._writer_owner_thread
                    != threading.get_ident()
                ):
                    raise QuarantineError(
                        "quarantine writer transaction owner changed"
                    )
                self._writer_depth += 1
                try:
                    yield
                finally:
                    self._writer_depth -= 1
                return

            parent_locked = False
            descriptor: int | None = None
            try:
                self._acquire_flock(
                    self._parent_fd,
                    timeout=normalized_timeout,
                    label="quarantine parent writer lock",
                )
                parent_locked = True
                descriptor = self._open_writer_lock()
                self._acquire_flock(
                    descriptor,
                    timeout=normalized_timeout,
                    label="quarantine writer lock",
                )
                self._verify_writer_lock_name(descriptor)
                self._verify_root_name()
                self._writer_lock_fd = descriptor
                self._writer_depth = 1
                self._writer_owner_pid = os.getpid()
                self._writer_owner_thread = threading.get_ident()
                body_succeeded = False
                try:
                    yield
                    body_succeeded = True
                finally:
                    verification_error: Exception | None = None
                    if body_succeeded:
                        try:
                            self._verify_root_name()
                            self._verify_writer_lock_name(descriptor)
                        except Exception as exc:
                            verification_error = exc
                    self._writer_depth = 0
                    self._writer_lock_fd = None
                    self._writer_owner_pid = None
                    self._writer_owner_thread = None
                    try:
                        fcntl.flock(descriptor, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    if verification_error is not None:
                        raise verification_error
            finally:
                if descriptor is not None:
                    os.close(descriptor)
                if parent_locked:
                    try:
                        fcntl.flock(self._parent_fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
        finally:
            self._writer_thread_lock.release()

    def _assert_writer_transaction(self) -> None:
        self._assert_process_owner()
        self._assert_writer_enabled()
        if (
            self._writer_depth <= 0
            or self._writer_lock_fd is None
            or self._writer_owner_pid != os.getpid()
            or self._writer_owner_thread != threading.get_ident()
        ):
            raise QuarantineError("quarantine writer transaction is required")

    def _verify_writer_namespace(self) -> None:
        self._assert_writer_transaction()
        self._verify_root_name()
        if self._writer_lock_fd is None:
            raise QuarantineError("quarantine writer transaction is required")
        self._verify_writer_lock_name(self._writer_lock_fd)

    @staticmethod
    def _assert_directory(path: Path) -> None:
        try:
            mode = path.lstat().st_mode
        except OSError as exc:
            raise QuarantineError("cannot inspect quarantine directory") from exc
        if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
            raise QuarantineError("quarantine path must be a real directory")

    def _relative_parts(self, path: Path) -> tuple[str, ...]:
        try:
            relative = path.relative_to(self.root)
        except ValueError as exc:
            raise QuarantineError("quarantine path escaped its root") from exc
        if not relative.parts or any(
            part in {"", ".", ".."} or "/" in part or "\x00" in part
            for part in relative.parts
        ):
            raise QuarantineError("quarantine path is invalid")
        return relative.parts

    def _open_directory_chain(
        self,
        parts: tuple[str, ...],
        *,
        create: bool,
    ) -> int:
        if self._closed:
            raise QuarantineError("quarantine store is closed")
        current = os.dup(self._root_fd)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            for part in parts:
                try:
                    following = os.open(part, flags, dir_fd=current)
                except FileNotFoundError:
                    if not create:
                        raise StoreCorruptionError(
                            "stored object directory is missing"
                        )
                    try:
                        os.mkdir(part, mode=0o700, dir_fd=current)
                    except FileExistsError:
                        pass
                    except OSError as exc:
                        raise QuarantineError(
                            "cannot create quarantine directory"
                        ) from exc
                    self._fsync_directory_fd(current)
                    try:
                        following = os.open(part, flags, dir_fd=current)
                    except OSError as exc:
                        raise QuarantineError(
                            "cannot open new quarantine directory"
                        ) from exc
                except OSError as exc:
                    error = (
                        StoreCorruptionError
                        if not create
                        else QuarantineError
                    )
                    raise error("quarantine directory is unsafe") from exc
                os.close(current)
                current = following
            return current
        except Exception:
            try:
                os.close(current)
            except OSError:
                pass
            raise

    @staticmethod
    def _fsync_directory_fd(descriptor: int) -> None:
        try:
            os.fsync(descriptor)
        except OSError as exc:
            if exc.errno not in {errno.EINVAL, getattr(errno, "ENOTSUP", -1)}:
                raise QuarantineError("cannot sync quarantine directory") from exc

    @staticmethod
    def _read_named_regular(
        parent_fd: int,
        name: str,
        *,
        max_bytes: int,
        missing_ok: bool = False,
    ) -> bytes | None:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            descriptor = os.open(name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise StoreCorruptionError("stored object is missing")
        except OSError as exc:
            raise StoreCorruptionError("stored object is unreadable") from exc
        try:
            metadata = os.fstat(descriptor)
            mode = metadata.st_mode
            if not stat.S_ISREG(mode):
                raise StoreCorruptionError("stored object is not a regular file")
            if metadata.st_size > max_bytes:
                raise StoreCorruptionError("stored object exceeds its byte limit")
            chunks: list[bytes] = []
            remaining = max_bytes + 1
            while remaining:
                chunk = os.read(
                    descriptor,
                    min(1024 * 1024, remaining),
                )
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) > max_bytes:
                raise StoreCorruptionError(
                    "stored object exceeds its byte limit"
                )
            return data
        finally:
            os.close(descriptor)

    def _read_regular_nofollow(
        self,
        path: Path,
        *,
        max_bytes: int,
    ) -> bytes:
        parts = self._relative_parts(path)
        parent_fd = self._open_directory_chain(
            parts[:-1],
            create=False,
        )
        try:
            data = self._read_named_regular(
                parent_fd,
                parts[-1],
                max_bytes=max_bytes,
            )
            if data is None:
                raise StoreCorruptionError("stored object is missing")
            return data
        finally:
            os.close(parent_fd)

    def _write_once(self, path: Path, data: bytes) -> None:
        self._assert_writer_transaction()
        parts = self._relative_parts(path)
        parent_fd = self._open_directory_chain(
            parts[:-1],
            create=True,
        )
        target_name = parts[-1]
        temporary_name: str | None = None
        cleanup_error: OSError | QuarantineError | None = None
        try:
            existing = self._read_named_regular(
                parent_fd,
                target_name,
                max_bytes=len(data),
                missing_ok=True,
            )
            if existing is not None:
                if existing != data:
                    raise StoreCorruptionError(
                        "content-addressed path contains different bytes"
                    )
                self._fsync_directory_fd(parent_fd)
                return

            for _attempt in range(32):
                candidate = f".incoming-{secrets.token_hex(12)}"
                flags = (
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0)
                )
                try:
                    descriptor = os.open(
                        candidate,
                        flags,
                        0o600,
                        dir_fd=parent_fd,
                    )
                except FileExistsError:
                    continue
                except OSError as exc:
                    raise QuarantineError(
                        "cannot create quarantine staging file"
                    ) from exc
                temporary_name = candidate
                break
            else:
                raise QuarantineError(
                    "cannot allocate quarantine staging name"
                )

            with os.fdopen(descriptor, "wb", closefd=True) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(
                    temporary_name,
                    target_name,
                    src_dir_fd=parent_fd,
                    dst_dir_fd=parent_fd,
                    follow_symlinks=False,
                )
            except FileExistsError:
                existing = self._read_named_regular(
                    parent_fd,
                    target_name,
                    max_bytes=len(data),
                )
                if existing is None:
                    raise StoreCorruptionError(
                        "content-addressed race lost its target"
                    )
                if existing != data:
                    raise StoreCorruptionError(
                        "content-addressed race produced different bytes"
                    )
            except OSError as exc:
                raise QuarantineError("cannot commit quarantine object") from exc
            self._fsync_directory_fd(parent_fd)
        finally:
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    cleanup_error = exc
                try:
                    self._fsync_directory_fd(parent_fd)
                except QuarantineError as exc:
                    cleanup_error = cleanup_error or exc
            os.close(parent_fd)
        if cleanup_error is not None:
            raise QuarantineError(
                "quarantine staging cleanup failed"
            ) from cleanup_error

    @staticmethod
    def _digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _object_path(self, digest: str) -> Path:
        return self.root / "objects" / "sha256" / digest[:2] / digest

    def _receipt_path(self, digest: str) -> Path:
        return self.root / "receipts" / "sha256" / digest[:2] / digest

    def _submission_receipt_ref(
        self,
        submission_digest: str,
        receipt_digest: str,
    ) -> Path:
        return (
            self.root
            / "submissions"
            / "sha256"
            / submission_digest[:2]
            / submission_digest
            / "receipts"
            / f"{receipt_digest}.ref"
        )

    def put_object(self, data: bytes) -> StoredObject:
        if not isinstance(data, bytes):
            raise QuarantineError("quarantine objects must be bytes")
        if len(data) > MAX_INTAKE_ARTIFACT_BYTES:
            raise IntakeLimitError("quarantine object exceeds the byte limit")
        with self.writer_transaction():
            digest = self._digest(data)
            self._write_once(self._object_path(digest), data)
            return StoredObject(sha256=digest, size_bytes=len(data))

    def read_object(self, digest: str) -> bytes:
        if (
            not isinstance(digest, str)
            or len(digest) != HEX_DIGEST_LENGTH
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise QuarantineError("object digest is invalid")
        data = self._read_regular_nofollow(
            self._object_path(digest),
            max_bytes=MAX_INTAKE_ARTIFACT_BYTES,
        )
        if self._digest(data) != digest:
            raise StoreCorruptionError("stored object digest does not match its path")
        return data

    def read_receipt(self, digest: str) -> dict[str, Any]:
        if not _is_digest(digest):
            raise QuarantineError("receipt digest is invalid")
        raw = self._read_regular_nofollow(
            self._receipt_path(digest),
            max_bytes=MAX_RECEIPT_BYTES,
        )
        if self._digest(raw) != digest:
            raise StoreCorruptionError("stored receipt digest does not match its path")
        try:
            text = raw.decode("utf-8")
            value = json.loads(
                text,
                object_pairs_hook=_reject_duplicate_keys,
            )
            canonical = _canonical_json_bytes(value)
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            StoreCorruptionError,
            TypeError,
            ValueError,
        ) as exc:
            raise StoreCorruptionError("stored receipt is invalid JSON") from exc
        if canonical != raw:
            raise StoreCorruptionError("stored receipt is not canonical JSON")
        return _validate_receipt_shape(
            value,
            receipt_digest=digest,
        )

    def _read_receipt_ref(
        self,
        submission_digest: str,
        receipt_digest: str,
    ) -> None:
        raw = self._read_regular_nofollow(
            self._submission_receipt_ref(
                submission_digest,
                receipt_digest,
            ),
            max_bytes=HEX_DIGEST_LENGTH + 1,
        )
        if raw != (receipt_digest + "\n").encode("ascii"):
            raise StoreCorruptionError("submission receipt index is inconsistent")

    def verify_chain(
        self,
        receipt_digests: tuple[str, ...] | list[str],
        *,
        require_refs: bool = True,
    ) -> tuple[dict[str, Any], ...]:
        if (
            not isinstance(receipt_digests, (tuple, list))
            or not receipt_digests
        ):
            raise QuarantineError("receipt chain must be non-empty")
        if not all(_is_digest(digest) for digest in receipt_digests):
            raise QuarantineError("receipt chain contains an invalid digest")
        if len(set(receipt_digests)) != len(receipt_digests):
            raise StoreCorruptionError("receipt chain contains a cycle")

        values: list[dict[str, Any]] = []
        submission_digest: str | None = None
        previous_digest: str | None = None
        previous_stage: str | None = None
        for digest in receipt_digests:
            value = self.read_receipt(digest)
            if submission_digest is None:
                submission_digest = value["submission_sha256"]
                if value["stage"] != "received":
                    raise StoreCorruptionError(
                        "receipt chain must begin at received"
                    )
            elif value["submission_sha256"] != submission_digest:
                raise StoreCorruptionError(
                    "receipt chain crosses submission attempts"
                )

            if require_refs:
                self._read_receipt_ref(submission_digest, digest)
            if previous_digest is not None:
                if value["parent_receipt_sha256"] != previous_digest:
                    raise StoreCorruptionError(
                        "receipt chain skips or changes its parent"
                    )
                if value["stage"] not in LEGAL_TRANSITIONS[previous_stage]:
                    raise StoreCorruptionError(
                        "receipt chain contains an illegal transition"
                    )
                if value["stage"] == "needs_repair":
                    descriptor_failure = (
                        value["diagnostic_code"] == "descriptor_invalid"
                    )
                    if descriptor_failure != (previous_stage == "received"):
                        raise StoreCorruptionError(
                            "repair receipt is attached to the wrong phase"
                        )
            previous_digest = digest
            previous_stage = value["stage"]
            values.append(value)

        received = values[0]
        envelope_claim = _stored_object_claim(
            received["envelope_object"],
            max_bytes=MAX_ENVELOPE_BYTES,
        )
        envelope_bytes = self.read_object(envelope_claim.sha256)
        if len(envelope_bytes) != envelope_claim.size_bytes:
            raise StoreCorruptionError(
                "received envelope size does not match stored bytes"
            )

        artifact_claim: StoredObject | None = None
        artifact_input = received["artifact_input"]
        if artifact_input["status"] == "stored":
            artifact_claim = _stored_object_claim(
                artifact_input["object"],
                max_bytes=MAX_INTAKE_ARTIFACT_BYTES,
            )
            artifact_bytes = self.read_object(artifact_claim.sha256)
            if len(artifact_bytes) != artifact_claim.size_bytes:
                raise StoreCorruptionError(
                    "received artifact size does not match stored bytes"
                )
        else:
            artifact_bytes = None

        repair_value = next(
            (
                value
                for value in values
                if value["stage"] == "needs_repair"
            ),
            None,
        )
        if (
            repair_value is not None
            and repair_value["phase"] == "descriptor"
        ):
            if repair_value["temporal_validation"] == "checked":
                repair_now: datetime | object = _parse_evaluation_time(
                    repair_value["evaluated_at"]
                )
            else:
                repair_now = SKIP_TEMPORAL
            try:
                validate_contribution(
                    load_contribution(envelope_bytes),
                    now=repair_now,
                )
            except (PolicyIntegrityError, ValidationContextError) as exc:
                raise QuarantineError(
                    "descriptor validation context is unavailable"
                ) from exc
            except EnvelopeError:
                pass
            else:
                raise StoreCorruptionError(
                    "descriptor repair claims valid input is invalid"
                )

        descriptor_value = next(
            (
                value
                for value in values
                if value["stage"] == "descriptor_valid"
            ),
            None,
        )
        descriptor = None
        if descriptor_value is not None:
            try:
                temporal_validation = descriptor_value[
                    "temporal_validation"
                ]
                evaluated_at = descriptor_value["evaluated_at"]
                if temporal_validation == "checked":
                    descriptor_now: datetime | object = (
                        _parse_evaluation_time(evaluated_at)
                    )
                elif temporal_validation == "skipped" and evaluated_at is None:
                    descriptor_now = SKIP_TEMPORAL
                else:
                    raise StoreCorruptionError(
                        "descriptor temporal claim is invalid"
                    )
                descriptor = validate_contribution(
                    load_contribution(envelope_bytes),
                    now=descriptor_now,
                )
            except StoreCorruptionError:
                raise
            except (PolicyIntegrityError, ValidationContextError) as exc:
                raise QuarantineError(
                    "descriptor validation context is unavailable"
                ) from exc
            except EnvelopeError as exc:
                raise StoreCorruptionError(
                    "descriptor receipt cannot be reproduced"
                ) from exc
            stable_descriptor = {
                "contribution_digest": descriptor.contribution_digest,
                "descriptor_display_binding_sha256": (
                    descriptor.descriptor_display_binding_sha256
                ),
                "display_policy": descriptor.display_policy,
                "display_policy_sha256": descriptor.display_policy_sha256,
                "temporal_validation": descriptor.temporal_validation,
                "evaluated_at": descriptor.evaluated_at,
                "kind": descriptor.kind,
                "project": descriptor.project,
                "base_revision": descriptor.base_revision,
                "artifact_sha256": descriptor.artifact_sha256,
                "artifact_size": descriptor.artifact_size,
                "artifact_media_type": descriptor.artifact_media_type,
            }
            if any(
                descriptor_value[field] != expected
                for field, expected in stable_descriptor.items()
            ):
                raise StoreCorruptionError(
                    "descriptor receipt fields cannot be reproduced"
                )

        if (
            repair_value is not None
            and repair_value["phase"] == "artifact"
        ):
            if descriptor is None:
                raise StoreCorruptionError(
                    "artifact repair lacks a valid descriptor"
                )
            status = artifact_input["status"]
            code = repair_value["diagnostic_code"]
            expected = {
                "artifact_missing": (
                    descriptor.artifact_sha256 is not None
                    and status == "absent"
                ),
                "artifact_unexpected": (
                    descriptor.artifact_sha256 is None
                    and status != "absent"
                ),
                "artifact_limit_exceeded": (
                    descriptor.artifact_sha256 is not None
                    and status == "rejected_limit"
                ),
                "artifact_invalid": (
                    descriptor.artifact_sha256 is not None
                    and status == "stored"
                ),
            }
            if not expected.get(code, False):
                raise StoreCorruptionError(
                    "artifact repair claim cannot be reproduced"
                )
            if code == "artifact_invalid":
                try:
                    validate_artifact(descriptor, artifact_bytes)
                except PolicyIntegrityError as exc:
                    raise QuarantineError(
                        "artifact validation policy is unavailable"
                    ) from exc
                except EnvelopeError:
                    pass
                else:
                    raise StoreCorruptionError(
                        "artifact repair claims valid bytes are invalid"
                    )

        proof_value = next(
            (value for value in values if value["stage"] in PROOF_STAGES),
            None,
        )
        verified = None
        if proof_value is not None:
            if descriptor is None or artifact_bytes is None:
                raise StoreCorruptionError(
                    "artifact proof lacks descriptor or stored bytes"
                )
            try:
                verified = validate_artifact(descriptor, artifact_bytes)
            except PolicyIntegrityError as exc:
                raise QuarantineError(
                    "artifact validation policy is unavailable"
                ) from exc
            except EnvelopeError as exc:
                raise StoreCorruptionError(
                    "artifact proof cannot be reproduced"
                ) from exc
            stable_proof = {
                "stage": verified.verification_stage,
                "contribution_digest": verified.contribution_digest,
                "descriptor_display_binding_sha256": (
                    verified.descriptor_display_binding_sha256
                ),
                "artifact_object": artifact_claim.as_dict(),
                "artifact_media_type": verified.artifact_media_type,
                "display_scan": verified.display_scan,
                "display_evaluation": verified.display_evaluation,
                "display_policy": verified.display_policy,
                "display_policy_sha256": verified.display_policy_sha256,
                "display_risk_count": verified.display_risk_count,
                "display_risk_sample_limit": (
                    verified.display_risk_sample_limit
                ),
                "display_risks_truncated": (
                    verified.display_risks_truncated
                ),
                "display_evidence_digest": verified.display_evidence_digest,
            }
            if any(
                proof_value[field] != expected
                for field, expected in stable_proof.items()
            ):
                raise StoreCorruptionError(
                    "artifact proof fields cannot be reproduced"
                )

        quarantined_value = next(
            (
                value
                for value in values
                if value["stage"] == "quarantined"
            ),
            None,
        )
        if quarantined_value is not None:
            if verified is None or artifact_claim is None:
                raise StoreCorruptionError(
                    "quarantine receipt lacks an artifact proof"
                )
            stable_quarantine = {
                "contribution_digest": verified.contribution_digest,
                "descriptor_display_binding_sha256": (
                    verified.descriptor_display_binding_sha256
                ),
                "artifact_object": artifact_claim.as_dict(),
                "artifact_proof_receipt_sha256": (
                    quarantined_value["parent_receipt_sha256"]
                ),
                "storage": "content_addressed_sha256",
            }
            if any(
                quarantined_value[field] != expected
                for field, expected in stable_quarantine.items()
            ):
                raise StoreCorruptionError(
                    "quarantine receipt fields cannot be reproduced"
                )

        return tuple(values)

    def _write_receipt(
        self,
        submission_digest: str,
        claim: dict[str, Any],
    ) -> ReceiptClaim:
        raw = _canonical_json_bytes(claim)
        digest = self._digest(raw)
        if len(raw) > MAX_RECEIPT_BYTES:
            raise QuarantineError("quarantine receipt exceeds the byte limit")
        _validate_receipt_shape(
            claim,
            receipt_digest=digest,
        )
        self._write_once(self._receipt_path(digest), raw)
        ref = self._submission_receipt_ref(submission_digest, digest)
        self._write_once(ref, (digest + "\n").encode("ascii"))
        return ReceiptClaim(
            sha256=digest,
            stage=claim["stage"],
            parent_sha256=claim["parent_receipt_sha256"],
        )

    @staticmethod
    def _base_claim(
        *,
        stage: str,
        submission_digest: str,
        parent_receipt_sha256: str | None,
    ) -> dict[str, Any]:
        return {
            "schema": QUARANTINE_RECEIPT_SCHEMA,
            "stage": stage,
            "submission_sha256": submission_digest,
            "parent_receipt_sha256": parent_receipt_sha256,
        }

    def _needs_repair(
        self,
        *,
        submission_digest: str,
        parent: ReceiptClaim,
        phase: str,
        diagnostic_code: str,
        temporal_validation: str,
        evaluated_at: str | None,
    ) -> ReceiptClaim:
        claim = self._base_claim(
            stage="needs_repair",
            submission_digest=submission_digest,
            parent_receipt_sha256=parent.sha256,
        )
        claim.update(
            {
                "phase": phase,
                "diagnostic_code": diagnostic_code,
                "temporal_validation": temporal_validation,
                "evaluated_at": evaluated_at,
            }
        )
        return self._write_receipt(submission_digest, claim)

    def _result(
        self,
        *,
        submission_digest: str,
        envelope_object: StoredObject,
        artifact_object: StoredObject | None,
        receipts: list[ReceiptClaim],
    ) -> IngestResult:
        receipt_tuple = tuple(receipts)
        self.verify_chain(
            [receipt.sha256 for receipt in receipt_tuple]
        )
        return IngestResult(
            submission_sha256=submission_digest,
            envelope_object=envelope_object,
            artifact_object=artifact_object,
            final_stage=receipt_tuple[-1].stage,
            receipts=receipt_tuple,
        )

    def ingest(
        self,
        envelope_raw: bytes,
        artifact: bytes | None = None,
        *,
        now: datetime | object | None = None,
    ) -> IngestResult:
        with self.writer_transaction():
            return self._ingest_locked(
                envelope_raw,
                artifact,
                now=now,
            )

    def _ingest_locked(
        self,
        envelope_raw: bytes,
        artifact: bytes | None = None,
        *,
        now: datetime | object | None = None,
    ) -> IngestResult:
        self._assert_writer_transaction()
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
        (
            validation_now,
            temporal_validation,
            evaluated_at,
        ) = _evaluation_context(now)

        envelope_object = self.put_object(envelope_raw)

        artifact_object: StoredObject | None = None
        artifact_status: dict[str, Any]
        if artifact is None:
            artifact_status = {"status": "absent"}
        elif len(artifact) > MAX_INTAKE_ARTIFACT_BYTES:
            artifact_status = {
                "status": "rejected_limit",
                "sha256": self._digest(artifact),
                "size_bytes": len(artifact),
            }
        else:
            artifact_object = self.put_object(artifact)
            artifact_status = {
                "status": "stored",
                "object": artifact_object.as_dict(),
            }
        submission_digest = _intake_attempt_digest(
            envelope_object,
            artifact_status,
        )

        received_claim = self._base_claim(
            stage="received",
            submission_digest=submission_digest,
            parent_receipt_sha256=None,
        )
        received_claim.update(
            {
                "envelope_object": envelope_object.as_dict(),
                "artifact_input": artifact_status,
            }
        )
        received = self._write_receipt(submission_digest, received_claim)
        receipts = [received]

        try:
            stored_envelope = self.read_object(envelope_object.sha256)
            if stored_envelope != envelope_raw:
                raise StoreCorruptionError(
                    "envelope changed before descriptor validation"
                )
            value = load_contribution(stored_envelope)
            descriptor = validate_contribution(
                value,
                now=validation_now,
            )
        except (PolicyIntegrityError, ValidationContextError) as exc:
            raise QuarantineError(
                "descriptor validation context is unavailable"
            ) from exc
        except EnvelopeError:
            repair = self._needs_repair(
                submission_digest=submission_digest,
                parent=received,
                phase="descriptor",
                diagnostic_code="descriptor_invalid",
                temporal_validation=temporal_validation,
                evaluated_at=evaluated_at,
            )
            receipts.append(repair)
            return self._result(
                submission_digest=submission_digest,
                envelope_object=envelope_object,
                artifact_object=artifact_object,
                receipts=receipts,
            )

        descriptor_claim = self._base_claim(
            stage="descriptor_valid",
            submission_digest=submission_digest,
            parent_receipt_sha256=received.sha256,
        )
        descriptor_claim.update(
            {
                "contribution_digest": descriptor.contribution_digest,
                "descriptor_display_binding_sha256": (
                    descriptor.descriptor_display_binding_sha256
                ),
                "display_policy": descriptor.display_policy,
                "display_policy_sha256": descriptor.display_policy_sha256,
                "runtime_unicode_data_version": (
                    descriptor.runtime_unicode_data_version
                ),
                "temporal_validation": descriptor.temporal_validation,
                "evaluated_at": descriptor.evaluated_at,
                "kind": descriptor.kind,
                "project": descriptor.project,
                "base_revision": descriptor.base_revision,
                "artifact_sha256": descriptor.artifact_sha256,
                "artifact_size": descriptor.artifact_size,
                "artifact_media_type": descriptor.artifact_media_type,
            }
        )
        descriptor_receipt = self._write_receipt(
            submission_digest,
            descriptor_claim,
        )
        receipts.append(descriptor_receipt)

        if descriptor.artifact_sha256 is None:
            if artifact is None:
                return self._result(
                    submission_digest=submission_digest,
                    envelope_object=envelope_object,
                    artifact_object=None,
                    receipts=receipts,
                )
            repair = self._needs_repair(
                submission_digest=submission_digest,
                parent=descriptor_receipt,
                phase="artifact",
                diagnostic_code="artifact_unexpected",
                temporal_validation=descriptor.temporal_validation,
                evaluated_at=descriptor.evaluated_at,
            )
            receipts.append(repair)
            return self._result(
                submission_digest=submission_digest,
                envelope_object=envelope_object,
                artifact_object=artifact_object,
                receipts=receipts,
            )

        if artifact is None:
            repair = self._needs_repair(
                submission_digest=submission_digest,
                parent=descriptor_receipt,
                phase="artifact",
                diagnostic_code="artifact_missing",
                temporal_validation=descriptor.temporal_validation,
                evaluated_at=descriptor.evaluated_at,
            )
            receipts.append(repair)
            return self._result(
                submission_digest=submission_digest,
                envelope_object=envelope_object,
                artifact_object=None,
                receipts=receipts,
            )

        if artifact_object is None:
            repair = self._needs_repair(
                submission_digest=submission_digest,
                parent=descriptor_receipt,
                phase="artifact",
                diagnostic_code="artifact_limit_exceeded",
                temporal_validation=descriptor.temporal_validation,
                evaluated_at=descriptor.evaluated_at,
            )
            receipts.append(repair)
            return self._result(
                submission_digest=submission_digest,
                envelope_object=envelope_object,
                artifact_object=None,
                receipts=receipts,
            )

        try:
            stored_artifact = self.read_object(artifact_object.sha256)
            if stored_artifact != artifact:
                raise StoreCorruptionError(
                    "artifact changed before artifact validation"
                )
            verified = validate_artifact(descriptor, stored_artifact)
        except PolicyIntegrityError as exc:
            raise QuarantineError(
                "artifact validation policy is unavailable"
            ) from exc
        except EnvelopeError:
            repair = self._needs_repair(
                submission_digest=submission_digest,
                parent=descriptor_receipt,
                phase="artifact",
                diagnostic_code="artifact_invalid",
                temporal_validation=descriptor.temporal_validation,
                evaluated_at=descriptor.evaluated_at,
            )
            receipts.append(repair)
            return self._result(
                submission_digest=submission_digest,
                envelope_object=envelope_object,
                artifact_object=artifact_object,
                receipts=receipts,
            )

        artifact_claim = self._base_claim(
            stage=verified.verification_stage,
            submission_digest=submission_digest,
            parent_receipt_sha256=descriptor_receipt.sha256,
        )
        artifact_claim.update(
            {
                "contribution_digest": verified.contribution_digest,
                "descriptor_display_binding_sha256": (
                    verified.descriptor_display_binding_sha256
                ),
                "artifact_object": artifact_object.as_dict(),
                "artifact_media_type": verified.artifact_media_type,
                "display_scan": verified.display_scan,
                "display_evaluation": verified.display_evaluation,
                "display_policy": verified.display_policy,
                "display_policy_sha256": verified.display_policy_sha256,
                "runtime_unicode_data_version": (
                    verified.runtime_unicode_data_version
                ),
                "display_risk_count": verified.display_risk_count,
                "display_risk_sample_limit": verified.display_risk_sample_limit,
                "display_risks_truncated": verified.display_risks_truncated,
                "display_evidence_digest": verified.display_evidence_digest,
            }
        )
        artifact_receipt = self._write_receipt(
            submission_digest,
            artifact_claim,
        )
        receipts.append(artifact_receipt)

        # Re-read by digest before claiming that the verified artifact reached
        # durable content-addressed storage.
        stored_artifact = self.read_object(artifact_object.sha256)
        if stored_artifact != artifact:
            raise StoreCorruptionError(
                "artifact changed before quarantine transition"
            )

        quarantined_claim = self._base_claim(
            stage="quarantined",
            submission_digest=submission_digest,
            parent_receipt_sha256=artifact_receipt.sha256,
        )
        quarantined_claim.update(
            {
                "contribution_digest": verified.contribution_digest,
                "descriptor_display_binding_sha256": (
                    verified.descriptor_display_binding_sha256
                ),
                "artifact_object": artifact_object.as_dict(),
                "artifact_proof_receipt_sha256": artifact_receipt.sha256,
                "storage": "content_addressed_sha256",
            }
        )
        quarantined = self._write_receipt(
            submission_digest,
            quarantined_claim,
        )
        receipts.append(quarantined)

        return self._result(
            submission_digest=submission_digest,
            envelope_object=envelope_object,
            artifact_object=artifact_object,
            receipts=receipts,
        )
