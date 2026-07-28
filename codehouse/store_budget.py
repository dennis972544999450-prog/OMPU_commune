from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .quarantine import (
    HEX_DIGEST_LENGTH,
    QuarantineError,
    QuarantineStore,
    StoreCorruptionError,
)

AUDIT_SCHEMA = "codehouse.store_audit.v0"
TERMINAL_STAGES = frozenset({"needs_repair", "quarantined"})


def _is_count(value: object) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
    )


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == HEX_DIGEST_LENGTH
        and all(character in "0123456789abcdef" for character in value)
    )


def _is_hex_shard(value: str) -> bool:
    return (
        len(value) == 2
        and all(character in "0123456789abcdef" for character in value)
    )


@dataclass(frozen=True, order=True)
class AuditIssue:
    code: str
    subject: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "subject": self.subject}


@dataclass(frozen=True)
class StoreAuditReport:
    complete: bool
    state: str
    total_bytes: int
    object_bytes: int
    receipt_bytes: int
    index_bytes: int
    other_bytes: int
    entry_count: int
    directory_count: int
    object_count: int
    receipt_count: int
    index_ref_count: int
    referenced_objects: tuple[str, ...]
    orphan_objects: tuple[str, ...]
    missing_objects: tuple[str, ...]
    corrupt_objects: tuple[str, ...]
    referenced_receipts: tuple[str, ...]
    orphan_receipts: tuple[str, ...]
    verified_orphan_receipts: tuple[str, ...]
    incomplete_orphan_receipts: tuple[str, ...]
    corrupt_orphan_receipts: tuple[str, ...]
    missing_receipts: tuple[str, ...]
    corrupt_receipts: tuple[str, ...]
    indexed_leaf_receipts: tuple[str, ...]
    verified_leaf_receipts: tuple[str, ...]
    incomplete_leaf_receipts: tuple[str, ...]
    failed_leaf_receipts: tuple[str, ...]
    corrupt_refs: tuple[str, ...]
    unsafe_entries: tuple[str, ...]
    unexpected_entries: tuple[str, ...]
    issues: tuple[AuditIssue, ...]

    @property
    def admission_safe(self) -> bool:
        return self.complete and self.state in {
            "healthy",
            "healthy_with_scars",
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": AUDIT_SCHEMA,
            "complete": self.complete,
            "state": self.state,
            "capacity": {
                "total_bytes": self.total_bytes,
                "object_bytes": self.object_bytes,
                "receipt_bytes": self.receipt_bytes,
                "index_bytes": self.index_bytes,
                "other_bytes": self.other_bytes,
                "entry_count": self.entry_count,
                "directory_count": self.directory_count,
                "object_count": self.object_count,
                "receipt_count": self.receipt_count,
                "index_ref_count": self.index_ref_count,
            },
            "objects": {
                "referenced": list(self.referenced_objects),
                "orphan": list(self.orphan_objects),
                "missing": list(self.missing_objects),
                "corrupt": list(self.corrupt_objects),
            },
            "receipts": {
                "referenced": list(self.referenced_receipts),
                "orphan": list(self.orphan_receipts),
                "verified_orphan": list(
                    self.verified_orphan_receipts
                ),
                "incomplete_orphan": list(
                    self.incomplete_orphan_receipts
                ),
                "corrupt_orphan": list(
                    self.corrupt_orphan_receipts
                ),
                "missing": list(self.missing_receipts),
                "corrupt": list(self.corrupt_receipts),
            },
            "chains": {
                "indexed_leaves": list(self.indexed_leaf_receipts),
                "verified_leaves": list(self.verified_leaf_receipts),
                "incomplete_leaves": list(
                    self.incomplete_leaf_receipts
                ),
                "failed_leaves": list(self.failed_leaf_receipts),
            },
            "corrupt_refs": list(self.corrupt_refs),
            "unsafe_entries": list(self.unsafe_entries),
            "unexpected_entries": list(self.unexpected_entries),
            "issues": [issue.as_dict() for issue in self.issues],
        }


@dataclass(frozen=True)
class CapacityPolicy:
    max_bytes: int
    max_objects: int
    max_receipts: int
    max_entries: int
    max_directories: int

    def __post_init__(self) -> None:
        for value in (
            self.max_bytes,
            self.max_objects,
            self.max_receipts,
            self.max_entries,
            self.max_directories,
        ):
            if not _is_count(value):
                raise ValueError(
                    "capacity limits must be non-negative integers"
                )

    def as_dict(self) -> dict[str, int]:
        return {
            "max_bytes": self.max_bytes,
            "max_objects": self.max_objects,
            "max_receipts": self.max_receipts,
            "max_entries": self.max_entries,
            "max_directories": self.max_directories,
        }


@dataclass(frozen=True)
class AdmissionResult:
    allowed: bool
    status: str
    reason_codes: tuple[str, ...]
    current_bytes: int
    current_objects: int
    current_receipts: int
    current_entries: int
    current_directories: int
    projected_bytes: int | None
    projected_objects: int | None
    projected_receipts: int | None
    projected_entries: int | None
    projected_directories: int | None
    policy: CapacityPolicy
    audit: StoreAuditReport

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "status": self.status,
            "reason_codes": list(self.reason_codes),
            "current": {
                "bytes": self.current_bytes,
                "objects": self.current_objects,
                "receipts": self.current_receipts,
                "entries": self.current_entries,
                "directories": self.current_directories,
            },
            "projected": {
                "bytes": self.projected_bytes,
                "objects": self.projected_objects,
                "receipts": self.projected_receipts,
                "entries": self.projected_entries,
                "directories": self.projected_directories,
            },
            "policy": self.policy.as_dict(),
            "audit": self.audit.as_dict(),
        }


@dataclass(frozen=True)
class _Entry:
    relative: str
    parts: tuple[str, ...]
    size_bytes: int


@dataclass
class _Inventory:
    objects: dict[str, _Entry]
    receipts: dict[str, _Entry]
    refs: dict[tuple[str, str], _Entry]
    object_bytes: int
    receipt_bytes: int
    index_bytes: int
    other_bytes: int
    entry_count: int
    directory_count: int
    unsafe_entries: set[str]
    unexpected_entries: set[str]
    issues: set[AuditIssue]
    complete: bool

    @property
    def total_bytes(self) -> int:
        return (
            self.object_bytes
            + self.receipt_bytes
            + self.index_bytes
            + self.other_bytes
        )


def _expected_directory(parts: tuple[str, ...]) -> bool:
    if parts in {
        ("objects",),
        ("objects", "sha256"),
        ("receipts",),
        ("receipts", "sha256"),
        ("submissions",),
        ("submissions", "sha256"),
    }:
        return True
    if (
        len(parts) == 3
        and parts[:2] in {
            ("objects", "sha256"),
            ("receipts", "sha256"),
            ("submissions", "sha256"),
        }
    ):
        return _is_hex_shard(parts[2])
    if (
        len(parts) == 4
        and parts[:2] == ("submissions", "sha256")
    ):
        return _is_digest(parts[3]) and parts[2] == parts[3][:2]
    if (
        len(parts) == 5
        and parts[:2] == ("submissions", "sha256")
        and parts[4] == "receipts"
    ):
        return _is_digest(parts[3]) and parts[2] == parts[3][:2]
    return False


def _canonical_file(
    parts: tuple[str, ...],
) -> tuple[str, str, str | None] | None:
    if (
        len(parts) == 4
        and parts[:2] in {
            ("objects", "sha256"),
            ("receipts", "sha256"),
        }
        and _is_digest(parts[3])
        and parts[2] == parts[3][:2]
    ):
        kind = "object" if parts[0] == "objects" else "receipt"
        return kind, parts[3], None
    if (
        len(parts) == 6
        and parts[:2] == ("submissions", "sha256")
        and parts[4] == "receipts"
        and parts[5].endswith(".ref")
    ):
        submission = parts[3]
        receipt = parts[5][:-4]
        if (
            _is_digest(submission)
            and parts[2] == submission[:2]
            and _is_digest(receipt)
        ):
            return "ref", receipt, submission
    return None


def _empty_inventory() -> _Inventory:
    return _Inventory(
        objects={},
        receipts={},
        refs={},
        object_bytes=0,
        receipt_bytes=0,
        index_bytes=0,
        other_bytes=0,
        entry_count=0,
        directory_count=0,
        unsafe_entries=set(),
        unexpected_entries=set(),
        issues=set(),
        complete=True,
    )


def _scan_store(root: Path) -> tuple[_Inventory, int | None]:
    inventory = _empty_inventory()
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        root_fd = os.open(root, flags)
    except FileNotFoundError:
        inventory.complete = False
        inventory.issues.add(AuditIssue("root_missing", "."))
        return inventory, None
    except OSError:
        inventory.complete = False
        inventory.issues.add(AuditIssue("root_unreadable", "."))
        return inventory, None

    inventory.directory_count = 1

    def visit(directory_fd: int, parent: tuple[str, ...]) -> None:
        try:
            entries = sorted(
                os.scandir(directory_fd),
                key=lambda entry: entry.name,
            )
        except OSError:
            relative = "/".join(parent) or "."
            inventory.complete = False
            inventory.issues.add(
                AuditIssue("directory_unreadable", relative)
            )
            return

        for directory_entry in entries:
            inventory.entry_count += 1
            parts = parent + (directory_entry.name,)
            relative = "/".join(parts)
            try:
                metadata = directory_entry.stat(
                    follow_symlinks=False
                )
            except OSError:
                inventory.complete = False
                inventory.issues.add(
                    AuditIssue("entry_unreadable", relative)
                )
                continue

            mode = metadata.st_mode
            if stat.S_ISDIR(mode):
                inventory.directory_count += 1
                if not _expected_directory(parts):
                    inventory.unexpected_entries.add(relative)
                    inventory.issues.add(
                        AuditIssue("unexpected_directory", relative)
                    )
                    # Unknown subtrees are already a blocker. Do not recurse
                    # into attacker-controlled depth or entry counts.
                    continue
                try:
                    child_fd = os.open(
                        directory_entry.name,
                        flags,
                        dir_fd=directory_fd,
                    )
                except OSError:
                    inventory.complete = False
                    inventory.issues.add(
                        AuditIssue("directory_unsafe", relative)
                    )
                    continue
                try:
                    visit(child_fd, parts)
                finally:
                    os.close(child_fd)
                continue

            if not stat.S_ISREG(mode):
                inventory.unsafe_entries.add(relative)
                inventory.issues.add(
                    AuditIssue("unsafe_non_regular", relative)
                )
                continue

            entry = _Entry(
                relative=relative,
                parts=parts,
                size_bytes=metadata.st_size,
            )
            canonical = _canonical_file(parts)
            if canonical is None:
                inventory.other_bytes += metadata.st_size
                inventory.unexpected_entries.add(relative)
                inventory.issues.add(
                    AuditIssue("unexpected_regular", relative)
                )
                continue

            kind, digest, submission = canonical
            if kind == "object":
                inventory.objects[digest] = entry
                inventory.object_bytes += metadata.st_size
            elif kind == "receipt":
                inventory.receipts[digest] = entry
                inventory.receipt_bytes += metadata.st_size
            else:
                inventory.refs[(submission, digest)] = entry
                inventory.index_bytes += metadata.st_size

    try:
        visit(root_fd, ())
        return inventory, root_fd
    except Exception:
        os.close(root_fd)
        raise


def _read_relative_regular(
    root_fd: int,
    parts: tuple[str, ...],
    *,
    max_bytes: int,
) -> bytes:
    directory_fd = os.dup(root_fd)
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        for part in parts[:-1]:
            following = os.open(
                part,
                directory_flags,
                dir_fd=directory_fd,
            )
            os.close(directory_fd)
            directory_fd = following

        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(
            parts[-1],
            file_flags,
            dir_fd=directory_fd,
        )
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise OSError("entry is not a regular file")
            if metadata.st_size > max_bytes:
                raise OSError("entry exceeds read limit")
            chunks: list[bytes] = []
            remaining = max_bytes + 1
            while remaining:
                chunk = os.read(descriptor, min(4096, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            value = b"".join(chunks)
            if len(value) > max_bytes:
                raise OSError("entry exceeds read limit")
            return value
        finally:
            os.close(descriptor)
    finally:
        os.close(directory_fd)


def _claimed_object_digests(receipt: dict[str, Any]) -> set[str]:
    digests: set[str] = set()
    envelope = receipt.get("envelope_object")
    if isinstance(envelope, dict) and _is_digest(envelope.get("sha256")):
        digests.add(envelope["sha256"])
    artifact_input = receipt.get("artifact_input")
    if (
        isinstance(artifact_input, dict)
        and artifact_input.get("status") == "stored"
        and isinstance(artifact_input.get("object"), dict)
        and _is_digest(artifact_input["object"].get("sha256"))
    ):
        digests.add(artifact_input["object"]["sha256"])
    artifact = receipt.get("artifact_object")
    if isinstance(artifact, dict) and _is_digest(artifact.get("sha256")):
        digests.add(artifact["sha256"])
    return digests


def _leaf_is_complete(value: dict[str, Any]) -> bool:
    stage = value["stage"]
    if stage in TERMINAL_STAGES:
        return True
    return (
        stage == "descriptor_valid"
        and value.get("artifact_sha256") is None
    )


def _chain_to_root(
    receipt_values: dict[str, dict[str, Any]],
    group: set[str],
    leaf: str,
) -> tuple[list[str] | None, set[str]]:
    backwards: list[str] = []
    seen: set[str] = set()
    current: str | None = leaf
    while current is not None:
        if current in seen or current not in group:
            return None, seen
        seen.add(current)
        value = receipt_values.get(current)
        if value is None:
            return None, seen
        backwards.append(current)
        current = value["parent_receipt_sha256"]
    return list(reversed(backwards)), seen


def _blocked_report(
    inventory: _Inventory,
    *,
    complete: bool,
    referenced_objects: set[str],
    orphan_objects: set[str],
    missing_objects: set[str],
    corrupt_objects: set[str],
    referenced_receipts: set[str],
    orphan_receipts: set[str],
    verified_orphan_receipts: set[str],
    incomplete_orphan_receipts: set[str],
    corrupt_orphan_receipts: set[str],
    missing_receipts: set[str],
    corrupt_receipts: set[str],
    leaves: set[str],
    verified_leaves: set[str],
    incomplete_leaves: set[str],
    failed_leaves: set[str],
    corrupt_refs: set[str],
    issues: set[AuditIssue],
) -> StoreAuditReport:
    scars = bool(orphan_objects or verified_orphan_receipts)
    blockers = bool(
        not complete
        or missing_objects
        or corrupt_objects
        or missing_receipts
        or corrupt_receipts
        or incomplete_orphan_receipts
        or corrupt_orphan_receipts
        or incomplete_leaves
        or failed_leaves
        or corrupt_refs
        or inventory.unsafe_entries
        or inventory.unexpected_entries
        or any(
            issue.code
            not in {"orphan_object", "orphan_receipt"}
            for issue in issues
        )
    )
    if blockers:
        state = "blocked"
    elif scars:
        state = "healthy_with_scars"
    else:
        state = "healthy"
    return StoreAuditReport(
        complete=complete,
        state=state,
        total_bytes=inventory.total_bytes,
        object_bytes=inventory.object_bytes,
        receipt_bytes=inventory.receipt_bytes,
        index_bytes=inventory.index_bytes,
        other_bytes=inventory.other_bytes,
        entry_count=inventory.entry_count,
        directory_count=inventory.directory_count,
        object_count=len(inventory.objects),
        receipt_count=len(inventory.receipts),
        index_ref_count=len(inventory.refs),
        referenced_objects=tuple(sorted(referenced_objects)),
        orphan_objects=tuple(sorted(orphan_objects)),
        missing_objects=tuple(sorted(missing_objects)),
        corrupt_objects=tuple(sorted(corrupt_objects)),
        referenced_receipts=tuple(sorted(referenced_receipts)),
        orphan_receipts=tuple(sorted(orphan_receipts)),
        verified_orphan_receipts=tuple(
            sorted(verified_orphan_receipts)
        ),
        incomplete_orphan_receipts=tuple(
            sorted(incomplete_orphan_receipts)
        ),
        corrupt_orphan_receipts=tuple(
            sorted(corrupt_orphan_receipts)
        ),
        missing_receipts=tuple(sorted(missing_receipts)),
        corrupt_receipts=tuple(sorted(corrupt_receipts)),
        indexed_leaf_receipts=tuple(sorted(leaves)),
        verified_leaf_receipts=tuple(sorted(verified_leaves)),
        incomplete_leaf_receipts=tuple(sorted(incomplete_leaves)),
        failed_leaf_receipts=tuple(sorted(failed_leaves)),
        corrupt_refs=tuple(sorted(corrupt_refs)),
        unsafe_entries=tuple(sorted(inventory.unsafe_entries)),
        unexpected_entries=tuple(
            sorted(inventory.unexpected_entries)
        ),
        issues=tuple(sorted(issues)),
    )


def audit_store(root: Path | str) -> StoreAuditReport:
    """Inventory and verify a quarantine store without changing it."""

    store_root = Path(root)
    inventory, root_fd = _scan_store(store_root)
    issues = set(inventory.issues)
    referenced_objects: set[str] = set()
    missing_objects: set[str] = set()
    corrupt_objects: set[str] = set()
    referenced_receipts: set[str] = set()
    verified_orphan_receipts: set[str] = set()
    incomplete_orphan_receipts: set[str] = set()
    corrupt_orphan_receipts: set[str] = set()
    missing_receipts: set[str] = set()
    corrupt_receipts: set[str] = set()
    leaves: set[str] = set()
    verified_leaves: set[str] = set()
    incomplete_leaves: set[str] = set()
    failed_leaves: set[str] = set()
    corrupt_refs: set[str] = set()
    complete = inventory.complete

    if root_fd is None:
        return _blocked_report(
            inventory,
            complete=False,
            referenced_objects=referenced_objects,
            orphan_objects=set(),
            missing_objects=missing_objects,
            corrupt_objects=corrupt_objects,
            referenced_receipts=referenced_receipts,
            orphan_receipts=set(),
            verified_orphan_receipts=verified_orphan_receipts,
            incomplete_orphan_receipts=incomplete_orphan_receipts,
            corrupt_orphan_receipts=corrupt_orphan_receipts,
            missing_receipts=missing_receipts,
            corrupt_receipts=corrupt_receipts,
            leaves=leaves,
            verified_leaves=verified_leaves,
            incomplete_leaves=incomplete_leaves,
            failed_leaves=failed_leaves,
            corrupt_refs=corrupt_refs,
            issues=issues,
        )

    receipt_values: dict[str, dict[str, Any]] = {}
    valid_objects: set[str] = set()
    try:
        try:
            store = QuarantineStore(store_root, create=False)
        except QuarantineError:
            complete = False
            issues.add(AuditIssue("store_anchor_failed", "."))
            store = None

        if store is not None:
            try:
                inventory_anchor = os.fstat(root_fd)
                verifier_anchor = os.fstat(store._root_fd)
                if (
                    inventory_anchor.st_dev != verifier_anchor.st_dev
                    or inventory_anchor.st_ino != verifier_anchor.st_ino
                ):
                    complete = False
                    issues.add(AuditIssue("store_root_changed", "."))
                    store.close()
                    store = None
            except OSError:
                complete = False
                issues.add(AuditIssue("store_anchor_unreadable", "."))
                store.close()
                store = None

        if store is not None:
            try:
                for digest in sorted(inventory.objects):
                    try:
                        store.read_object(digest)
                    except (QuarantineError, StoreCorruptionError):
                        corrupt_objects.add(digest)
                        issues.add(AuditIssue("object_corrupt", digest))
                    else:
                        valid_objects.add(digest)

                for digest in sorted(inventory.receipts):
                    try:
                        receipt_values[digest] = store.read_receipt(
                            digest
                        )
                    except (QuarantineError, StoreCorruptionError):
                        corrupt_receipts.add(digest)
                        issues.add(AuditIssue("receipt_corrupt", digest))

                indexed: dict[str, set[str]] = {}
                for (submission, digest), entry in sorted(
                    inventory.refs.items()
                ):
                    try:
                        raw = _read_relative_regular(
                            root_fd,
                            entry.parts,
                            max_bytes=HEX_DIGEST_LENGTH + 1,
                        )
                    except OSError:
                        corrupt_refs.add(entry.relative)
                        issues.add(
                            AuditIssue("ref_unreadable", entry.relative)
                        )
                        continue
                    if raw != (digest + "\n").encode("ascii"):
                        corrupt_refs.add(entry.relative)
                        issues.add(
                            AuditIssue("ref_corrupt", entry.relative)
                        )
                        continue
                    referenced_receipts.add(digest)
                    if digest not in inventory.receipts:
                        missing_receipts.add(digest)
                        issues.add(
                            AuditIssue("receipt_missing", digest)
                        )
                        continue
                    value = receipt_values.get(digest)
                    if value is None:
                        continue
                    if value["submission_sha256"] != submission:
                        corrupt_refs.add(entry.relative)
                        issues.add(
                            AuditIssue(
                                "ref_submission_mismatch",
                                entry.relative,
                            )
                        )
                        continue
                    indexed.setdefault(submission, set()).add(digest)

                orphan_receipts = (
                    set(inventory.receipts) - referenced_receipts
                )
                for value in receipt_values.values():
                    referenced_objects.update(
                        _claimed_object_digests(value)
                    )

                for digest in sorted(referenced_objects):
                    if digest not in inventory.objects:
                        missing_objects.add(digest)
                        issues.add(AuditIssue("object_missing", digest))
                    elif digest in corrupt_objects:
                        issues.add(
                            AuditIssue(
                                "referenced_object_corrupt",
                                digest,
                            )
                        )

                covered_receipts: set[str] = set()
                all_groups: dict[str, set[str]] = {}
                for digest, value in receipt_values.items():
                    all_groups.setdefault(
                        value["submission_sha256"],
                        set(),
                    ).add(digest)

                for submission in sorted(all_groups):
                    group = all_groups[submission]
                    indexed_group = indexed.get(submission, set())
                    indexed_parents = {
                        receipt_values[digest][
                            "parent_receipt_sha256"
                        ]
                        for digest in indexed_group
                        if receipt_values[digest][
                            "parent_receipt_sha256"
                        ]
                        in indexed_group
                    }
                    indexed_leaves = indexed_group - indexed_parents
                    leaves.update(indexed_leaves)

                    all_parents = {
                        receipt_values[digest][
                            "parent_receipt_sha256"
                        ]
                        for digest in group
                        if receipt_values[digest][
                            "parent_receipt_sha256"
                        ]
                        in group
                    }
                    orphan_leaves = (
                        (group - all_parents) - referenced_receipts
                    )

                    work = [
                        (leaf, False)
                        for leaf in sorted(indexed_leaves)
                    ]
                    work.extend(
                        (leaf, True)
                        for leaf in sorted(orphan_leaves)
                    )
                    for leaf, orphan_branch in work:
                        chain, seen = _chain_to_root(
                            receipt_values,
                            group,
                            leaf,
                        )
                        if chain is None:
                            if orphan_branch:
                                corrupt_orphan_receipts.update(
                                    seen & orphan_receipts
                                )
                                corrupt_orphan_receipts.add(leaf)
                            else:
                                failed_leaves.add(leaf)
                                corrupt_receipts.update(seen)
                            issues.add(
                                AuditIssue(
                                    "receipt_chain_disconnected",
                                    leaf,
                                )
                            )
                            continue

                        try:
                            store.verify_chain(
                                chain,
                                require_refs=not orphan_branch,
                            )
                        except StoreCorruptionError:
                            if orphan_branch:
                                corrupt_orphan_receipts.update(
                                    set(chain) & orphan_receipts
                                )
                            else:
                                failed_leaves.add(leaf)
                                corrupt_receipts.update(chain)
                            issues.add(
                                AuditIssue("chain_corrupt", leaf)
                            )
                            continue
                        except QuarantineError:
                            if orphan_branch:
                                incomplete_orphan_receipts.add(leaf)
                            else:
                                failed_leaves.add(leaf)
                            complete = False
                            issues.add(
                                AuditIssue(
                                    "chain_context_unavailable",
                                    leaf,
                                )
                            )
                            continue

                        covered_receipts.update(chain)
                        if not _leaf_is_complete(receipt_values[leaf]):
                            if orphan_branch:
                                incomplete_orphan_receipts.add(leaf)
                                issues.add(
                                    AuditIssue(
                                        "orphan_leaf_incomplete",
                                        leaf,
                                    )
                                )
                            else:
                                incomplete_leaves.add(leaf)
                                issues.add(
                                    AuditIssue(
                                        "leaf_incomplete",
                                        leaf,
                                    )
                                )
                            continue

                        if orphan_branch:
                            verified_orphan_receipts.update(
                                set(chain) & orphan_receipts
                            )
                        else:
                            verified_leaves.add(leaf)

                    uncovered = group - covered_receipts
                    if uncovered:
                        corrupt_receipts.update(uncovered)
                        corrupt_orphan_receipts.update(
                            uncovered & orphan_receipts
                        )
                        issues.add(
                            AuditIssue(
                                "receipt_graph_uncovered",
                                submission,
                            )
                        )
            finally:
                store.close()
    finally:
        os.close(root_fd)

    orphan_objects = valid_objects - referenced_objects
    orphan_receipts = set(inventory.receipts) - referenced_receipts
    corrupt_orphan_receipts.update(
        corrupt_receipts & orphan_receipts
    )
    for digest in orphan_objects:
        issues.add(AuditIssue("orphan_object", digest))
    for digest in orphan_receipts:
        issues.add(AuditIssue("orphan_receipt", digest))

    return _blocked_report(
        inventory,
        complete=complete,
        referenced_objects=referenced_objects,
        orphan_objects=orphan_objects,
        missing_objects=missing_objects,
        corrupt_objects=corrupt_objects,
        referenced_receipts=referenced_receipts,
        orphan_receipts=orphan_receipts,
        verified_orphan_receipts=verified_orphan_receipts,
        incomplete_orphan_receipts=incomplete_orphan_receipts,
        corrupt_orphan_receipts=corrupt_orphan_receipts,
        missing_receipts=missing_receipts,
        corrupt_receipts=corrupt_receipts,
        leaves=leaves,
        verified_leaves=verified_leaves,
        incomplete_leaves=incomplete_leaves,
        failed_leaves=failed_leaves,
        corrupt_refs=corrupt_refs,
        issues=issues,
    )


class StoreBudget:
    """Read-only aggregate admission check over a quarantine store.

    The caller supplies the complete projected on-disk addition across bytes,
    objects, receipts, directory entries, and directories. `can_admit` is a
    diagnostic preflight; `AdmissionController` uses `assess` with an audit
    retained inside its cooperative writer boundary.
    """

    def __init__(
        self,
        root: Path | str,
        policy: CapacityPolicy,
    ):
        if not isinstance(policy, CapacityPolicy):
            raise TypeError("policy must be a CapacityPolicy")
        self.root = Path(root)
        self.policy = policy

    def audit(self) -> StoreAuditReport:
        return audit_store(self.root)

    def can_admit(
        self,
        extra_bytes: int,
        extra_objects: int,
        extra_receipts: int,
        *,
        extra_entries: int,
        extra_directories: int,
    ) -> AdmissionResult:
        return self.assess(
            self.audit(),
            extra_bytes,
            extra_objects,
            extra_receipts,
            extra_entries=extra_entries,
            extra_directories=extra_directories,
        )

    def assess(
        self,
        report: StoreAuditReport,
        extra_bytes: int,
        extra_objects: int,
        extra_receipts: int,
        *,
        extra_entries: int,
        extra_directories: int,
        require_admission_safe: bool = True,
    ) -> AdmissionResult:
        """Compare one already-pinned audit with a complete reservation."""

        if not isinstance(report, StoreAuditReport):
            raise TypeError("report must be a StoreAuditReport")
        extras = (
            extra_bytes,
            extra_objects,
            extra_receipts,
            extra_entries,
            extra_directories,
        )
        if not all(_is_count(value) for value in extras):
            return AdmissionResult(
                allowed=False,
                status="blocked_request",
                reason_codes=("invalid_extra_capacity",),
                current_bytes=report.total_bytes,
                current_objects=report.object_count,
                current_receipts=report.receipt_count,
                current_entries=report.entry_count,
                current_directories=report.directory_count,
                projected_bytes=None,
                projected_objects=None,
                projected_receipts=None,
                projected_entries=None,
                projected_directories=None,
                policy=self.policy,
                audit=report,
            )

        projected_bytes = report.total_bytes + extra_bytes
        projected_objects = report.object_count + extra_objects
        projected_receipts = report.receipt_count + extra_receipts
        projected_entries = report.entry_count + extra_entries
        projected_directories = (
            report.directory_count + extra_directories
        )
        if require_admission_safe and not report.admission_safe:
            return AdmissionResult(
                allowed=False,
                status="blocked_audit",
                reason_codes=("store_state_not_admission_safe",),
                current_bytes=report.total_bytes,
                current_objects=report.object_count,
                current_receipts=report.receipt_count,
                current_entries=report.entry_count,
                current_directories=report.directory_count,
                projected_bytes=projected_bytes,
                projected_objects=projected_objects,
                projected_receipts=projected_receipts,
                projected_entries=projected_entries,
                projected_directories=projected_directories,
                policy=self.policy,
                audit=report,
            )

        reasons: list[str] = []
        if projected_bytes > self.policy.max_bytes:
            reasons.append("bytes_limit_exceeded")
        if projected_objects > self.policy.max_objects:
            reasons.append("objects_limit_exceeded")
        if projected_receipts > self.policy.max_receipts:
            reasons.append("receipts_limit_exceeded")
        if projected_entries > self.policy.max_entries:
            reasons.append("entries_limit_exceeded")
        if projected_directories > self.policy.max_directories:
            reasons.append("directories_limit_exceeded")
        if reasons:
            return AdmissionResult(
                allowed=False,
                status="blocked_capacity",
                reason_codes=tuple(reasons),
                current_bytes=report.total_bytes,
                current_objects=report.object_count,
                current_receipts=report.receipt_count,
                current_entries=report.entry_count,
                current_directories=report.directory_count,
                projected_bytes=projected_bytes,
                projected_objects=projected_objects,
                projected_receipts=projected_receipts,
                projected_entries=projected_entries,
                projected_directories=projected_directories,
                policy=self.policy,
                audit=report,
            )

        return AdmissionResult(
            allowed=True,
            status="admit",
            reason_codes=(),
            current_bytes=report.total_bytes,
            current_objects=report.object_count,
            current_receipts=report.receipt_count,
            current_entries=report.entry_count,
            current_directories=report.directory_count,
            projected_bytes=projected_bytes,
            projected_objects=projected_objects,
            projected_receipts=projected_receipts,
            projected_entries=projected_entries,
            projected_directories=projected_directories,
            policy=self.policy,
            audit=report,
        )
