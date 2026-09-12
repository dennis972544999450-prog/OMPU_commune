"""Fail-closed public projection gate for Code House.

The workshop is deliberately fail-soft. This module is the stricter boundary
where a reviewed set of bytes becomes a public projection. Every selected file
is opened once beneath the source root, read into an immutable in-memory
snapshot, scanned, hashed, and written from that same snapshot.

The returned report is private operator evidence. The generated public receipt
is a separate, deliberately smaller object and is scanned before it is written.

Usage:
    release_gate.py --source DIR --manifest FILE --out DIR [--secrets DIR]
    release_gate.py --source DIR --manifest FILE --check

Exit codes:
    0  clean; projection written (or would be written under --check)
    2  blocked by a content or path finding
    3  blocked by an operational/policy failure
"""

from __future__ import annotations

import argparse
import ast
import ctypes
import errno
import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GATE_VERSION = "release-gate.v1"
PUBLIC_RECEIPT_SCHEMA = "codehouse.release_receipt.v1"
FOLD_POLICY_VERSION = "ompu-egress-fold.v2"
BUILTIN_POLICY_VERSION = "codehouse-public-egress.v1"
CLI_ERROR_SCHEMA = "codehouse.cli_error.v0"
EGRESS_FOLD_POLICY_SCHEMA = "codehouse.egress_fold_policy.v1"
EGRESS_FOLD_POLICY_ALGORITHM = (
    "per_scalar_nfkd_casefold_collision_and_skeleton_with_unsafe_ranges"
)
EGRESS_FOLD_UNICODE_DATA_VERSION = "16.0.0"
EGRESS_FOLD_POLICY_SHA256 = (
    "3e40d295a5f73d0523bfa13353803e4f2b9fd1ef66b8e7c56a860c569de71215"
)
EGRESS_FOLD_POLICY_PATH = (
    Path(__file__).resolve().parents[1]
    / "schemas"
    / "egress-fold-policy.v1.json"
)
MAX_EGRESS_FOLD_POLICY_BYTES = 1024 * 1024
_FOLD_MAPPINGS: dict[int, str] | None = None
_MANIFEST_MAPPINGS: dict[int, str] | None = None
_UNSAFE_CODEPOINT_RANGES: tuple[tuple[int, int], ...] | None = None

REQUIRED_DENYLISTS = {
    "keys": "egress_denylist_keys.json",
    "civ": "egress_denylist_civ.txt",
    "child": "egress_denylist_child.txt",
    "contact": "egress_denylist_contact.txt",
}

STRUCTURAL_DENY = (
    "*.pem",
    "*.key",
    "*_key",
    "*_key.*",
    "*.enc",
    "*.p12",
    "*.pfx",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "id_rsa*",
    "id_ed25519*",
    "*.ppk",
    ".env",
    ".env.*",
    "*.env",
    "*.pyc",
    "*.pyo",
)
STRUCTURAL_DENY_PARTS = frozenset(
    {
        ".git",
        ".secrets",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        ".ssh",
        ".aws",
        ".gnupg",
        "messages",
        "receipts",
        "lifeline",
        "vault",
    }
)

SECRET_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"-----BEGIN OPENSSH PRIVATE KEY-----",
        r"sk-[A-Za-z0-9_-]{16,}",
        r"sk-ant-[A-Za-z0-9_-]{16,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"gho_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r"AKIA[0-9A-Z]{16}",
        r"AIza[0-9A-Za-z_-]{30,}",
        r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}",
        r"\b\d{9,10}:AA[A-Za-z0-9_-]{30,}",
    )
)
ASSEMBLED_SECRET_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"-----BEGIN(?:[A-Z])*PRIVATEKEY-----",
        r"-----BEGINOPENSSHPRIVATEKEY-----",
        r"sk-[A-Za-z0-9_-]{16,}",
        r"sk-ant-[A-Za-z0-9_-]{16,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"gho_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r"AKIA[0-9A-Z]{16}",
        r"AIza[0-9A-Za-z_-]{30,}",
        r"Bearer[A-Za-z0-9._~+/-]{20,}",
        r"\d{9,10}:AA[A-Za-z0-9_-]{30,}",
    )
)

LEAK_PATTERNS = (
    ("local_path", re.compile(r"/Users/[A-Za-z0-9._-]+")),
    ("local_path", re.compile(r"/home/[A-Za-z0-9._-]+")),
    (
        "keychain_ref",
        re.compile(r"(?i)\bsecurity\s+find-(generic|internet)-password\b"),
    ),
    ("slack_channel", re.compile(r"\bC0[A-Z0-9]{8,}\b")),
    (
        "did",
        re.compile(r"\bdid:(?!example:)[a-z0-9]+:[A-Za-z0-9._%:-]+"),
    ),
    ("bus_msg_id", re.compile(r"\b17\d{8}_\d{6}_[0-9a-f]{6}\b")),
)

SEP_CHARS = frozenset(" \t\r\n._*·-/\\")
TEXT_SUFFIXES = frozenset(
    {
        ".py",
        ".md",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".cfg",
        ".ini",
        ".js", ".mjs",
        ".ts",
        ".html",
        ".css",
        ".sh",
        ".rst",
        ".jsonl",
        ".sql",
        ".diff",
        "",
    }
)
SYNTHETIC_WAIVABLE_RULES = frozenset(
    {
        "secret",
        "secret_assembled",
        "local_path",
        "keychain_ref",
        "slack_channel",
        "did",
        "bus_msg_id",
    }
)


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    detail: str
    line: int | None = None


@dataclass
class Denylists:
    terms: list[str] = field(default_factory=list)
    key_hashes: set[str] = field(default_factory=set)
    coverage: str = "not_configured"
    policy_sha256: str = ""


@dataclass(frozen=True)
class Snapshot:
    rel: Path
    raw: bytes
    sha256: str


class GateFailure(Exception):
    """The gate could not complete a required check."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _emit_json_error(
    *,
    error_code: str,
    error_type: str,
    message: str,
) -> None:
    print(
        json.dumps(
            {
                "schema": CLI_ERROR_SCHEMA,
                "tool": "release_gate",
                "status": "blocked_gate",
                "error_code": error_code,
                "error_type": error_type,
                "message": message,
            },
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
    )


def _load_egress_fold_policy() -> tuple[
    dict[int, str],
    dict[int, str],
    tuple[tuple[int, int], ...],
]:
    global _FOLD_MAPPINGS, _MANIFEST_MAPPINGS
    global _UNSAFE_CODEPOINT_RANGES

    if (
        _FOLD_MAPPINGS is not None
        and _MANIFEST_MAPPINGS is not None
        and _UNSAFE_CODEPOINT_RANGES is not None
    ):
        return (
            _FOLD_MAPPINGS,
            _MANIFEST_MAPPINGS,
            _UNSAFE_CODEPOINT_RANGES,
        )
    try:
        raw = EGRESS_FOLD_POLICY_PATH.read_bytes()
    except OSError as exc:
        raise GateFailure("pinned egress fold policy is unreadable") from exc
    if len(raw) > MAX_EGRESS_FOLD_POLICY_BYTES:
        raise GateFailure("pinned egress fold policy exceeds its byte limit")
    if _sha256(raw) != EGRESS_FOLD_POLICY_SHA256:
        raise GateFailure("pinned egress fold policy digest mismatch")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateFailure("pinned egress fold policy is invalid") from exc
    expected_keys = {
        "algorithm",
        "manifest_mapping_count",
        "manifest_mappings",
        "mapping_count",
        "mappings",
        "schema",
        "unsafe_categories",
        "unsafe_range_count",
        "unsafe_ranges",
        "unicode_data_version",
    }
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise GateFailure("pinned egress fold policy shape is invalid")
    if (
        value["schema"] != EGRESS_FOLD_POLICY_SCHEMA
        or value["algorithm"] != EGRESS_FOLD_POLICY_ALGORITHM
        or value["unicode_data_version"]
        != EGRESS_FOLD_UNICODE_DATA_VERSION
        or value["unsafe_categories"] != ["Cc", "Cf", "Cs"]
    ):
        raise GateFailure("pinned egress fold policy identity is invalid")

    def parse_mappings(
        *,
        count_key: str,
        mappings_key: str,
        label: str,
    ) -> dict[int, str]:
        raw_mappings = value[mappings_key]
        if (
            isinstance(value[count_key], bool)
            or not isinstance(value[count_key], int)
            or not isinstance(raw_mappings, list)
            or value[count_key] != len(raw_mappings)
        ):
            raise GateFailure(f"pinned {label} mapping count is invalid")
        parsed: dict[int, str] = {}
        previous = -1
        for item in raw_mappings:
            if not isinstance(item, list) or len(item) != 2:
                raise GateFailure(f"pinned {label} mapping is invalid")
            codepoint, replacement = item
            if (
                isinstance(codepoint, bool)
                or not isinstance(codepoint, int)
                or codepoint <= previous
                or codepoint < 0
                or codepoint > 0x10FFFF
                or 0xD800 <= codepoint <= 0xDFFF
                or not isinstance(replacement, str)
                or replacement == chr(codepoint)
                or len(replacement) > 64
                or any(
                    0xD800 <= ord(ch) <= 0xDFFF
                    for ch in replacement
                )
            ):
                raise GateFailure(f"pinned {label} mapping is invalid")
            parsed[codepoint] = replacement
            previous = codepoint
        return parsed

    mappings = parse_mappings(
        count_key="mapping_count",
        mappings_key="mappings",
        label="egress fold",
    )
    manifest_mappings = parse_mappings(
        count_key="manifest_mapping_count",
        mappings_key="manifest_mappings",
        label="manifest collision",
    )

    raw_ranges = value["unsafe_ranges"]
    if (
        isinstance(value["unsafe_range_count"], bool)
        or not isinstance(value["unsafe_range_count"], int)
        or not isinstance(raw_ranges, list)
        or value["unsafe_range_count"] != len(raw_ranges)
    ):
        raise GateFailure("pinned unsafe range count is invalid")
    ranges: list[tuple[int, int]] = []
    previous_end = -1
    for item in raw_ranges:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or any(
                isinstance(bound, bool) or not isinstance(bound, int)
                for bound in item
            )
        ):
            raise GateFailure("pinned unsafe codepoint range is invalid")
        start, end = item
        if (
            start < 0
            or end > 0x10FFFF
            or start > end
            or start <= previous_end
        ):
            raise GateFailure("pinned unsafe codepoint range is invalid")
        ranges.append((start, end))
        previous_end = end

    _FOLD_MAPPINGS = mappings
    _MANIFEST_MAPPINGS = manifest_mappings
    _UNSAFE_CODEPOINT_RANGES = tuple(ranges)
    return (
        _FOLD_MAPPINGS,
        _MANIFEST_MAPPINGS,
        _UNSAFE_CODEPOINT_RANGES,
    )


def fold_char(ch: str) -> str:
    mappings, _manifest_mappings, _ranges = _load_egress_fold_policy()
    return mappings.get(ord(ch), ch)


def _is_unsafe_path_char(ch: str) -> bool:
    _mappings, _manifest_mappings, ranges = _load_egress_fold_policy()
    codepoint = ord(ch)
    return any(start <= codepoint <= end for start, end in ranges)


def fold(text: str) -> str:
    """Return the pinned cross-script comparison skeleton."""
    out: list[str] = []
    for ch in text:
        if ch in SEP_CHARS:
            continue
        out.extend(fold_char(ch))
    return "".join(out)


def path_key(text: str) -> str:
    """Normalize a path or glob while preserving separators and wildcards."""
    out: list[str] = []
    for ch in text:
        if ch in {"/", "*", "?", "[", "]", "!"}:
            out.append(ch)
        else:
            out.extend(fold_char(ch))
    return "".join(out)


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


GATE_IMPLEMENTATION_SHA256 = _sha256(Path(__file__).read_bytes())


def _builtin_policy_sha256() -> str:
    material = {
        "version": BUILTIN_POLICY_VERSION,
        "fold": FOLD_POLICY_VERSION,
        "fold_policy_sha256": EGRESS_FOLD_POLICY_SHA256,
        "fold_unicode_data_version": EGRESS_FOLD_UNICODE_DATA_VERSION,
        "structural_names": sorted(STRUCTURAL_DENY),
        "structural_parts": sorted(STRUCTURAL_DENY_PARTS),
        "secret_patterns": [item.pattern for item in SECRET_PATTERNS],
        "assembled_secret_patterns": [
            item.pattern for item in ASSEMBLED_SECRET_PATTERNS
        ],
        "leak_patterns": [
            {"rule": rule, "pattern": pattern.pattern}
            for rule, pattern in LEAK_PATTERNS
        ],
        "synthetic_waivable_rules": sorted(SYNTHETIC_WAIVABLE_RULES),
    }
    return _sha256(canonical_json(material))


def _policy_digest(
    profile: str,
    coverage: str,
    private_file_digests: dict[str, str],
) -> str:
    return _sha256(
        canonical_json(
            {
                "builtin_policy_sha256": _builtin_policy_sha256(),
                "coverage": coverage,
                "private_files": private_file_digests,
                "profile": profile,
            }
        )
    )


def load_denylists(secrets_dir: Path, profile: str = "house_projection") -> Denylists:
    if profile not in {"open_source", "house_projection"}:
        raise GateFailure(f"unsupported release profile: {profile!r}")

    paths = {key: secrets_dir / name for key, name in REQUIRED_DENYLISTS.items()}
    present = {key for key, path in paths.items() if path.is_file()}
    if not present and profile == "open_source":
        return Denylists(
            coverage="not_configured",
            policy_sha256=_policy_digest(profile, "not_configured", {}),
        )

    missing = [
        REQUIRED_DENYLISTS[key]
        for key in REQUIRED_DENYLISTS
        if key not in present
    ]
    if missing:
        raise GateFailure(
            f"incomplete private policy bundle: missing {', '.join(sorted(missing))}"
        )

    try:
        raw_files = {
            key: path.read_bytes()
            for key, path in paths.items()
        }
        key_data = json.loads(raw_files["keys"].decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateFailure(f"unreadable private policy bundle: {exc}") from exc

    if not isinstance(key_data, dict):
        raise GateFailure("key denylist must be a JSON object")
    raw_hashes = key_data.get("known_secret_sha256", [])
    if not isinstance(raw_hashes, list):
        raise GateFailure("known_secret_sha256 must be a list")
    key_hashes: set[str] = set()
    for digest in raw_hashes:
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise GateFailure("known_secret_sha256 contains an invalid digest")
        key_hashes.add(digest)

    terms: list[str] = []
    for kind in ("civ", "child", "contact"):
        try:
            lines = raw_files[kind].decode("utf-8").splitlines()
        except UnicodeDecodeError as exc:
            raise GateFailure(
                f"private policy {REQUIRED_DENYLISTS[kind]} is not UTF-8"
            ) from exc
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            term = line.split(":", 1)[-1].strip()
            if len(fold(term)) >= 4:
                terms.append(term)

    if not terms:
        raise GateFailure("private policy bundle contains no active text terms")

    private_digests = {
        REQUIRED_DENYLISTS[key]: _sha256(raw)
        for key, raw in raw_files.items()
    }
    return Denylists(
        terms=terms,
        key_hashes=key_hashes,
        coverage="configured",
        policy_sha256=_policy_digest(profile, "configured", private_digests),
    )


def _positive_int(manifest: dict[str, Any], key: str, default: int) -> int:
    value = manifest.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise GateFailure(f"manifest.{key} must be a positive integer")
    return value


def load_manifest(path: Path) -> tuple[dict[str, Any], bytes]:
    try:
        raw = path.read_bytes()
        manifest = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateFailure(f"unreadable manifest: {exc}") from exc
    if not isinstance(manifest, dict):
        raise GateFailure("manifest must be a JSON object")

    target = manifest.get("target")
    if not isinstance(target, str) or not target or len(target) > 200:
        raise GateFailure("manifest.target must be a non-empty string <= 200 characters")
    profile = manifest.get("profile", "house_projection")
    if profile not in {"open_source", "house_projection"}:
        raise GateFailure("manifest.profile must be open_source or house_projection")

    include = manifest.get("include")
    if (
        not isinstance(include, list)
        or not include
        or not all(isinstance(pattern, str) and pattern for pattern in include)
    ):
        raise GateFailure("manifest.include must be a non-empty list of glob strings")
    for pattern in include:
        candidate = Path(pattern)
        if (
            candidate.is_absolute()
            or ".." in candidate.parts
            or any(_is_unsafe_path_char(ch) for ch in pattern)
        ):
            raise GateFailure(f"unsafe manifest include pattern: {pattern!r}")

    binary_allow = manifest.get("binary_allow", {})
    if not isinstance(binary_allow, dict):
        raise GateFailure("manifest.binary_allow must be an object of path -> sha256")
    for rel, digest in binary_allow.items():
        if (
            not isinstance(rel, str)
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or Path(rel).is_absolute()
            or ".." in Path(rel).parts
            or any(character in rel for character in "*?[]")
        ):
            raise GateFailure("manifest.binary_allow contains an invalid pin")

    expected = manifest.get("expected_findings", {})
    if not isinstance(expected, dict):
        raise GateFailure("manifest.expected_findings must be an object")
    for rel, spec in expected.items():
        if not isinstance(rel, str) or not isinstance(spec, dict):
            raise GateFailure("manifest.expected_findings contains an invalid entry")
        if (
            Path(rel).is_absolute()
            or ".." in Path(rel).parts
            or any(character in rel for character in "*?[]")
        ):
            raise GateFailure(f"unsafe synthetic finding path: {rel!r}")
        digest = spec.get("sha256")
        findings = spec.get("findings")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise GateFailure(f"invalid synthetic digest pin for {rel!r}")
        if not isinstance(findings, list) or not findings:
            raise GateFailure(f"synthetic finding pin for {rel!r} must be non-empty")
        for item in findings:
            if not isinstance(item, dict) or set(item) - {"rule", "line"}:
                raise GateFailure(f"invalid synthetic finding fingerprint for {rel!r}")
            rule = item.get("rule")
            line = item.get("line")
            if rule not in SYNTHETIC_WAIVABLE_RULES:
                raise GateFailure(f"synthetic pin cannot waive rule {rule!r}")
            if line is not None and (
                isinstance(line, bool) or not isinstance(line, int) or line <= 0
            ):
                raise GateFailure(f"invalid synthetic finding line for {rel!r}")

    _positive_int(manifest, "max_file_bytes", 1 << 20)
    _positive_int(manifest, "max_total_bytes", 16 << 20)
    _positive_int(manifest, "max_files", 1000)
    return manifest, raw


def _safe_rel(rel: Path) -> str | None:
    posix = rel.as_posix()
    if rel.is_absolute() or not rel.parts or ".." in rel.parts:
        return "path is not a safe repository-relative path"
    if any(_is_unsafe_path_char(ch) for ch in posix):
        return "path contains control, format, or surrogate characters"
    return None


def structurally_denied(rel: Path) -> str | None:
    unsafe = _safe_rel(rel)
    if unsafe:
        return unsafe

    for part in rel.parts:
        folded = path_key(part)
        if folded in {path_key(value) for value in STRUCTURAL_DENY_PARTS}:
            return f"path component {part!r} is never publishable"
        if part.startswith(".") and path_key(part) not in {
            path_key(".gitignore"),
            path_key(".github"),
        }:
            return f"dotfile component {part!r} is not publishable"

    folded_name = path_key(rel.name)
    for pattern in STRUCTURAL_DENY:
        if fnmatch.fnmatchcase(folded_name, path_key(pattern)):
            return f"filename matches deny pattern {pattern!r}"
    return None


def _walk_entries(source: Path) -> list[Path]:
    entries: list[Path] = []

    def onerror(exc: OSError) -> None:
        raise GateFailure(f"cannot enumerate source tree: {exc}")

    for root, dirnames, filenames in os.walk(
        source,
        topdown=True,
        followlinks=False,
        onerror=onerror,
    ):
        root_path = Path(root)
        descend: list[str] = []
        for name in sorted(dirnames):
            absolute = root_path / name
            rel = absolute.relative_to(source)
            try:
                mode = absolute.lstat().st_mode
            except OSError as exc:
                raise GateFailure(f"cannot inspect source entry {rel.as_posix()}: {exc}") from exc
            if stat.S_ISDIR(mode) and not stat.S_ISLNK(mode):
                descend.append(name)
            else:
                entries.append(rel)
        dirnames[:] = descend
        for name in sorted(filenames):
            entries.append((root_path / name).relative_to(source))
    return sorted(entries, key=lambda item: item.as_posix())


def manifest_key(text: str) -> str:
    """Build a pinned conservative collision key without widening selection."""

    _mappings, manifest_mappings, _ranges = _load_egress_fold_policy()
    return "".join(
        manifest_mappings.get(ord(ch), ch)
        for ch in text
    )


def select(source: Path, include: list[str]) -> tuple[list[Path], list[Path]]:
    selected: list[Path] = []
    excluded: list[Path] = []
    match_counts = [0 for _ in include]
    entries = _walk_entries(source)
    seen_keys: dict[str, str] = {}
    for rel in entries:
        candidate = manifest_key(rel.as_posix())
        prior = seen_keys.get(candidate)
        if prior is not None and prior != rel.as_posix():
            raise GateFailure(
                f"source paths collide under manifest normalization: "
                f"{prior!r}, {rel.as_posix()!r}"
            )
        seen_keys[candidate] = rel.as_posix()
        matched = False
        raw_path = rel.as_posix()
        for index, pattern in enumerate(include):
            if fnmatch.fnmatchcase(raw_path, pattern):
                match_counts[index] += 1
                matched = True
        if matched:
            selected.append(rel)
        else:
            excluded.append(rel)
    missing_patterns = [
        include[index]
        for index, count in enumerate(match_counts)
        if count == 0
    ]
    if missing_patterns:
        raise GateFailure(
            "manifest include pattern(s) matched no entry: "
            + ", ".join(repr(item) for item in missing_patterns)
        )
    return selected, excluded


def _path_findings(rel: Path, deny: Denylists) -> list[Finding]:
    posix = rel.as_posix()
    findings: list[Finding] = []
    reason = structurally_denied(rel)
    if reason:
        findings.append(Finding(posix, "structural", reason))
        return findings

    for pattern in SECRET_PATTERNS:
        if pattern.search(posix):
            findings.append(Finding(posix, "secret_path", "secret-shaped path name"))
    for rule, pattern in LEAK_PATTERNS:
        if pattern.search(posix):
            findings.append(Finding(posix, f"{rule}_path", "private-shaped path name"))

    folded = fold(posix)
    for term in deny.terms:
        needle = fold(term)
        if needle and needle in folded:
            findings.append(
                Finding(posix, "denylist_path", "<redacted denylist entry in path>")
            )
            break
    return findings


def _static_literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("latin-1")
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_literal(node.left)
        right = _static_literal(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if not isinstance(value, ast.Constant) or not isinstance(
                value.value,
                str,
            ):
                return None
            parts.append(value.value)
        return "".join(parts)
    return None


def scan_text(rel: Path, text: str, deny: Denylists) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(rel.as_posix(), "secret", pattern.pattern, lineno))
        for rule, pattern in LEAK_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(rel.as_posix(), rule, pattern.pattern, lineno))

    if rel.suffix.lower() == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            findings.append(
                Finding(
                    rel.as_posix(),
                    "python_parse_error",
                    "Python source cannot be parsed for literal assembly",
                )
            )
        else:
            for node in ast.walk(tree):
                value = _static_literal(node)
                if value is None:
                    continue
                assembled = re.sub(r"\s+", "", value)
                for pattern in ASSEMBLED_SECRET_PATTERNS:
                    if pattern.search(assembled):
                        findings.append(
                            Finding(
                                rel.as_posix(),
                                "secret_assembled",
                                pattern.pattern,
                                getattr(node, "lineno", None),
                            )
                        )

    folded = fold(text)
    for term in deny.terms:
        needle = fold(term)
        if needle and needle in folded:
            findings.append(
                Finding(
                    rel.as_posix(),
                    "denylist",
                    "<redacted denylist entry>",
                )
            )
            break
    return findings


def _open_beneath(root_fd: int, rel: Path) -> int:
    if _safe_rel(rel):
        raise GateFailure(f"unsafe selected path: {rel.as_posix()!r}")
    current = os.dup(root_fd)
    try:
        directory_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        for part in rel.parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=current)
            os.close(current)
            current = next_fd
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        return os.open(rel.name, file_flags, dir_fd=current)
    finally:
        os.close(current)


def _same_file_state(before: os.stat_result, after: os.stat_result) -> bool:
    fields = (
        "st_dev",
        "st_ino",
        "st_mode",
        "st_size",
        "st_mtime_ns",
        "st_ctime_ns",
    )
    return all(getattr(before, name) == getattr(after, name) for name in fields)


def snapshot_selected(
    source: Path,
    selected: list[Path],
    max_file_bytes: int,
) -> tuple[list[Snapshot], list[Finding]]:
    snapshots: list[Snapshot] = []
    findings: list[Finding] = []
    root_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    root_fd = os.open(source, root_flags)
    try:
        for rel in selected:
            posix = rel.as_posix()
            try:
                fd = _open_beneath(root_fd, rel)
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                    findings.append(
                        Finding(posix, "symlink", "symlinked path components are not published")
                    )
                    continue
                raise GateFailure(f"cannot open selected file {posix}: {exc}") from exc

            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode):
                    findings.append(
                        Finding(posix, "non_regular", "selected entry is not a regular file")
                    )
                    continue
                if before.st_size > max_file_bytes:
                    findings.append(
                        Finding(
                            posix,
                            "oversize",
                            f"{before.st_size} bytes > max_file_bytes {max_file_bytes}",
                        )
                    )
                    continue

                chunks: list[bytes] = []
                remaining = max_file_bytes + 1
                while remaining > 0:
                    chunk = os.read(fd, min(65536, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                raw = b"".join(chunks)
                after = os.fstat(fd)
                if not _same_file_state(before, after) or len(raw) != after.st_size:
                    raise GateFailure(f"selected file changed while being snapshotted: {posix}")
                if len(raw) > max_file_bytes:
                    findings.append(
                        Finding(
                            posix,
                            "oversize",
                            f"{len(raw)} bytes > max_file_bytes {max_file_bytes}",
                        )
                    )
                    continue
                snapshots.append(Snapshot(rel=rel, raw=raw, sha256=_sha256(raw)))
            finally:
                os.close(fd)
    finally:
        os.close(root_fd)
    return snapshots, findings


def scan_snapshot(
    snapshot: Snapshot,
    deny: Denylists,
    manifest: dict[str, Any],
) -> list[Finding]:
    rel = snapshot.rel
    posix = rel.as_posix()
    if snapshot.sha256 in deny.key_hashes:
        return [Finding(posix, "known_secret", "content digest is a known secret")]

    binary_allow = manifest.get("binary_allow", {})
    if rel.suffix.lower() not in TEXT_SUFFIXES:
        if binary_allow.get(posix) != snapshot.sha256:
            return [Finding(posix, "unscannable", "binary not pinned in binary_allow")]
        return []

    try:
        text = snapshot.raw.decode("utf-8")
    except UnicodeDecodeError:
        if binary_allow.get(posix) != snapshot.sha256:
            return [Finding(posix, "undecodable", "non-UTF-8 file is not pinned")]
        return []
    return scan_text(rel, text, deny)


def _finding_fingerprint(finding: Finding) -> tuple[str, int | None]:
    return finding.rule, finding.line


def _apply_synthetic_pins(
    snapshots: list[Snapshot],
    findings: list[Finding],
    manifest: dict[str, Any],
) -> list[Finding]:
    expected = manifest.get("expected_findings", {})
    snapshots_by_path = {item.rel.as_posix(): item for item in snapshots}
    findings_by_path: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_path.setdefault(finding.path, []).append(finding)

    remaining: list[Finding] = []
    for path, path_findings in findings_by_path.items():
        spec = expected.get(path)
        if spec is None:
            remaining.extend(path_findings)
            continue
        snapshot = snapshots_by_path.get(path)
        if snapshot is None:
            remaining.extend(path_findings)
            continue
        if snapshot.sha256 != spec["sha256"]:
            remaining.append(
                Finding(path, "synthetic_pin_mismatch", "selected bytes do not match pin")
            )
            continue
        if any(item.rule not in SYNTHETIC_WAIVABLE_RULES for item in path_findings):
            remaining.extend(path_findings)
            continue
        observed = Counter(_finding_fingerprint(item) for item in path_findings)
        declared = Counter(
            (item["rule"], item.get("line"))
            for item in spec["findings"]
        )
        if observed != declared:
            remaining.append(
                Finding(
                    path,
                    "synthetic_scan_mismatch",
                    "observed findings do not exactly match the pinned fingerprints",
                )
            )

    for path, spec in expected.items():
        snapshot = snapshots_by_path.get(path)
        if snapshot is None:
            raise GateFailure(f"synthetic pin names an unselected file: {path}")
        if path not in findings_by_path:
            remaining.append(
                Finding(
                    path,
                    "synthetic_scan_mismatch",
                    "pinned synthetic findings were not reproduced",
                )
            )
        elif snapshot.sha256 != spec["sha256"]:
            # A mismatch may already have been emitted above; keep one finding.
            if not any(
                item.path == path and item.rule == "synthetic_pin_mismatch"
                for item in remaining
            ):
                remaining.append(
                    Finding(path, "synthetic_pin_mismatch", "selected bytes do not match pin")
                )
    return remaining


def _tree_digest(files: dict[str, str]) -> str:
    return _sha256(canonical_json(files))


def _public_receipt(
    manifest: dict[str, Any],
    manifest_raw: bytes,
    snapshots: list[Snapshot],
    excluded_count: int,
    deny: Denylists,
) -> dict[str, Any]:
    files = {
        snapshot.rel.as_posix(): snapshot.sha256
        for snapshot in sorted(snapshots, key=lambda item: item.rel.as_posix())
    }
    payload_bytes = sum(len(snapshot.raw) for snapshot in snapshots)
    return {
        "schema": PUBLIC_RECEIPT_SCHEMA,
        "gate": GATE_VERSION,
        "gate_sha256": GATE_IMPLEMENTATION_SHA256,
        "manifest_sha256": _sha256(manifest_raw),
        "policy_coverage": deny.coverage,
        "policy_sha256": deny.policy_sha256,
        "profile": manifest.get("profile", "house_projection"),
        "target": manifest["target"],
        "selected": len(files),
        "excluded": excluded_count,
        "selected_file_count": len(files),
        "payload_bytes": payload_bytes,
        "files": files,
        "tree_sha256": _tree_digest(files),
    }


def _roots_overlap(first: Path, second: Path) -> bool:
    return (
        first == second
        or first in second.parents
        or second in first.parents
    )


def _validate_output(source: Path, out: Path | None, check: bool) -> Path | None:
    if check or out is None:
        return None
    source_root = source.resolve(strict=True)
    output = out.resolve(strict=False)
    if _roots_overlap(source_root, output):
        raise GateFailure("source and output roots overlap")
    if out.exists() or out.is_symlink():
        raise GateFailure("output path already exists; refusing to replace it")
    parent = out.parent
    if not parent.is_dir() or parent.is_symlink():
        raise GateFailure("output parent must be an existing non-symlink directory")
    return output


def _open_directory_chain_at(root_fd: int, parts: tuple[str, ...]) -> int:
    current = os.dup(root_fd)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        for part in parts:
            try:
                os.mkdir(part, mode=0o755, dir_fd=current)
            except FileExistsError:
                pass
            following = os.open(part, flags, dir_fd=current)
            os.fsync(current)
            os.close(current)
            current = following
        return current
    except Exception:
        os.close(current)
        raise


def _write_file_at(root_fd: int, rel: Path, raw: bytes) -> None:
    if _safe_rel(rel):
        raise GateFailure(f"unsafe export path: {rel.as_posix()!r}")
    directory_fd = _open_directory_chain_at(root_fd, rel.parts[:-1])
    try:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(
            rel.name,
            flags,
            0o644,
            dir_fd=directory_fd,
        )
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                count = os.write(descriptor, view[written:])
                if count <= 0:
                    raise GateFailure("short write while staging projection")
                written += count
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _rename_noreplace(
    source_dir_fd: int,
    source_name: str,
    destination_dir_fd: int,
    destination_name: str,
) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    system = platform.system()
    if system == "Darwin":
        function = getattr(libc, "renameatx_np", None)
        flag = 0x00000004  # RENAME_EXCL
    elif system == "Linux":
        function = getattr(libc, "renameat2", None)
        flag = 0x00000001  # RENAME_NOREPLACE
    else:
        function = None
        flag = 0
    if function is None:
        raise GateFailure("atomic no-replace directory commit is unavailable")
    function.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    result = function(
        source_dir_fd,
        os.fsencode(source_name),
        destination_dir_fd,
        os.fsencode(destination_name),
        flag,
    )
    if result != 0:
        error = ctypes.get_errno()
        if error in {errno.EEXIST, errno.ENOTEMPTY}:
            raise GateFailure(
                "output appeared during export; refusing to replace it"
            )
        raise GateFailure(
            f"atomic no-replace directory commit failed: "
            f"{os.strerror(error)}"
        )


def _read_exact_at(root_fd: int, rel: Path, expected_size: int) -> bytes:
    descriptor = _open_beneath(root_fd, rel)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise GateFailure(f"committed path is not regular: {rel.as_posix()}")
        chunks: list[bytes] = []
        remaining = expected_size + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _inventory_files_at(root_fd: int) -> set[str]:
    files: set[str] = set()

    def visit(directory_fd: int, parent: tuple[str, ...]) -> None:
        try:
            entries = sorted(os.scandir(directory_fd), key=lambda item: item.name)
        except OSError as exc:
            raise GateFailure("cannot inventory committed projection") from exc
        for entry in entries:
            parts = parent + (entry.name,)
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise GateFailure("cannot inspect committed projection") from exc
            if stat.S_ISDIR(metadata.st_mode):
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_NOFOLLOW", 0)
                )
                child = os.open(entry.name, flags, dir_fd=directory_fd)
                try:
                    visit(child, parts)
                finally:
                    os.close(child)
            elif stat.S_ISREG(metadata.st_mode):
                files.add("/".join(parts))
            else:
                raise GateFailure("committed projection contains a non-regular entry")

    visit(root_fd, ())
    return files


def _verify_committed_projection(
    root_fd: int,
    snapshots: list[Snapshot],
    public_receipt_raw: bytes,
) -> None:
    expected = {
        snapshot.rel.as_posix(): snapshot.raw
        for snapshot in snapshots
    }
    expected["release-receipt.json"] = public_receipt_raw
    observed_paths = _inventory_files_at(root_fd)
    if observed_paths != set(expected):
        raise GateFailure("committed projection file set differs from snapshot")
    for rel, raw in expected.items():
        observed = _read_exact_at(root_fd, Path(rel), len(raw))
        if observed != raw:
            raise GateFailure(
                f"committed projection bytes differ from snapshot: {rel}"
            )


def _export(
    source: Path,
    out: Path,
    snapshots: list[Snapshot],
    public_receipt_raw: bytes,
) -> None:
    transaction_path = Path(
        tempfile.mkdtemp(prefix=f".{out.name}.transaction-", dir=str(out.parent))
    )
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    transaction_fd = os.open(transaction_path, directory_flags)
    parent_fd = os.open(out.parent, directory_flags)
    payload_fd: int | None = None
    committed = False
    try:
        if _roots_overlap(
            source.resolve(strict=True),
            transaction_path.resolve(strict=True),
        ):
            raise GateFailure("source and staging roots overlap")
        os.mkdir("payload", mode=0o755, dir_fd=transaction_fd)
        payload_fd = os.open("payload", directory_flags, dir_fd=transaction_fd)
        for snapshot in snapshots:
            _write_file_at(payload_fd, snapshot.rel, snapshot.raw)
        _write_file_at(
            payload_fd,
            Path("release-receipt.json"),
            public_receipt_raw,
        )
        os.fsync(payload_fd)
        os.fsync(transaction_fd)
        _rename_noreplace(
            transaction_fd,
            "payload",
            parent_fd,
            out.name,
        )
        committed = True
        output_fd = os.open(out.name, directory_flags, dir_fd=parent_fd)
        try:
            staged_stat = os.fstat(payload_fd)
            output_stat = os.fstat(output_fd)
            if (
                staged_stat.st_dev != output_stat.st_dev
                or staged_stat.st_ino != output_stat.st_ino
            ):
                raise GateFailure(
                    "committed output is not the verified staging directory"
                )
            _verify_committed_projection(
                output_fd,
                snapshots,
                public_receipt_raw,
            )
        finally:
            os.close(output_fd)
        os.fsync(parent_fd)
    except Exception:
        if committed and out.exists() and not out.is_symlink():
            shutil.rmtree(out)
        raise
    finally:
        if payload_fd is not None:
            os.close(payload_fd)
        os.close(parent_fd)
        os.close(transaction_fd)
        if transaction_path.exists():
            shutil.rmtree(transaction_path)


def run(
    source: Path,
    manifest_path: Path,
    out: Path | None,
    secrets: Path,
    check: bool,
) -> tuple[int, dict[str, Any]]:
    if not source.is_dir() or source.is_symlink():
        raise GateFailure("source must be an existing non-symlink directory")
    source = source.resolve(strict=True)
    output = _validate_output(source, out, check)
    manifest, manifest_raw = load_manifest(manifest_path)
    deny = load_denylists(secrets, manifest.get("profile", "house_projection"))

    selected, excluded = select(source, manifest["include"])
    if not selected:
        raise GateFailure("manifest selected zero entries")
    max_files = _positive_int(manifest, "max_files", 1000)
    if len(selected) > max_files:
        raise GateFailure(f"selection has {len(selected)} entries > max_files {max_files}")

    findings: list[Finding] = []
    eligible: list[Path] = []
    for rel in selected:
        path_findings = _path_findings(rel, deny)
        if path_findings:
            findings.extend(path_findings)
        else:
            eligible.append(rel)

    snapshots, snapshot_findings = snapshot_selected(
        source,
        eligible,
        _positive_int(manifest, "max_file_bytes", 1 << 20),
    )
    findings.extend(snapshot_findings)
    total_bytes = sum(len(snapshot.raw) for snapshot in snapshots)
    max_total_bytes = _positive_int(manifest, "max_total_bytes", 16 << 20)
    if total_bytes > max_total_bytes:
        raise GateFailure(
            f"selection snapshot is {total_bytes} bytes > max_total_bytes {max_total_bytes}"
        )

    snapshot_by_path = {
        snapshot.rel.as_posix(): snapshot
        for snapshot in snapshots
    }
    selected_names = set(snapshot_by_path)
    unused_binary_pins = set(manifest.get("binary_allow", {})) - selected_names
    if unused_binary_pins:
        raise GateFailure(
            "binary_allow contains unselected path(s): "
            + ", ".join(sorted(unused_binary_pins))
        )

    try:
        manifest_rel = manifest_path.resolve(strict=True).relative_to(source)
    except ValueError:
        manifest_rel = None
    if manifest_rel is not None and manifest_rel.as_posix() in selected_names:
        if snapshot_by_path[manifest_rel.as_posix()].sha256 != _sha256(manifest_raw):
            raise GateFailure("selected manifest bytes changed after policy load")

    try:
        gate_rel = Path(__file__).resolve(strict=True).relative_to(source)
    except ValueError:
        gate_rel = None
    if gate_rel is not None and gate_rel.as_posix() in selected_names:
        if (
            snapshot_by_path[gate_rel.as_posix()].sha256
            != GATE_IMPLEMENTATION_SHA256
        ):
            raise GateFailure("selected gate bytes differ from executed implementation")

    try:
        fold_policy_rel = EGRESS_FOLD_POLICY_PATH.resolve(
            strict=True
        ).relative_to(source)
    except ValueError:
        fold_policy_rel = None
    if (
        fold_policy_rel is not None
        and fold_policy_rel.as_posix() in selected_names
        and snapshot_by_path[fold_policy_rel.as_posix()].sha256
        != EGRESS_FOLD_POLICY_SHA256
    ):
        raise GateFailure(
            "selected egress fold policy differs from executed policy"
        )

    for snapshot in snapshots:
        findings.extend(scan_snapshot(snapshot, deny, manifest))
    findings = _apply_synthetic_pins(snapshots, findings, manifest)

    private_report: dict[str, Any] = {
        "gate": GATE_VERSION,
        "target": manifest["target"],
        "profile": manifest.get("profile", "house_projection"),
        "source": str(source),
        "selected": len(selected),
        "excluded": len(excluded),
        "excluded_paths": [path.as_posix() for path in excluded],
        "policy_coverage": deny.coverage,
        "policy_sha256": deny.policy_sha256,
        "findings": [
            {
                "path": item.path,
                "rule": item.rule,
                "detail": item.detail,
                "line": item.line,
            }
            for item in findings
        ],
    }
    if findings:
        private_report["verdict"] = "BLOCKED"
        private_report["written"] = False
        return 2, private_report

    public_receipt = _public_receipt(
        manifest,
        manifest_raw,
        snapshots,
        len(excluded),
        deny,
    )
    public_receipt_raw = canonical_json(public_receipt) + b"\n"
    try:
        public_receipt_text = public_receipt_raw.decode("utf-8")
    except UnicodeDecodeError as exc:  # pragma: no cover - canonical JSON is UTF-8
        raise GateFailure("generated public receipt is not UTF-8") from exc
    generated_findings = _path_findings(Path("release-receipt.json"), deny)
    generated_findings.extend(
        scan_text(Path("release-receipt.json"), public_receipt_text, deny)
    )
    if generated_findings:
        private_report["verdict"] = "BLOCKED"
        private_report["written"] = False
        private_report["findings"] = [
            {
                "path": item.path,
                "rule": item.rule,
                "detail": item.detail,
                "line": item.line,
            }
            for item in generated_findings
        ]
        return 2, private_report

    private_report.update(public_receipt)
    private_report["public_receipt"] = public_receipt
    private_report["verdict"] = "CLEAN"
    if check or output is None:
        private_report["written"] = False
        return 0, private_report

    _export(source, output, snapshots, public_receipt_raw)
    private_report["written"] = True
    return 0, private_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Code House public projection gate (fail-closed)"
    )
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument(
        "--secrets",
        type=Path,
        default=Path.home() / "OMPU_shared" / ".secrets",
    )
    parser.add_argument("--check", action="store_true", help="scan only")
    parser.add_argument("--json", action="store_true", help="emit private report JSON")
    args = parser.parse_args(argv)

    if not args.check and args.out is None:
        message = "--out is required unless --check"
        if args.json:
            _emit_json_error(
                error_code="invalid_arguments",
                error_type="ArgumentError",
                message=message,
            )
        else:
            print(f"release_gate: {message}", file=sys.stderr)
        return 3

    try:
        code, report = run(
            args.source,
            args.manifest,
            args.out,
            args.secrets,
            args.check,
        )
    except GateFailure as exc:
        if args.json:
            _emit_json_error(
                error_code="gate_failure",
                error_type=type(exc).__name__,
                message=str(exc),
            )
        else:
            print(
                f"release_gate: BLOCKED (gate failure): {exc}",
                file=sys.stderr,
            )
        return 3
    except Exception as exc:  # noqa: BLE001 - unknown failure must fail closed
        if args.json:
            _emit_json_error(
                error_code="unexpected_failure",
                error_type=type(exc).__name__,
                message="unexpected gate failure",
            )
        else:
            print(
                f"release_gate: BLOCKED (unexpected {type(exc).__name__}): {exc}",
                file=sys.stderr,
            )
        return 3

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    elif code == 0:
        print(
            "release_gate: CLEAN  "
            f"selected={report['selected']} excluded={report['excluded']} "
            f"tree={report['tree_sha256'][:12]} written={report['written']}"
        )
    else:
        print(
            f"release_gate: BLOCKED  {len(report['findings'])} finding(s)",
            file=sys.stderr,
        )
        for finding in report["findings"][:50]:
            location = f":{finding['line']}" if finding.get("line") else ""
            print(
                f"  {finding['path']}{location}  "
                f"[{finding['rule']}]  {finding['detail']}",
                file=sys.stderr,
            )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
