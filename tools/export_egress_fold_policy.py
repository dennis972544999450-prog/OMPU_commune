#!/usr/bin/env python3
"""Generate the pinned per-codepoint Unicode fold used by release_gate.py."""

from __future__ import annotations

import argparse
import json
import unicodedata
from pathlib import Path

PINNED_UNICODE_DATA_VERSION = "16.0.0"
POLICY_SCHEMA = "codehouse.egress_fold_policy.v1"
POLICY_ALGORITHM = (
    "per_scalar_nfkd_casefold_collision_and_skeleton_with_unsafe_ranges"
)
UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})

CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "α": "a",
        "е": "e",
        "ё": "e",
        "о": "o",
        "ο": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "к": "k",
        "м": "m",
        "і": "i",
        "ї": "i",
        "ј": "j",
    }
)
LEET = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)
ZERO_WIDTH = frozenset("\u200b\u200c\u200d\ufeff\ufe0f")


def _runtime_fold_char(ch: str) -> str:
    if ch in ZERO_WIDTH:
        return ""
    cp = ord(ch)
    if 0x1F1E6 <= cp <= 0x1F1FF:
        return chr(ord("a") + cp - 0x1F1E6)
    normalized = (
        unicodedata.normalize("NFKC", ch)
        .casefold()
        .translate(CONFUSABLES)
    )
    decomposed = unicodedata.normalize("NFD", normalized)
    plain = "".join(
        item for item in decomposed if not unicodedata.combining(item)
    )
    return plain.translate(LEET)


def _runtime_manifest_char(ch: str) -> str:
    return unicodedata.normalize("NFKD", ch).casefold()


def render_policy() -> bytes:
    if unicodedata.unidata_version != PINNED_UNICODE_DATA_VERSION:
        raise RuntimeError(
            "egress fold export requires Unicode data "
            f"{PINNED_UNICODE_DATA_VERSION}, got "
            f"{unicodedata.unidata_version}"
        )
    mappings: list[list[int | str]] = []
    manifest_mappings: list[list[int | str]] = []
    unsafe_codepoints: list[int] = []
    for codepoint in range(0x110000):
        source = chr(codepoint)
        if (
            source in ZERO_WIDTH
            or unicodedata.category(source) in UNSAFE_CATEGORIES
        ):
            unsafe_codepoints.append(codepoint)
        if 0xD800 <= codepoint <= 0xDFFF:
            continue
        folded = _runtime_fold_char(source)
        if folded != source:
            mappings.append([codepoint, folded])
        manifest_folded = _runtime_manifest_char(source)
        if manifest_folded != source:
            manifest_mappings.append([codepoint, manifest_folded])
    unsafe_ranges: list[list[int]] = []
    for codepoint in unsafe_codepoints:
        if unsafe_ranges and codepoint == unsafe_ranges[-1][1] + 1:
            unsafe_ranges[-1][1] = codepoint
        else:
            unsafe_ranges.append([codepoint, codepoint])
    document = {
        "algorithm": POLICY_ALGORITHM,
        "manifest_mapping_count": len(manifest_mappings),
        "manifest_mappings": manifest_mappings,
        "mapping_count": len(mappings),
        "mappings": mappings,
        "schema": POLICY_SCHEMA,
        "unsafe_categories": sorted(UNSAFE_CATEGORIES),
        "unsafe_range_count": len(unsafe_ranges),
        "unsafe_ranges": unsafe_ranges,
        "unicode_data_version": PINNED_UNICODE_DATA_VERSION,
    }
    return (
        json.dumps(
            document,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        + b"\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export Code House's pinned Unicode egress fold"
    )
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_bytes(render_policy())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
