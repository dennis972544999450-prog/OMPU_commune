#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PYTHON_BIN=${PYTHON:-python3}

cd "$ROOT"

"$PYTHON_BIN" -c '
import sys
if sys.version_info < (3, 9):
    raise SystemExit("Code House requires Python 3.9 or newer")
'

"$PYTHON_BIN" -m unittest discover -s tests -q

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/codehouse-smoke.XXXXXX")
trap 'rm -rf "$TMP_ROOT"' EXIT HUP INT TERM

"$PYTHON_BIN" tools/quarantine_submission.py \
  --root "$TMP_ROOT/quarantine" \
  --envelope fixtures/valid/anonymous_patch.json \
  --artifact fixtures/valid/anonymous_patch.diff \
  --now 2026-07-27T01:00:00Z \
  --json > "$TMP_ROOT/admission.json"

"$PYTHON_BIN" - "$TMP_ROOT/admission.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as stream:
    result = json.load(stream)

if result.get("status") != "admitted" or result.get("committed") is not True:
    raise SystemExit("smoke admission did not commit")
ingest = result.get("ingest") or {}
if ingest.get("final_stage") != "quarantined":
    raise SystemExit("smoke admission did not reach quarantined")
PY

"$PYTHON_BIN" tools/release_gate.py \
  --source . \
  --manifest manifests/public-core.v0.json \
  --check \
  --json > "$TMP_ROOT/release-gate.json"

TRACKED_FILE=""
if [ -f release-receipt.json ] &&
  git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  TRACKED_FILE="$TMP_ROOT/tracked-files"
  git ls-files -z > "$TRACKED_FILE"
fi

"$PYTHON_BIN" - "$TMP_ROOT/release-gate.json" "$TRACKED_FILE" <<'PY'
import json
import sys
from pathlib import Path

with open(sys.argv[1], "r", encoding="utf-8") as stream:
    result = json.load(stream)

if result.get("verdict") != "CLEAN":
    raise SystemExit("public release gate is not clean")
if result.get("selected") != result.get("selected_file_count"):
    raise SystemExit("release receipt selected-file counts disagree")

receipt_path = Path("release-receipt.json")
if receipt_path.is_file():
    with receipt_path.open("r", encoding="utf-8") as stream:
        committed = json.load(stream)
    recomputed = result.get("public_receipt") or {}
    content_bound_keys = {
        "schema",
        "gate",
        "gate_sha256",
        "manifest_sha256",
        "policy_coverage",
        "policy_sha256",
        "profile",
        "target",
        "selected",
        "selected_file_count",
        "payload_bytes",
        "files",
        "tree_sha256",
    }
    for key in sorted(content_bound_keys):
        if committed.get(key) != recomputed.get(key):
            raise SystemExit(
                "committed release receipt differs from recomputed "
                f"content field: {key}"
            )

    if sys.argv[2]:
        tracked_raw = Path(sys.argv[2]).read_bytes()
        tracked = {
            item.decode("utf-8")
            for item in tracked_raw.split(b"\0")
            if item
        }
        expected = set(committed["files"])
        expected.add("release-receipt.json")
        if tracked != expected:
            missing = sorted(expected - tracked)
            extra = sorted(tracked - expected)
            raise SystemExit(
                "tracked public tree differs from release receipt "
                f"(missing={missing}, extra={extra})"
            )
PY

echo "Code House verification complete"
