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

"$PYTHON_BIN" - "$TMP_ROOT/release-gate.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as stream:
    result = json.load(stream)

if result.get("verdict") != "CLEAN":
    raise SystemExit("public release gate is not clean")
if result.get("selected") != result.get("selected_file_count"):
    raise SystemExit("release receipt selected-file counts disagree")
PY

echo "Code House verification complete"
