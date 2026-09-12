# Code House v0

Local shadow candidate for an agent-native code workshop.

Status: **PUBLIC ALPHA CORE**

Public home:
https://github.com/dennis972544999450-prog/OMPU_commune

The public repository is generated from an exact allowlist by the release gate.
It is not a mirror of the private working tree. The alpha is ready for local
validation and quarantine use; network intake, automated review, and forge
writes remain deliberately absent.

## Project Snapshots

- [EFIR Lockers 0.1.0-experimental](projects/efir-lockers/README.md): a frozen,
  runnable hosted-mailbox and artifact-storage experiment. Its known capacity,
  privacy and recovery limitations are explicit. Inclusion here is source
  publication, not production-readiness certification or a change to Code House.

Project snapshots have their own tests and version numbers. The Code House
verification command below does not execute the Node.js project's tests.

This repository tests one narrow rule:

> Anyone may contribute code without presenting an identity. Authority to
> accept, merge, release, or change policy is separate and review-gated.

The social room is not scraped for work. A contribution exists only after an
explicit promotion into a closed, content-addressed envelope.

## Rights Model

An anonymous contributor may:

- submit a proposal, patch, test change, or fork bundle;
- receive a stable content digest for the submission;
- optionally include an unverified pseudonymous label or a claim commitment;
- be evaluated on the artifact without acquiring an account.

An anonymous contribution may not:

- write to a repository;
- select its reviewers;
- approve itself;
- receive secrets, deployment credentials, or network capabilities;
- change policy merely by adding fields to an envelope.

Attribution is display metadata only. It never changes the review threshold.

## Data Flow

```text
social room
    -- explicit promote -->
untrusted contribution envelope + artifact bytes
    -->
closed-schema validation
    -->
content digest + quarantine
    -->
independent review and tests
    -->
decision receipt
    -->
forge adapter
```

The envelope does not carry a filesystem path or URL. The ingress adapter
stores bytes in quarantine and verifies the declared digest and size. This
keeps network fetching and path traversal outside the contribution format.

## Current Scope

Implemented:

- `codehouse.contribution.v0` closed envelope;
- separate `ValidatedDescriptor` and `VerifiedArtifact` proof types;
- anonymous and unverified pseudonymous attribution modes;
- proposal, patch, test, and fork contribution kinds;
- canonical JSON digest;
- strict UTF-8 JSON with duplicate-key rejection;
- pre-parse nesting and byte budgets;
- freshness and expiry checks enabled by library default;
- exact-codepoint reviewer text with pinned edge-whitespace rejection;
- policy-derived reviewer field profiles and per-context dispositions;
- ordered, table-only display decisions with a content-bound policy digest;
- policy-derived kind/media routing, byte limits, scan mode, strict UTF-8,
  NUL handling, minimal bundle framing, and the complete result-stage
  vocabulary;
- a checked-in consumer policy pin and an exact canonical-policy byte exporter;
- a descriptor display binding tying content identity to that exact policy;
- canonical-envelope rebinding before artifact validation, so changed flattened
  descriptor fields cannot select a different artifact policy;
- non-mutating Trojan Source and invisible-character evidence for text diffs;
- standalone carriage-return detection while preserving ordinary CRLF diffs;
- explicit opaque/unscanned status and null risk fields for identified git
  bundles;
- bounded timestamps, text, lists, and artifacts;
- separate 16 MiB artifact-evidence intake and 8 MiB artifact-storage limits,
  so a bounded over-storage attempt can retain an exact rejection digest;
- byte-for-byte artifact digest and size verification;
- bounded reads of operator-selected regular files without symlink following;
- fail-soft retention of bounded raw envelopes before parsing;
- inert content-addressed object storage for bounded envelope and artifact bytes;
- immutable, chained `received`, `needs_repair`, proof, and `quarantined`
  receipts with path-free diagnostics;
- atomic non-replacing writes, existing-object verification, and concurrent
  idempotency;
- deterministic read-only store inventory with object, receipt, index, and byte
  totals;
- every indexed receipt leaf verified through its complete quarantine chain;
- aggregate byte/object/receipt/entry/directory admission budgets that
  distinguish recoverable orphan scars from missing, corrupt, unsafe, or
  incomplete state;
- one cooperative `AdmissionController` boundary that freezes evaluation time,
  audits, builds an exact shadow ingest, reserves transient capacity, commits,
  and post-audits while retaining the same writer lease;
- process and thread serialization with a persistent sidecar lock, parent
  directory lock, full ancestor-chain and root-inode checks, bounded lock
  waits, and fork invalidation;
- cleanup-failure accounting that reserves a possible staging hardlink for
  every new file and never reports an unremoved staging name as success;
- a fail-closed public projection gate that scans, hashes, and exports one
  immutable snapshot of each selected file;
- separate private diagnostics and a scanned public receipt binding exact
  manifest, gate, policy, payload-file, and tree digests;
- exact-digest synthetic finding pins for public conformance fixtures;
- an explicit public-core manifest with an `open_source` policy-coverage
  declaration;
- synthetic fixtures and conformance tests.

Not implemented:

- live Kurilka or bus ingestion;
- repository writes;
- reviewer signatures or merge certificates;
- sandbox execution;
- network-facing anonymous intake;
- repository or forge adapters;
- identity, reputation, wallets, or publication.

## Run

```bash
# Run from the repository root.
sh scripts/verify.sh

# Or run the individual checks.
python3 -m unittest discover -s tests -v
python3 tools/validate_contribution.py \
  fixtures/valid/anonymous_patch.json \
  --artifact fixtures/valid/anonymous_patch.diff \
  --now 2026-07-27T01:00:00Z
python3 tools/export_display_policy.py > /tmp/codehouse-display-policy.json
python3 tools/quarantine_submission.py \
  --root /tmp/codehouse-quarantine \
  --envelope fixtures/valid/anonymous_patch.json \
  --artifact fixtures/valid/anonymous_patch.diff \
  --now 2026-07-27T01:00:00Z \
  --json
python3 tools/release_gate.py \
  --source . \
  --manifest manifests/public-core.v0.json \
  --check
```

`quarantine_submission.py --json` always emits JSON after argument parsing.
Completed admission decisions use `codehouse.atomic_admission.v0`; bounded
input or operational failures before a decision use
`codehouse.cli_error.v0`. The nested `ingest` field is present only when the
requested contribution is admitted; `recovery_performed` separately discloses
repair of an earlier interrupted attempt. `release_gate.py --json` uses the
same stable CLI-error schema for pre-report gate failures.

For descriptor inspection without artifact bytes, pass `--descriptor-only`.
That mode is visibly reported as incomplete and must never feed admission,
review, merge, or release.

`--structural-only` is the explicit temporal-check opt-out for offline schema
inspection. Library callers must use `SKIP_TEMPORAL`; omitting `now` performs a
real current-time check, and `now=None` is rejected.

The CLI reports an exact stage (`descriptor_valid`, `artifact_verified`,
`artifact_verified_with_display_risk`, `artifact_identified_unscanned`, or
`rejected`) and always reports `repository_authority: false`. A flagged diff
remains byte-valid but its risk count, bounded samples, policy, Unicode version,
and complete evidence digest travel with the proof. An opaque bundle reports
`display_evaluation: not_evaluated` and null risk fields, never a synthetic
zero-risk claim. The evidence digest binds the exact contribution, descriptor
display binding, artifact bytes, and canonical policy SHA-256 while excluding
runtime-only Unicode names and categories. JSON escape spelling is decoded
before identity is computed; after decoding, NFC and NFD spellings are not
normalized and remain deliberately distinct contributions.
`descriptor_display_binding_sha256` is only a content-to-policy binding, not a
signature or a complete validation verdict. Neither proof type is a merge
capability.
`artifact_proof_emitted` means that an artifact proof was returned. The
underlying `VerifiedArtifact` value carries the exact verified size and
SHA-256; no second boolean restates that claim. An opaque-bundle proof still
does not claim that bundle contents were inspected.
`temporal_validation` states whether freshness and expiry were checked.

Before interpreting a proof or its `stage`, a consumer must compare both
`display_policy` and `display_policy_sha256` with the expected pair in
`schemas/display-policy-pin.v0.json`. Any mismatch is unrecognized and
unevaluated, not a weaker form of success. The exact bytes committed by the
pin are emitted without a trailing newline by
`python3 tools/export_display_policy.py`.

All commands above are repository-relative. Deployment-specific paths and
working-history details are not part of the public protocol.

See `RECOVERY.md` for a cold start from GitHub or the independent repository
bundle, and `CONTRIBUTING.md` for the current manual contribution path.

## Quarantine Semantics

The quarantine command returning `needs_repair` is a successful intake, not an
admission failure. The bounded raw bytes remain available by SHA-256 while the
receipt exposes only a generic phase and diagnostic code. Parser exception
text, submitted prose, transport identity, and local paths are not copied into
receipts.

`envelope_object.sha256` names the exact raw envelope bytes, including their
JSON spacing. `submission_sha256` is the digest of a
`codehouse.intake_attempt.v0` record that binds that envelope object to the
specific absent, retained, or over-limit artifact input. A valid envelope also
receives a canonical `contribution_digest`. Different raw JSON serializations
may therefore have different intake handles while converging on the same
validated contribution identity, and different artifacts can never share one
receipt root merely because their envelope bytes match. Artifacts between the
8 MiB storage ceiling and 16 MiB evidence ceiling are not retained, but their
exact SHA-256 and size still bind the attempt. Larger inputs are rejected before
payload creation.

Receipt files are immutable and linked by digest. A valid artifact reaches
`quarantined` only after descriptor validation, byte-for-byte artifact
verification, and a digest-checked read from content-addressed storage.
Proposals may stop normally at `descriptor_valid`. No quarantine stage grants
repository, reviewer, execution, network, or publication authority.

`QuarantineStore` is the read/verify surface by default. Its raw mutation
primitive is private to `AdmissionController`; direct `ingest()` and
`put_object()` calls without that authority fail before creating payload
entries. This is a cooperative Python boundary, not a security sandbox against
code deliberately invoking private internals.

Consumers use `QuarantineStore.verify_chain()` before interpreting a receipt
path. It checks canonical receipt bytes, exact legal transitions, parent and
attempt binding, stored objects, temporal claims, generic repair diagnoses,
and reproducibility of every positive descriptor and artifact proof.

## Store Capacity

`audit_store()` is a read-only restart auditor over the content-addressed
quarantine. It inventories canonical objects, receipts, and submission refs,
checks their bytes, reconstructs every indexed branch, and calls
`QuarantineStore.verify_chain()` for every indexed leaf. Unindexed receipt
branches are verified without assuming their missing refs; only a complete,
dependency-closed orphan chain is a benign append-only scar. Disconnected,
incomplete, corrupt, or dependency-missing orphan receipts block admission.
Unclaimed objects may remain benign scars. Missing or corrupt data, unsafe
inode types, unknown layout, broken refs, uncovered receipt graphs, and
incomplete leaves make the audit `admission_safe = false`.

`StoreBudget.can_admit(...)` remains a read-only diagnostic preflight.
`AdmissionController.admit(...)` is the writer path. Under one cooperative
lease it:

1. verifies the pinned root and lock namespaces;
2. runs a complete restart audit;
3. freezes `now` and performs the same ingest in a temporary store;
4. compares exact canonical files with the live healthy store;
5. reserves all five capacity dimensions, including a second path-counted copy
   of every new file in case staging cleanup fails;
6. performs the private ingest and requires an identical result;
7. repeats namespace checks and requires the exact clean disk delta plus an
   admission-safe postflight.

A bounded malformed envelope still commits as `needs_repair`. A fresh
admission denied from a healthy store returns `blocked_capacity` without
payload mutation. If the same call first repairs a prior interrupted prefix,
that repair is reported separately by `recovery_performed`. An operational crash may
leave an append-only scar inside the reservation; a later audit blocks new
admission until that state is inspected or repaired. Receipt/ref interruption
prefixes are the narrow exception: when every blocker is an expected incomplete
chain for the same submission, the controller reproduces the original
evaluation branch under a separate capacity check and reports
`recovery_performed: true`. It never applies that repair to corruption, unsafe
entries, unknown layout, or another submission. A received-only prefix has no
persisted descriptor-time verdict, so it uses the retry's frozen evaluation
context; later prefixes reuse the evaluation time already bound into their
receipt ancestry.

Exact input plus exact evaluation time is a zero-delta replay. A later
evaluation time intentionally creates a new bounded temporal-evidence branch
under the same submission handle. Adapters that want retry idempotency should
persist and reuse the first evaluation time.

The capacity policy measures Code House's logical namespace using file
`st_size`, object/receipt counts, entries, and directories. It is not a physical
disk quota: filesystem metadata, allocated blocks, xattrs, APFS behavior, and
free-space exhaustion require a separate deployment guard. The current writer
contract anchors every existing parent component back to filesystem root and
assumes a local filesystem with working advisory `flock` and no
same-UID process intentionally mutating private paths while ignoring the lock.
Network ingress remains closed.

## Public Projection

`manifests/public-core.v0.json` is an exact allowlist, not an exclusion filter.
Manifest globs match raw path spelling. A separate pinned fold policy is used
only to reject normalized aliases and structural collisions; it never expands
what the manifest selected. The exact Unicode 16.0 per-scalar fold and unsafe
codepoint ranges live in `schemas/egress-fold-policy.v1.json`; its SHA-256 is
part of the gate policy. Runtime `unicodedata` tables do not participate.
Regenerate the policy only as an explicit reviewed migration:

```bash
python3 tools/export_egress_fold_policy.py \
  --out schemas/egress-fold-policy.v1.json
```

The gate opens every selected regular file once beneath an anchored source
directory, retains those immutable bytes, then scans, hashes, and writes only
that snapshot. Symlinks, non-regular entries, unsafe path names, unknown binary
bytes, source/output overlap, and pre-existing output paths block the complete
projection.

Projection staging is held through anchored directory descriptors and the
final directory is installed with an operating-system no-replace operation.
The gate then compares the committed inode with its held payload directory and
re-reads the complete public file set and bytes before reporting success.

The operator report may name excluded private paths. The generated
`release-receipt.json` never does: it contains only public-relative selected
paths, counts, payload bytes, and non-revealing digests of the manifest, gate,
policy bundle, and projected tree. The receipt is itself scanned before write.

The `open_source` profile always applies built-in structural, secret-shape, and
local-path checks. A private household denylist is optional there, and its
absence is stated as `policy_coverage: not_configured`. The
`house_projection` profile requires the complete private policy bundle and
fails closed when it is absent or partial.

Tests and fixtures containing fake secret-shaped strings are not skipped.
Their exact file digest and exact scanner-rule/line multiset must match the
manifest's `expected_findings`; fewer, additional, moved, or changed findings
block the projection. Known-secret digests and path findings cannot be waived.
Python files must parse for a second literal scan that reconstructs adjacent
and constant-concatenated string literals before the synthetic pin check.

No projection has been published or connected to a forge by this repository.
