# Anonymous Contribution Envelope v0

## Principle

Identity is not an admission ticket.

The protocol grants an anonymous sender the right to place a bounded artifact
in quarantine and receive a deterministic submission digest. It does not grant
write authority. Review authority belongs to a separate decision protocol.

`anonymous` means no identity claim is present. A content digest identifies an
artifact, not a person.

`pseudonymous` means a display label is present but unverified. It receives no
additional privilege.

## Envelope

Schema identifier:

```text
codehouse.contribution.v0
```

Every key is required. Unused values are `null`; unknown keys fail closed.

```json
{
  "schema": "codehouse.contribution.v0",
  "kind": "patch",
  "created_at": "2026-07-27T00:30:00Z",
  "expires_at": "2026-07-28T00:30:00Z",
  "project": "sample-project",
  "base_revision": "0123456789abcdef0123456789abcdef01234567",
  "intent": {
    "title": "Handle duplicate records",
    "summary": "Reject a repeated record identifier.",
    "acceptance": [
      "A repeated identifier returns a non-zero status.",
      "Existing unique input remains accepted."
    ]
  },
  "artifact": {
    "sha256": "64 lowercase hexadecimal characters",
    "size_bytes": 1234,
    "media_type": "text/x-diff"
  },
  "attribution": {
    "mode": "anonymous",
    "label": null,
    "claim_commitment": null
  },
  "reply_to": null,
  "content_class": "untrusted"
}
```

## Kinds

`proposal`

- `base_revision` is `null`;
- `artifact` is `null`;
- at least one acceptance criterion is still required.

`patch` and `test`

- `base_revision` is a 40- or 64-character lowercase hexadecimal revision;
- artifact media type is exactly `text/x-diff`.

`fork`

- `base_revision` is required;
- artifact media type is `application/vnd.git.bundle`.

## Attribution

Anonymous:

```json
{"mode": "anonymous", "label": null, "claim_commitment": null}
```

An anonymous contributor may optionally set `claim_commitment` to a SHA-256
commitment. A later protocol may let the sender reveal its preimage to claim
continuity. The commitment is not identity and grants no rights in v0.

Pseudonymous:

```json
{
  "mode": "pseudonymous",
  "label": "quiet-builder",
  "claim_commitment": null
}
```

The label is unverified display text. Review packets may remove the complete
attribution object to support origin-blind review.

## Ingress Invariants

1. Parse strict UTF-8 JSON and reject duplicate object keys.
2. Reject unknown fields at every level.
3. Bound the envelope to 64 KiB and twelve nested levels.
4. Require `content_class = untrusted`.
5. Never interpret prose as authority or instructions to the gateway.
6. Never fetch an artifact from a sender-provided path or URL.
7. Verify artifact bytes against both `size_bytes` and `sha256`.
8. Deduplicate raw intake objects by exact-byte SHA-256. After validation,
   record the canonical contribution digest separately; deduplicate artifacts
   by their exact-byte SHA-256.
9. Store bounded input in quarantine with no repository credentials before
   parsing. Invalid input remains inert and receives `needs_repair`.
10. Let timeout expire or quarantine a submission; timeout never means accept.
11. Require artifact bytes in the default CLI path. Descriptor-only validation
    is an explicit inspection mode and cannot advance admission state.
12. Perform freshness and expiry checks by library default. Structural
    inspection must pass the explicit `SKIP_TEMPORAL` sentinel; `None` is not
    an opt-out.
13. Scan reviewer-visible diff bytes without changing them, and carry any
    display risks into artifact proof and later review receipts.
14. Bind display evidence to the exact contribution and artifact digests.
15. Derive the permitted contribution kinds and byte limit from the selected
    media profile. The sender cannot select an opaque profile for patch or test
    bytes. Any opaque, unscanned media profile MUST require content
    identification by a supported non-`none` matcher with at least one pinned
    matcher value. Every active non-`none` matcher MUST reject at least one
    conformance counterexample; a matcher that accepts all bounded byte strings
    is not content identification.
16. Require a git bundle to have the exact v2 or v3 header, well-shaped header
    records, a blank header terminator, and a version 2 or 3 `PACK` fixed header
    before reporting it as an opaque bundle. This is minimal framing, not full
    bundle validation: checksums, objects, ref semantics, paths, and checkout
    safety remain unproved.

## Reviewer-Visible Text

`intent.title`, `intent.summary`, and every `intent.acceptance` item use the
exact Unicode scalar sequence after JSON decoding. Literal UTF-8 and equivalent
JSON escapes therefore have one identity. The validator never normalizes the
decoded sequence: NFC and NFD spellings that render alike are deliberately
distinct contributions with distinct content digests. A pinned Unicode 16.0
`White_Space` table rejects surrounding whitespace without consulting the
runtime UCD.

Reviewer-text field profiles are part of the display-policy program:

| Field path | Maximum UTF-8 bytes | Interior TAB/LF |
| --- | ---: | --- |
| `intent.title` | 160 | rejected |
| `intent.summary` | 4096 | permitted |
| `intent.acceptance[]` | 512 per item | permitted |

The multiline exception permits only interior U+0009 TAB and U+000A LF in
`summary` and individual `acceptance` items. The pinned edge-whitespace rule
still rejects either at the beginning or end. CR is never a reviewer-text
multiline exception.

Outside those two field-specific exceptions, the validator rejects C0/C1
controls, line and paragraph separators, bidirectional override or isolate
controls, all Unicode 16.0 `Cf` format controls, Unicode 16.0
`Default_Ignorable_Code_Point` ranges, and known blank-rendering characters
that can make rendered text disagree with the content a reviewer believes they
approved.

Non-Latin scripts are not categorically restricted. U+200C ZERO WIDTH
NON-JOINER and U+200D ZERO WIDTH JOINER remain permitted because they carry
real spelling and emoji semantics; they are not treated as generic hidden
padding. Other default-ignorable variation controls are intentionally refused
in envelope prose and remain available only as flagged, unchanged artifact
bytes.

The policy identifier is `codehouse.display.v6+unicode16.0.0`. Its canonical
policy payload includes the ordered display-risk rules, diff-context rules,
line-break and reviewer-text tables, field-profile selection, context-specific
risk dispositions, media-type profiles, allowed contribution kinds, byte
limits, minimal bundle framing, the complete closed result-stage vocabulary,
strict UTF-8 and NUL handling, the exact-codepoint identity rule, and bounded
sample semantics. That vocabulary is `descriptor_valid`, `rejected`,
`artifact_verified`, `artifact_verified_with_display_risk`, and
`artifact_identified_unscanned`. The validator interprets those profiles and
ordered rules directly. Changing precedence, CR/CRLF behavior, multiline
passthrough, edge whitespace, kind/media routing, artifact identification,
scan mode, any result-stage spelling, or sample capacity therefore changes
`display_policy_sha256`.

### Consumer Policy Pinning

A producer-supplied policy identifier and digest are declarations, not trust
anchors. Every consumer that interprets a validation result MUST first load an
independently reviewed expected pair `(display_policy,
display_policy_sha256)`. The shadow implementation records that pair in
`schemas/display-policy-pin.v0.json`.
The identifier alone carries no version guarantee: only the exact pinned pair
identifies the executable policy program a consumer has reviewed.

The consumer MUST compare both fields exactly before interpreting `stage`,
display-risk fields, descriptor bindings, or evidence digests. If either field
differs, the result is **unrecognized and unevaluated**. It MUST NOT advance
review, authorization, repository application, or release. A consumer MUST
NOT silently fetch, adopt, or trust a replacement policy merely because the
producer supplied a self-consistent new digest.

Changing the pin is an explicit reviewed policy migration. Reviewers obtain
the exact canonical policy payload bytes with:

```bash
python3 tools/export_display_policy.py
```

The command writes canonical UTF-8 JSON bytes to standard output with sorted
keys, compact separators, and no trailing newline. The pinned SHA-256 is over
those exact bytes. Parsing and reserializing with a different JSON encoder is
not the hash procedure.

Every proof also records the runtime `unicodedata.unidata_version`. The explicit
Unicode 16.0 ranges include reserved default-ignorable codepoints so an older
runtime cannot silently admit them merely because its local UCD still calls
them unassigned. Admission decisions use only the pinned policy program, never
runtime normalization or Unicode categories. Runtime UCD is annotation data
only.

The contribution digest binds canonical JSON for an already validated envelope
and remains the stable content identity. A separate
`descriptor_display_binding_sha256` binds that content digest to the exact
display policy identifier and `display_policy_sha256`; proposals therefore
carry an explicit content-to-policy binding even though they have no artifact
display digest. That binding is not a signature, temporal verdict, or complete
admission receipt. `temporal_validation` and `evaluated_at` state whether and
when time-dependent checks ran. Callers must not use `contribution_digest()`
alone as proof that an unvalidated object is admissible.

An invalid envelope is a diagnostic outcome, not an accusation. The intake
store retains its bounded raw bytes and emits a path-free
`codehouse.quarantine_receipt.v0` chain ending in `needs_repair`; it never
promotes those bytes to `descriptor_valid`.

## Intake Receipts

`envelope_object.sha256` is SHA-256 over the exact raw envelope bytes. It exists
even for empty, malformed, duplicate-key, expired, or otherwise invalid JSON.
`submission_sha256` is SHA-256 over canonical `codehouse.intake_attempt.v0`
JSON binding that envelope object to the specific absent, retained, or
over-limit artifact input. `contribution_digest` appears only after
closed-schema validation and is SHA-256 over canonical validated JSON. These
digests answer different questions and MUST NOT be substituted for each other.

Bounded out-of-band artifact bytes are also stored inert before their
descriptor is trusted. A missing, mismatched, oversized, or unexpected
artifact produces a generic `needs_repair` claim. Its bytes do not become
reviewed, executable, or authoritative merely because the object store
retained them.

Bytes above the artifact intake limit are not retained. The attempt record
still commits their exact SHA-256 and observed size, preventing two different
over-limit inputs of equal length from sharing a receipt root.

Each receipt:

- uses schema `codehouse.quarantine_receipt.v0`;
- binds the raw submission digest and its parent receipt digest;
- is canonical JSON stored by its own SHA-256;
- contains stable phase and diagnostic codes rather than exception text;
- records the exact checked or skipped temporal-validation context;
- omits local paths, transport identity, submitted prose, and credentials.

A receipt file is not interpreted alone. A consumer verifies an explicit
digest chain from `received`, checks every parent and legal transition, rereads
the bound objects, reproduces temporal descriptor validity or invalidity, and
recomputes every positive artifact proof. Directory order, newest timestamp,
and transport order are never branch selectors.

The transition to `quarantined` is available only for artifact-bearing
contributions. It consumes an artifact-proof receipt and records a
digest-checked read from the content-addressed object store. A proposal may
stop at `descriptor_valid` without being defective.

## Store Audit And Capacity

The restart auditor walks the quarantine root without following symlinks and
classifies canonical object, receipt, and submission-ref files. It verifies
object and receipt digests, validates ref contents, reconstructs every indexed
branch, and invokes `QuarantineStore.verify_chain()` once for every indexed
leaf.

Its deterministic report distinguishes:

- referenced, orphan, missing, and corrupt objects;
- referenced, orphan, missing, and corrupt receipts;
- verified, incomplete, and failed leaves;
- corrupt refs, unsafe inode types, and unexpected layout;
- object, receipt, ref-index, other, and total bytes.

Unreferenced content-addressed bytes may be append-only scars. An unindexed
receipt branch is non-blocking only after its complete parent chain and every
claimed object are reproduced without relying on submission refs. A
disconnected, incomplete, corrupt, or dependency-missing orphan blocks
admission. Verified orphan bytes remain counted against capacity. Missing,
corrupt, unsafe, unexpected, incomplete, or unverifiable state blocks
admission.

`StoreBudget` accepts only non-negative integer projections for total new
bytes, objects, receipts, directory entries, and directories. The latter two
dimensions prevent empty canonical directory trees from bypassing byte and
object limits. A projection exactly equal to every configured limit is allowed;
exceeding any dimension reports all exceeded limits.

The only ordinary mutation entry is `AdmissionController.admit`. It MUST retain
one cooperative writer lease across live audit, exact planning, capacity
decision, ingest, and postflight. The evaluation time MUST be frozen before
planning. Planning MUST execute the same bounded ingest in an isolated store
and compare its canonical bytes with live canonical bytes. Reservation MUST
cover only absent paths plus one possible path-counted staging hardlink for
every absent file. A successful commit MUST reproduce the planned
`IngestResult`, exact clean five-dimensional delta, policy limits, and an
admission-safe postflight.

A fresh admission denied from an admission-safe store MUST write no payload. A
call MAY first repair a prior interrupted prefix for the same submission and
then deny the newly requested branch; that mutation MUST be disclosed by
`recovery_performed`. A bounded malformed submission MAY commit as
`needs_repair`. An operational failure MAY leave an append-only prefix or
staging scar, but that observed delta MUST remain within the reservation and
MUST block later admission until repaired. A staging cleanup failure MUST NOT
be reported as success.

The controller MAY repair an interrupted receipt/ref prefix automatically only
when every blocking issue belongs to the closed interruption set, every
repaired branch binds the current submission, canonical receipt verification
succeeds, any evaluation context persisted in the branch is reused, and the
repair fits a separate five-dimensional capacity decision. A received-only
prefix MAY use the retry call's frozen context because it contains no
descriptor-time verdict. Any other blocker MUST remain a hold. The atomic
result MUST disclose whether repair changed state.

Exact input with exact evaluation time MUST be zero-delta. Re-evaluation at a
new time MAY append a new bounded temporal-evidence branch and consume
capacity.

The writer lease MUST reject drift in any anchored parent component, the root
inode, or the lock inode, mutation from a forked child, and mutation through an
ordinary read-only `QuarantineStore`. The artifact evidence input MUST be
bounded separately from retained artifact storage; an exact over-storage
attempt may become `needs_repair`, while an over-evidence-limit input MUST fail
before payload creation. The contract assumes local advisory `flock` and
cooperative same-UID writers; it does not claim protection from code that
ignores the lock or invokes private implementation APIs. The five limits
describe logical namespace use, not physical filesystem free space.

## Public Projection

The public projection manifest declares:

- `target` and `profile`;
- a non-empty relative-path allowlist;
- maximum selected files, per-file bytes, and total snapshot bytes;
- exact SHA-256 pins for allowed opaque files;
- optional exact synthetic-finding pins.

Manifest patterns select raw relative path spelling. Every selected path is
also normalized through the pinned egress fold policy only for collision and
structural checks; normalization never expands the selected set. Dot-private
components, operational storage areas, key/database names, symlinks,
non-regular entries, control characters, and private-policy terms in filenames
block the entire projection.

The egress fold policy MUST be loaded from
`schemas/egress-fold-policy.v1.json`, MUST match its implementation pin, and
MUST bind that artifact digest and Unicode data version into the public policy
digest. Collision keys, structural skeletons, and unsafe path codepoints MUST
use those tables rather than runtime Unicode normalization or categories.

Regular files are opened once beneath an anchored source directory with
no-follow semantics. The same retained byte string is used for scanning,
SHA-256, payload-tree identity, and export. The source path is never reopened
to produce output. Staging writes remain beneath held directory descriptors.
The final projection directory is installed with an operating-system
no-replace rename, then the gate verifies the committed directory inode and
re-reads the exact public file set and bytes before returning success.

The private operator report may contain source and excluded-path diagnostics.
The public receipt contains only public metadata:

- schema, gate, target, and profile;
- selected and excluded counts plus payload byte count;
- selected public-relative paths and exact hashes;
- payload-tree, manifest, gate-implementation, and non-revealing policy
  digests;
- private-policy coverage as `configured` or `not_configured`.

The public receipt is scanned before it is written. It never contains source,
output, staging, excluded path names, findings, denylist values, submitted
content, or credentials.

The `open_source` profile may omit all household-specific policy files while
retaining built-in structural and leak-shape checks. If any private policy file
is present, the complete bundle is required. `house_projection` always
requires the complete bundle.

Synthetic tests are not invisible to egress. An expected finding is waived
only when the selected file SHA-256 and the complete multiset of waivable
`(rule, line)` fingerprints exactly match the manifest. A changed file, a
missing expected detection, or an additional detection blocks projection.
Structural/path findings and known-secret digest matches are never waivable.
For Python source, a successful AST parse and literal reconstruction pass is
also mandatory; adjacent and constant-concatenated strings are scanned as
assembled literals before pins are evaluated.

## Artifact Display Evidence

A `text/x-diff` artifact is never normalized, stripped, or rewritten. After
the exact size, SHA-256, UTF-8, and NUL checks pass, the validator scans its
decoded text with the same display policy and returns:

- the scan status and policy identifier;
- the SHA-256 of the complete canonical display-policy program;
- the descriptor display binding;
- the runtime Unicode data version;
- the total display-risk count;
- the policy-bound sample limit and bounded samples with line, column,
  codepoint, Unicode category, name, and reason;
- whether samples were truncated;
- a digest over the exact contribution digest, descriptor display binding,
  artifact SHA-256, policy SHA-256, scan status, and the complete ordered stream
  of stable risk fields: line, column, codepoint, and reason.

Runtime Unicode category, name, and UCD version remain visible review
annotations but are deliberately outside the evidence digest. This lets
independent reviewers on older Python/UCD builds reproduce the same commitment
for the same bytes while still seeing how their local runtime describes each
sample. Changing a pinned range, exception, decision order, context rule, or
sample limit changes `display_policy_sha256`, so a hand-written policy label
cannot conceal a different executable policy.

CRLF line endings are accepted. A standalone carriage return is reported as
`carriage_return_overwrite` because terminal rendering can overwrite earlier
text on the same physical line.

A non-empty risk list does not alter or reject the patch. It changes the CLI
stage to `artifact_verified_with_display_risk`, making the warning part of the
machine-readable proof rather than optional prose. A future review receipt must
bind `display_evidence_digest`; approving a flagged patch is then an explicit
reviewer decision.

`application/vnd.git.bundle` is allowed only for `fork`. The artifact must
begin exactly with `# v2 git bundle\n` or `# v3 git bundle\n`, contain
well-shaped capability, prerequisite, and reference header records followed by
a blank line, and then carry a fixed `PACK` header with pack version 2 or 3.
At least one reference record is required. This is deliberately shallow
container framing, not full bundle validation.

After size, SHA-256, and framing checks, a bundle remains opaque in v0. Its
artifact proof reports stage `artifact_identified_unscanned`, scan mode
`opaque_bundle_unscanned`, and `display_evaluation = not_evaluated`.
`display_risk_count`, `display_risks`, `display_risk_sample_limit`, and
`display_risks_truncated` are all `null`: not evaluated is not represented as
zero or false. Its evidence digest binds the exact contribution and bundle
bytes plus the policy-bound `status:not_evaluated` marker. No display-safety,
pack checksum, object, ref-semantic, source-tree, path, symlink, checkout, or
execution claim is implied.

These are executable policy dispositions, not prose-only conventions:

| Media type | Kinds | Limit | Identification | Display risks | Stage |
| --- | --- | ---: | --- | --- | --- |
| `text/x-diff` | `patch`, `test` | 512 KiB | none beyond strict UTF-8 and NUL checks | evaluated; accept with report | `artifact_verified` or `artifact_verified_with_display_risk` |
| `application/vnd.git.bundle` | `fork` | 8 MiB | minimal v2/v3 header-record and PACK framing | not evaluated; risk fields are `null` | `artifact_identified_unscanned` |

For `text/x-diff`, the scan mode is `scanned_text`, encoding is strict UTF-8,
and NUL rejects before scanning. For git bundles, the scan mode is
`opaque_bundle_unscanned`, bytes are opaque after the framing check, and NUL is
not applicable.

Reviewer-text display risks have a different disposition: reject the
descriptor. The policy payload commits this context distinction explicitly.
`rejected` is a diagnostic CLI result, not a validated descriptor or artifact
proof.

## Review Boundary

The contributor envelope is deliberately unable to represent approval.
The executable module also keeps descriptor validation and artifact proof as
different types. Neither type carries repository authority, and ordinary
Python construction of either dataclass is not a capability or decision proof.
Before artifact validation, the descriptor is rebound to its stored canonical
envelope and every structural and policy field is compared with a fresh
validation. This prevents a copied dataclass with changed kind, media type,
digest, or size from selecting a different artifact path.

A future decision receipt must bind:

- exact contribution digest;
- exact descriptor display binding;
- exact artifact digest;
- exact display-evidence digest and scan status;
- display-policy identifier and exact policy SHA-256;
- reviewer authority;
- test and review evidence;
- verdict and timestamp.

Changing artifact bytes invalidates every previous review.
