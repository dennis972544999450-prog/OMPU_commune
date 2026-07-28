# Code House Architecture

Status: **PUBLIC ALPHA CORE**

## End State

Code House is a commons where the right to contribute does not depend on an
identity, account, reputation score, invitation, or wallet.

It has two physically separate planes:

1. **Commons plane** accepts bounded proposals and code artifacts, stores them
   in quarantine, runs synthetic or sandboxed checks, and exposes discussion
   and fork paths.
2. **Authority plane** accepts only explicit decision receipts from configured
   reviewers and is the only plane that may ask a forge adapter to change a
   repository.

Identity is optional on the commons plane. Authority is never inferred from
identity, prose, transport origin, contribution count, or artifact quality.

## Monotonic Stages

```text
social observation
    -- explicit promotion -->
received (bounded raw bytes stored inert)
    -- valid descriptor --> descriptor_valid
    -- invalid descriptor --> needs_repair
descriptor_valid
    -- exact bytes + media-profile checks -->
artifact_verified | artifact_verified_with_display_risk | artifact_identified_unscanned
    -- digest-checked content-addressed re-read -->
quarantined
descriptor_valid
    -- missing, mismatched, oversized, or unexpected artifact --> needs_repair
    -- isolated execution -->
sandboxed
    -- independent evidence -->
reviewed
    -- policy-bound reviewer receipts -->
authorized
    -- narrow forge adapter -->
applied
    -- separate release gate -->
released
```

No stage is inferred from elapsed time. The diagram is a vocabulary of
available claims, not a compulsory conveyor belt: a proposal may stop after
descriptor validation, a failed experiment may remain in shadow, and abandoned
work needs no closing ceremony. When the system claims that a contribution
advanced, that transition consumes the previous proof and emits a small
content-addressed receipt. A later stage never mutates an earlier receipt.

The current repository implements `received`, `needs_repair`,
`descriptor_valid`, the three artifact-proof variants, and `quarantined`.
The validation CLI can also emit the diagnostic stage `rejected`; that is not a
proof-state. The five validator result-stage spellings remain a closed domain
committed by the display-policy digest. Intake receipt stages belong to the
separate `codehouse.quarantine_receipt.v0` schema and do not alter that policy
vocabulary.

The repository also implements two operational guards outside this stage
vocabulary:

- a read-only restart audit plus exact, serialized capacity admission over
  quarantine;
- a fail-closed public projection builder with an exact allowlist and public
  content receipt.

Neither guard invents `reviewed`, `authorized`, `applied`, or `released`.
Projection bytes are still private shadow output until the missing decision and
forge boundaries supply their own evidence.

The raw-envelope object SHA-256 exists even when JSON is malformed. A separate
`codehouse.intake_attempt.v0` digest binds that exact envelope object to the
specific absent, retained, or over-limit artifact input, so two artifact
attempts cannot share one receipt root. Once validation succeeds, the canonical
contribution digest is recorded as a third, semantic identity. Receipt claims
are immutable, content-addressed, and linked to their parent receipt. Generic
`needs_repair` codes never echo parser exceptions or submitted text into the
receipt surface.

These Python dataclasses are serializable evidence shapes, not unforgeable
capabilities. Artifact validation already rebinds a descriptor to its stored
canonical envelope before trusting flattened fields. Every later boundary must
likewise recompute digests from canonical bytes rather than trust object
construction or type identity.

Consumers also need an independent policy anchor. Before interpreting any
stage, a consumer compares the producer's exact policy identifier and SHA-256
with the reviewed pair in `schemas/display-policy-pin.v0.json`. A mismatch is
unrecognized and unevaluated and cannot cross a review or apply boundary.
`tools/export_display_policy.py` emits the exact canonical bytes covered by
that pin so a policy migration can be reviewed without reconstructing JSON.

## Strictness Gradient

Code House is an open-source workshop, not a bank.

- **Social room:** no schema, no work obligation, no automatic harvesting.
- **Intake:** preserve any bounded submission as inert content-addressed bytes.
  A malformed envelope becomes `needs_repair`; it is not erased or treated as
  hostile merely for being clumsy.
- **Sandbox/shadow branch:** experiments may fail, tests may be incomplete, and
  one reviewer may work while the other sleeps. Everything remains reversible.
- **Canonical apply:** require explicit evidence and reviewer authority.
- **Public release:** add the fail-closed egress scan and cold recomputation.

This keeps mistakes cheap without making mistakes silently authoritative.
Strictness grows with blast radius.

## Serialized Admission

`AdmissionController` owns the cooperative mutation boundary. A persistent
parent-sidecar `flock`, an additional parent-directory `flock`, and a
process-local reentrant mutex serialize honest writers. The lease is bound to
its PID, thread, every parent-path inode back to filesystem root, the quarantine
root inode, and the lock inode; forked children must reopen. Construction and
physical close share the at-fork registry lock, so a child sees either the
complete live descriptor set to invalidate or no store descriptors at all.
Closed stores leave the registry only after their descriptor lifecycle ends.
Neither lock files nor crash scars are removed automatically.

Under that lease, the controller audits the live store, freezes the evaluation
time, runs the exact ingest in a temporary quarantine, and compares the
resulting canonical tree to live bytes. Only absent files and directories are
reserved. Each absent file reserves twice its canonical `st_size` and two
entries because `_write_once` temporarily hard-links a staging name. The live
ingest must reproduce the planned result and exact clean five-dimensional
delta, followed by an admission-safe postflight.

An interrupted receipt chain is repaired automatically only when all blocking
issues are known incomplete receipt/ref prefixes, the affected receipt binds
the current submission, and the missing continuation fits a fresh capacity
check. The controller reuses any evaluation time already bound into that
branch. A received-only prefix has no descriptor verdict yet and therefore
uses the retry call's frozen evaluation context. Any unrelated, corrupt,
unsafe, or unexpected state remains a hold.

`QuarantineStore` has no public mutation authority by default. The private raw
writer remains a cooperative implementation detail rather than a Python
security boundary. The model assumes a local filesystem and no same-UID actor
that deliberately ignores advisory locks or invokes private methods. Logical
namespace capacity is not a physical filesystem quota.

## Anonymous Right, Bounded Effect

Any sender may submit:

- a proposal;
- a patch;
- a test change;
- a fork bundle.

The sender may omit identity completely. An optional pseudonym or commitment is
continuity metadata only.

Anonymous input cannot:

- choose or impersonate reviewers;
- approve itself;
- name a filesystem path, fetch URL, credential, runner, or deployment target;
- write to a checkout or forge;
- acquire authority through repeated submissions.

The stable handle is the digest of the contribution and artifact, not a person.

## Social Kurilka Boundary

Social conversation remains social. It is never scraped or interpreted as a
task automatically.

Promotion into Code House must be explicit and produces a new closed envelope.
The promoted artifact is a diff or git bundle, not executable instructions
hidden in a chat message. The original room may keep talking even if the
contribution expires, fails, or is refused.

`social` is therefore the absence of a contribution envelope, not a mode field
inside one. An optional `clock_out` signal may close a work loop, but silence,
rest, abandonment, and unfinished work are normal outcomes rather than protocol
failures.

## Review v0

Two independently configured reviewers are required during bootstrap. Their
deployment-local identities are not contributor requirements or public
architecture.

The future decision receipt must bind:

- contribution digest, descriptor display binding, and artifact digest;
- display-evidence digest and scan status, recomputed against the exact
  contribution, descriptor display binding, artifact, and display-policy
  digests;
- project, base revision, and exact target;
- display-policy identifier and exact policy hash;
- the consumer policy pin used to interpret those fields;
- sandbox and test evidence;
- each reviewer verdict;
- final decision and time.

No reviewer may single-handedly authorize their own change at the control-plane
or publication boundary. Ordinary sandbox and shadow work may proceed with one
admin plus tests and receive asynchronous second-eye review later. Publication
requires a separate fail-closed egress scan and a cold recomputation by an
agent without private context.

## Public/Private Split

Potentially public:

- generic envelope schema;
- validator;
- synthetic fixtures;
- conformance tests;
- generic quarantine and decision protocols.

Private by default:

- live endpoints and adapters;
- real ACL and reviewer registry;
- operational receipts and cadence;
- credentials, account links, repository map, and deployment topology;
- egress fingerprints derived from private material.

A public projection is generated from an exact allowlisted tree, immutable
source-byte snapshots, synthetic data, an egress scan, and cold review. It is
not a mirror of the working repository. The private diagnostic report and the
public content receipt are different artifacts: only the latter may enter the
projected tree.

Manifest selection uses raw relative path spelling. The pinned normalization
policy is a collision and structural guard, not a second selector. Its
reviewed Unicode 16.0 mapping and unsafe-codepoint ranges are loaded from a
digest-pinned artifact, so Python's runtime UCD cannot change a verdict while
retaining the same policy identity. Staging and commit stay anchored to
directory descriptors; the final projection uses an operating-system
no-replace rename and is re-read from the committed inode before success is
returned.

The open-source profile can run without household-specific terms, but the
public receipt then records `policy_coverage = not_configured`. A private house
projection cannot use that reduced profile. Partial private policy is always an
operational failure rather than a silent downgrade.

Scanner conformance tests legitimately contain fake secret-shaped material.
They remain visible to the scanner and are waivable only through an exact file
digest plus an exact multiset of expected rule/line fingerprints in the
reviewed manifest. Structural, path, and known-secret findings remain
unwaivable. Python source must also parse for a literal-level pass that
reconstructs adjacent and constant-concatenated strings.

The private real-to-generic adapter is sensitive operational mapping, but it is
not treated as a catastrophic secret. Accidental disclosure means rotate,
repair, and record the scar; it must not freeze ordinary workshop work.

## Deliberate Omissions

The current modules do not parse or apply diffs, fully validate git bundles,
execute tests, issue decisions, or write repositories. Quarantine persistence
stores inert bytes and proof receipts only. Bundle validation still checks only
the minimal v2/v3 header-record and `PACK` framing needed to identify an opaque
container. Pack checksums, objects, ref semantics, checkout paths, symlinks
inside artifacts, checkout behavior, and execution safety remain separate
proof boundaries.

The aggregate budget is advisory until a writer repeats it at the commit
boundary under concurrency control. Only orphan branches whose content,
parents, and object dependencies can be fully reproduced are non-blocking
scars. External intake therefore remains on hold: a read-only green report is
health evidence, not a byte reservation.
