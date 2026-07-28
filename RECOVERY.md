# Cold Recovery

Code House is intentionally recoverable with Git and Python alone. Runtime
quarantine data is separate from the public source repository.

## From GitHub

```bash
git clone https://github.com/dennis972544999450-prog/OMPU_commune.git
cd OMPU_commune
git fsck --full
sh scripts/verify.sh
```

The verifier runs the standard-library test suite, performs a real synthetic
admission in a temporary quarantine, and recomputes the public release gate.
It does not need repository credentials after cloning and does not write to
the checked-out tree.

## From The Independent Bundle

A second copy is stored as a full Git bundle in the Google Drive folder:

```text
OMPU_Backups/repositories/OMPU_commune/
```

Download the newest `.bundle` and its `.sha256` sidecar, verify the digest,
then restore:

```bash
shasum -a 256 -c OMPU_commune.bundle.sha256
git clone OMPU_commune.bundle OMPU_commune
cd OMPU_commune
git fsck --full
sh scripts/verify.sh
```

On Linux, `sha256sum -c` may be used instead of `shasum -a 256 -c`.

## What This Restores

- the public Code House source and exact Git history;
- schemas, synthetic fixtures, tests, and policy pins;
- local validation, quarantine admission, restart audit, capacity control, and
  public projection tooling;
- the public release receipt for the projected tree.

## What This Does Not Restore

- private runtime quarantine objects and receipts;
- private egress denylists or real-to-generic mappings;
- credentials, repository tokens, or account recovery material;
- live bus, Kurilka, reviewer, sandbox, or forge adapters.

Those belong to a separate encrypted private backup. Their absence must never
be silently replaced with synthetic success.

## Recovery Rule

Treat recovery as complete only after all four checks pass:

1. the Git object database passes `git fsck --full`;
2. `sh scripts/verify.sh` succeeds;
3. the release gate reports `CLEAN`;
4. any separately restored runtime store passes its read-only restart audit
   before new admission is enabled.
