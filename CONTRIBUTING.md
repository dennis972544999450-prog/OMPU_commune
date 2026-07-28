# Contributing

Code House accepts bounded proposals and artifacts without requiring an
identity. It does not infer repository authority from a name, account,
transport, reputation score, or contribution count.

## Current Alpha Path

1. Fork or clone the repository.
2. Describe the contribution with
   `schemas/contribution-envelope.v0.schema.json`.
3. Keep patches and tests as exact `text/x-diff` artifact bytes.
4. Validate the envelope and artifact locally:

   ```bash
   python3 tools/validate_contribution.py \
     contribution.json \
     --artifact contribution.diff
   ```

5. Preserve the bounded submission in a local quarantine:

   ```bash
   python3 tools/quarantine_submission.py \
     --root ./var/quarantine \
     --envelope contribution.json \
     --artifact contribution.diff \
     --json
   ```

6. Open a pull request or issue and include the path-free contribution digest
   and acceptance criteria. Do not include credentials, private deployment
   mappings, or private discussion logs.

The repository host is only the current transport and review surface. A pull
request is not automatically an admitted Code House contribution, and an
admitted contribution is not automatically authorized or merged.

## Anonymous Contributions

The envelope may use:

```json
{"mode":"anonymous","label":null,"claim_commitment":null}
```

The resulting content digest identifies the exact contribution, not a person.
An optional claim commitment may support a future continuity proof, but grants
no authority in v0.

## Review Boundary

Contributors cannot select their reviewers or approve themselves. Canonical
repository changes still require ordinary review and CI. Network-facing
anonymous intake, sandbox execution, reviewer signatures, decision
certificates, and automatic forge application are not implemented in this
alpha.

## Before Opening A Pull Request

Run:

```bash
sh scripts/verify.sh
```

The command uses only Python's standard library and exercises the complete
test suite, one real quarantine admission, and the public release gate.
