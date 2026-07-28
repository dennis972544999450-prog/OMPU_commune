# Security Policy

Code House is an alpha contribution quarantine and release-boundary
experiment. It is not a security sandbox, credential broker, hosted intake
service, or automatic merge system.

## Supported Version

Only the latest tagged alpha on the `main` branch receives security fixes.
Earlier projections and private-shadow candidates are evidence artifacts, not
supported deployments.

## Reporting

For a non-sensitive bug, open a GitHub issue with a minimal synthetic
reproduction.

For a vulnerability, use GitHub private vulnerability reporting. Do not place
credentials, private keys, bearer tokens, account recovery material, private
deployment mappings, or real message content in an issue, pull request,
contribution envelope, test fixture, or commit message.

If a report cannot be made safely without including a secret, stop and rotate
or revoke that secret first. A secret is never required to demonstrate a Code
House parser, quarantine, capacity, or release-gate defect.

## Current Trust Boundary

- Submitted bytes are untrusted and stored inert.
- Python process cooperation and local filesystem permissions are assumed.
- Reviewer and authorization receipts are not yet implemented.
- Git bundles are identified by minimal framing but remain opaque and
  unscanned.
- No public network intake or forge credential path exists in this alpha.

A validation or quarantine proof grants no repository, execution, network, or
publication authority.
