# Production release review

An independent cross-family review, not the builder, issues an advisory release ruling.
Bind the ruling to the component (`server` or `broker`), full source commit `C`, exact
single-image manifest digest `D` (`sha256:<64 lowercase hex>`), and SHA-256 of the exact
offline-rendered workload manifest (`manifest_sha256`). State the outcome and conditions.
A ruling for a different tuple does not apply. A matching ruling neither signs a commit nor
grants deployment authority; the operator must independently verify it before promotion.

## Reviewed implementation manifest

Retain a companion revision file and a SHA-256 manifest of the reviewed implementation.
The revision file identifies every source repository and its exact full commit. The manifest
uses `shasum -a 256` lines: 64 lowercase hex digits, two spaces, then a relative path.
Include the companion revision file, setup and promotion entry points, sourced helpers,
network policy, workload render, image pins, recovery procedures, and every executable or
file installed on the protected administration seat. A list of selected scripts is not complete
coverage when another invoked helper can change the effect.

The reviewer states the digest of the exact committed manifest bytes through an independently
authenticated channel. The operator compares that digest before trusting paths or running setup.
Verify clean source heads against the companion revision file and check every required file,
including the setup program itself, before copying or executing anything. Reject missing,
duplicate or ambiguous entries, changed bytes, unexpected executable files and different commits.
Do not regenerate an accepted manifest from the operator's checkout to make a mismatch pass.
A mismatch requires fresh independent review.

## Protected administration seat

A bootstrap package needs its own independently reviewed manifest and ruling before its first
setup command. Cover the revision file, setup program and instructions with relative filenames.
Verify the downloaded package before running setup; setup must repeat the self and instruction
checks before installing anything. Use authenticated host-key pins for administration routes;
missing or mismatched pins fail closed rather than becoming an interactive trust prompt.

Retain the verified implementation manifest atomically as a regular owner-only file outside
source checkouts and downloads, not a symlink. Verify the private snapshot before accepting it.
Do not refresh retained bytes from a checkout or after failed verification. Agent principals must
not be able to modify the seat, its programs, the retained manifest, signing keys or recovery data.
Administrator authority over the seat remains a residual even with separate user accounts.

Before each promotion, read the entry point, verify the signature on the accepted promotion
revision, and load helpers only from that signed revision. Require regular non-executable Git
blobs with exactly one matching digest in the retained manifest before sourcing a private copy.
Apply those checks in every mode, including any mode that accepts a new promotion head.
A helper update requires independent review of its full diff and a new verified manifest before
using the new helper; signing alone does not establish review correctness.

## Promotion and recovery evidence

Check the candidate image against the reviewed source, render against the reviewed manifest,
and running workload against the accepted digest and configuration. Retain filtered read-back
and health evidence; a successful apply is not proof of workload health or absence of foreign
objects. Keep provider custody, backup-fetch credentials, restore authority and signing keys in
separate principals. Do not copy production values into test environments.

Before a release, verify a current encrypted backup and rehearse isolated recovery with an
independent audit anchor. Stop the service before PGlite migration or restore; never open a data
directory concurrently. Check the restored revision, custody boundary and health before switching
traffic. Provider revocation is separate from changing local encryption keys: rotate at the issuer
when a value may have escaped. An advisory review, candidate record or successful drill never
authorizes a production deployment by itself.
