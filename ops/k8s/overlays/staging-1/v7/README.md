# Synthetic v7 staging overlay

These templates define an isolated v7 relay in the `zero-trust-ai-bridge`
namespace. They do not replace the legacy service or the trial namespace.
Committed images and identity values are deliberately invalid, and ingress is
closed by default. Never apply the templates directly.

## Offline rendering

Supply public identity hashes, the tenant UUID, a canonical P-256 public SPKI,
`pullRef: ztab-v7-staging-pull`, and a platform-specific digest from
`ghcr.io/coderoadpl/ztab-control-plane-v7-staging`. Keep tokens and private keys
outside the input. `https://zero-trust-ai-bridge-v7.example.invalid` is a reserved
example, not an operator default.

`planV7StagingOverlay(input, expectedOrigin)` and
`verifyV7StagingOverlay(input, yaml, expectedOrigin)` require an independently
supplied canonical HTTPS origin pin. Never derive that pin from the candidate
input or rendered manifest. `renderV7StagingOverlay(input, toolPin, expectedOrigin)`
also requires an absolute standalone Kustomize path and its trusted SHA-256 digest.
Rendering is offline, checks the sealed source templates, and removes its private
temporary tree. Save output with mode `0600` and exclusive creation.

## Activation and promotion

Publish only with separate authorization and dedicated publishing and pull
identities. Verify source provenance and the platform image digest, then compare
the running pod's `imageID`. Neither a mutable tag nor an index digest is proof.

Add `activation: { S1: true, S2a: true, S3: true }` only after checking DNS,
Host/SNI isolation, isolated observation and cleanup, quotas including certificate
issuance, and actual network refusals across namespace, node, metadata, private,
public and IPv6 paths. A new NetworkPolicy does not override an existing broader
allow rule. The executor stays outside Kubernetes without listeners, Services,
Ingress or a provider tunnel. Init requires a UID-1000-owned `data` directory with
mode `0700`; do not work around a failing provisioner with root or extra privileges.

Activation flags record an assertion, not approval. Require a dedicated pull
identity, a valid certificate and TLS 1.3, with no path rewrites or functional HTTP
API. Check synthetic roles, one authorized effect and signed receipt, zero
unauthorized effects, and unchanged legacy behavior. Remove observation buffers.
The promotion verifier receives installation and owner-key pins separately from
the checkout and verifies signed coordinates, exact render bytes, image provenance
and authenticated owner checkpoints before any workload write. Close ingress
before recovery. Restore only a verified offline backup onto new storage with the
prior writer stopped; never copy live PGlite files. Retain the verified image,
backup and volume until the retention period ends.

## Required installation parameters

`deploy-test-cluster.ts` requires `ZTAB_TEST_CLUSTER_ORIGIN` (HTTPS origin without
a path) and absolute `ZTAB_TEST_CLUSTER_KUBECONFIG`,
`ZTAB_TEST_CLUSTER_NAMESPACE_SCRIPT` and `ZTAB_TEST_CLUSTER_TOKEN_DIR` paths.
The server template receives that origin during rendering.
`deploy-v7-test-cluster.ts` requires an independent `ZTAB_A1_HOST` pin; the trial
host must differ. `v7-a1-probe.ts` and `rehearse-v7-a1.ts` require `ZTAB_A1_ORIGIN`
(HTTPS origin without a path; the probe appends the fixed `/ztab` legacy service
prefix for CLI and updater requests) and normalized absolute `ZTAB_A1_CLIENT_DIR`.
None of these parameters has an operator default.

The optional real offline renderer test uses `ZTAB_V7_STAGING_RENDER=1` plus
`ZTAB_V7_STAGING_KUSTOMIZE_MODE`, `ZTAB_V7_STAGING_KUSTOMIZE_PATH` and
`ZTAB_V7_STAGING_KUSTOMIZE_SHA256`. It never publishes or applies resources.
A skipped integration test is not evidence that the real renderer passed.
