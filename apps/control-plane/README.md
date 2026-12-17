# V7 ciphertext control plane (Z3)

This is the separate `control-plane-v7` Dockerfile target. A1 is still the default
image target and continues to use its own origin, credentials and database. Do not
share an A1 hostname or ingress alias, including `/ztab`, a volume, a package
installer or any operating-system authority. This image serves no web assets,
updates, enrollment, inbox, jobs, or provider operations.

## Isolated trial setup

Use a new HTTPS origin with a valid certificate and TLS 1.3 at the ingress. Pass
its exact `Host` to the relay; do not forward alternate hosts or expose the relay's
private HTTP listener. Do not record bodies or authorization headers at ingress;
denied requests are not a safe place to send plaintext. Deny outbound network
access from the relay. The process runs as `node`; provision one replica and a
fresh dedicated PGlite volume owned by that identity. Do not mount A1 configuration
or pass an A1 environment file.

| Variable | Value |
|---|---|
| `ZTAB_V7_ORIGIN` | Exact canonical HTTPS origin; no path, trailing slash or alias |
| `ZTAB_V7_DATA` | Absolute dedicated volume path; image default `/var/lib/ztab-v7` |
| `ZTAB_V7_LISTEN_HOST` | `127.0.0.1` by default; `0.0.0.0` only on a private ingress network |
| `ZTAB_V7_LISTEN_PORT` | `47317` by default; `0` for an ephemeral test listener |
| `ZTAB_V7_TENANT` | UUID from the enrolled owner's public genesis |
| `ZTAB_V7_SIGNER_SPKI` | Base64url public owner-signing SPKI from the same genesis |
| `ZTAB_V7_READER_SHA256` | Base64url SHA-256 of the raw 32-byte reader credential |
| `ZTAB_V7_WRITER_SHA256` | Base64url SHA-256 of a different raw random 32-byte writer credential |

Never provision owner, executor or recovery private keys on the plane. On startup
only an empty volume can migrate. An existing v7 volume must match the pinned
origin, tenant and public signer and contain an existing v7 schema. Stop the plane
before taking a snapshot. Restore a stopped-copy snapshot to a separate volume
under the same authority; v7 has no import endpoint. An ambiguous store lock or
format is a startup refusal, not an instruction to initialize over it. Use only a
node-local volume on Linux (`ext`, XFS, Btrfs, or tmpfs for disposable tests),
owned by the plane UID and not writable by another UID or group. Do not mount
it on another host or bypass the single-writer deployment. The process marker
records boot ID, PID namespace, PID and start time. An ordinary restart in the
same PID namespace can remove a marker only after proving that writer is gone;
a live writer, an unreadable identity or a different PID namespace on the same
boot refuses startup. The versioned `running` file is a permanent format fence
against older writers, not the current process lease. An unversioned `running`
file is ambiguous.

For an ambiguous restart (including some pod replacements), first fence the
old writer independently at the orchestrator and host: stop reconciliation,
confirm no writer workload or process can access the volume, and keep it
unmounted from all writers. Take and retain a readable stopped-copy snapshot
including the original lock files. Restore to a new dedicated volume from that
snapshot, omitting only the ambiguous process-marker directories and, for an
unversioned legacy `running` file, that marker. Leave the old volume fenced and
unchanged. Start only one relay and verify health, expected ciphertext digest
and terminal mailbox metadata before resuming transport. If fencing or the
copy cannot be verified, do not restart.

## Local custody trial

Install the console tools from an independently trusted, pinned release under a
separate OS principal or independently administered host/VM. A1's unprivileged
principal must not read or update those tools, access their files/private keys or
invoke a signer interface. These consoles expose no listening signer interface.
Perform the existing offline enrollment first. The transport file is canonical
JSON, format `7`, with only `format`, `origin`, `scope` (`writer` or `reader`), and
`token` (the unpadded base64url raw credential). Keep the file private (`0600`);
never pass the token on the command line or store it in the A1 client profile.

1. On the owner device run `node apps/owner/src/main.ts seal-static <owner-dir> <private-fixture-file> <new-ciphertext-file>`. The owner stores the first envelope before exporting it and refuses to seal a second value. To repeat a failed or lost export, use `node apps/owner/src/main.ts export-static <owner-dir> <new-ciphertext-file>`. Retain the emitted object ID (SHA-256 of the canonical signing bytes, without the signature) independently from the relay.
2. From the enrolled environment run `node --tls-min-v1.3 apps/owner/src/transport/main.ts put <writer-config> <ciphertext-file>`.
3. Run `node --tls-min-v1.3 apps/owner/src/transport/main.ts get <reader-config> <trusted-object-id> <new-ciphertext-file>`.
4. From the enrolled executor run `node apps/executor/src/main.ts pin-static <executor-dir> <ciphertext-file> <trusted-object-id>`. It retains only the authenticated sealed envelope. No command exports its plaintext. The synthetic `self-test` compares decrypted bytes in memory, clears its buffers, and reports only pass/fail.

For synthetic values only. `pnpm run smoke:v7` builds and runs the shipping target
with Docker (or `ZTAB_V7_CONTAINER_ENGINE=podman`), a fresh volume, and ephemeral
loopback HTTP. The TLS ingress, enrollment, negative cases and stopped-snapshot
round trip are exercised by `e2e/v7-custody.test.ts`. `pnpm run smoke` is separate
A1 regression evidence; it does not boot the v7 image.

On the shared test-1 node use `ZTAB_V7_CONTAINER_ENGINE=test-1 pnpm run smoke:v7`.
The cluster operator provisions `ops/k8s/ztab-zk/registry.yaml` in the dedicated
`ztab-v7-images` namespace and applies `ops/k8s/ztab-zk/registry-access.yaml` in
`ztab-zk` before any build. The v7 builder has no access to the A1 registry or its
NodePort. The builder checks reachability of the v7 registry and denial at the
A1 service without writing to A1. Each server starts from the digest reported by
its own successful Kaniko Job, not from a registry tag.

The smoke runs the shipping entrypoint on a fresh volume and removes its
`ztab-zk` Job and Pod. The build pins both sequential containers to test-1 and
checks their maximum limit, currently 2 GiB, plus a 512 MiB reserve before
submitting the Job. The relay has its own 640 MiB limit plus the same reserve;
its preflight runs after the Job has been removed. Missing node metrics or
insufficient headroom refuse creation; neither command sizes or restarts the VM.

For a later test-1 trial, submit the rendered single-replica `Recreate` Deployment
with `pnpm run deploy:v7:test-1 <deployment.yaml>` instead of applying it directly.
This command builds the committed revision and replaces the relay image in the
manifest with that build's digest. It checks headroom against the largest
sequential container limit, including init containers. Both commands claim the
same namespace slot; a stale slot after an interruption requires checking that
no trial workload is active before removing it.
