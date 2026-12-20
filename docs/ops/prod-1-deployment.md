# prod-1 server deployment runbook

Operator runbook for the hardened production overlay at
`ops/k8s/overlays/prod-1/server/`. It follows the A1 separated-broker model in
[threat-model §15](../threat-model.md#15-production-deployment) and the
[release integrity requirements](release-review.md). The public overlay carries
placeholders only (`ztab.example.com`, `registry.example.com`, the filtering DNS
address `192.0.2.53`, an all-zero digest and commit). Real hostnames, registry,
the filtering DNS address and secret-store names live in the owner's private
promotion repository. No tool in this repository applies anything to a cluster.

The `ops/k8s/test-cluster/` manifests are a test-only sandbox; never deploy
them to production.

## What the overlay enforces

`scripts/prod-1/manifest-policy.ts` validates the overlay in tests and before
every promotion:

- one image, `ztab-server`, pinned as `<repository>@sha256:<64 hex>`. A
  promotion refuses the all-zero placeholder digest and the all-zero
  `zero-trust-ai-bridge/source-commit` annotation.
- the namespace enforces the `restricted` Pod Security Standard. Every pod runs
  non-root with the `RuntimeDefault` seccomp profile and no service-account
  token. Every container has a read-only root filesystem, no privilege
  escalation, drops `ALL` capabilities and sets cpu and memory limits. A pod
  that mounts a Secret without world-read permission sets `fsGroup` equal to
  its `runAsGroup`, so the non-root process can read the mounted files.
- provider custody stays off the server. `ZTAB_GMAIL_ADAPTER`,
  `ZTAB_DRIVE_ADAPTER` and `ZTAB_HTTP_ADAPTER` are pinned to `fake`, so the
  server never builds a provider client. Provider access exists only as
  `broker.call` through `ZTAB_BROKER_URL`, which must name the in-cluster
  `ztab-broker` Service. The server authenticates every `/call` with the caller
  token at `ZTAB_BROKER_TOKEN_FILE`, pinned to `/run/ztab-broker/caller-token`:
  an init container copies it from the `ztab-broker-caller` Secret into a
  memory-backed `emptyDir` with mode `0600`, because the server refuses a token
  file that its group or others can read. No `GOOGLE_*` or `ZTAB_FAKE_*` key,
  adapter override or broker override may appear in any ConfigMap or in a container env. The policy
  resolves every `envFrom.configMapRef` (with its `prefix`) and every
  `env.valueFrom.configMapKeyRef` into each container's effective environment
  and holds that environment to the same rules.
- workloads come from a fixed inventory: the `ztab-server` Deployment with
  service account `ztab-server`, and the `ztab-off-node-backup` CronJob with
  service account `ztab-off-node-backup`, each with its matching
  `app.kubernetes.io/name` pod label. Any other workload is refused and reads
  no Secret or ConfigMap.
- each Secret has one reader. Only the server reads `ztab-server-env`, and its
  contract carries `ZTAB_MASTER_KEY` alone. Only the server reads
  `ztab-broker-caller`. Only the backup job reads
  `ztab-off-node-backup`. Every reference form counts: `envFrom.secretRef`,
  `env.valueFrom.secretKeyRef`, `secret` and `projected` volumes, on init,
  regular and ephemeral containers. An unrecognised `envFrom`, `valueFrom`,
  volume or projected source form is refused.
- a default-deny Ingress and Egress `NetworkPolicy` with selector-only peers.
  The server accepts traffic only from namespaces labelled
  `zero-trust-ai-bridge/ingress-controller: "true"`. It may reach only the
  filtering DNS (`ztab-egress/ztab-filtering-dns`, port 53) and the broker
  (`ztab-broker/ztab-broker`, TCP 47320). The backup job has no ingress and may
  reach only the filtering DNS and the backup port of the CONNECT proxy
  (`ztab-egress/ztab-egress-proxy`, TCP 3129). Any `ipBlock` is refused,
  `0.0.0.0/0` included, as is an empty selector or an unlisted peer.
- every pod resolves names only through the filtering DNS: `dnsPolicy: None`
  with an explicit nameserver.
- no `Secret` objects, no ConfigMap `binaryData` and no secret-like ConfigMap
  keys.
  `secret-contract.yaml.template` documents the three ExternalSecrets the
  cluster must provide (`ztab-server-env`, `ztab-broker-caller`,
  `ztab-off-node-backup`) as references only.
  Each managed Secret has exactly one ExternalSecret, resolved by
  `spec.target.name`, with explicit `data` keys, `creationPolicy: Owner` and
  `deletionPolicy: Retain`. `dataFrom`, `template`, any unknown field and any
  unlisted target Secret are refused.
- only these resource kinds render: `v1` `Namespace`, `ServiceAccount`,
  `ConfigMap`, `PersistentVolumeClaim` and `Service`; `apps/v1` `Deployment`;
  `batch/v1` `CronJob`; `networking.k8s.io/v1` `Ingress` and `NetworkPolicy`.
  Any other kind or API group, such as a `ReplicationController` or a custom
  resource, is refused.
- the overlay is self-contained: no base, no test-cluster reference, no
  templating. It passes the OSS hygiene scanner.
- the server ConfigMap pins `pglite`, split listeners, `ZTAB_OWNER_ALLOW_REMOTE`
  set to false, `ZTAB_RELEASE_ENABLED` set to false, and the broker caller
  token path.

The owner applies the `ztab-broker` and `ztab-egress` namespaces, the broker,
the filtering DNS and the CONNECT proxy separately, as §15 describes. The
broker's `BROKER_CALLER_TOKEN_FILE` holds the same caller token as
`ztab-broker-caller`. The
proxy allows exact owner-approved hostnames per port: the provider port for the
broker, and the backup port for the configured object store only.

## 1. Build, sign and promote from a fresh clone

1. On the owner seat, build the server image from a fresh clone of the
   reviewed commit and push it. Record the commit SHA and the pushed digest.
   A digest that agent CI pushed or reported is never promoted.
2. Write the provenance record and sign it with the owner's SSH signing key.
   The key lives on the owner seat only:

   ```json
   {
     "format": "ztab-image-provenance/1",
     "component": "server",
     "sourceCommit": "<40-hex commit>",
     "sourceTree": "<40-hex tree of that commit>",
     "imageDigest": "sha256:<64-hex digest>",
     "builder": "owner"
   }
   ```

   ```sh
   ssh-keygen -Y sign -f ~/.ssh/<owner signing key> -n ztab-image-provenance provenance.json
   ```

   Keep the `allowed_signers` file (`<identity> <owner public key>`) in the
   private promotion repository. It must not be group- or world-writable.
3. Plan the promotion. `ztab-promote` clones the source fresh. It verifies that
   the SHA is reachable from `origin/main`, that HEAD matches it, and that the
   tree is clean. It then verifies the provenance signature against
   `allowed_signers` and requires the record to name the same commit, tree and
   digest. It validates the committed overlay, rewrites only the digest and
   source-commit lines, re-validates, and prints the diff. Your local working
   tree is never read.

   ```sh
   pnpm run promote:prod-1 -- --source https://github.com/<owner>/zero-trust-ai-bridge.git \
     --sha <40-hex commit> --digest sha256:<64-hex digest> \
     --provenance provenance.json --provenance-sig provenance.json.sig \
     --allowed-signers <private repo>/allowed_signers --signer <identity> \
     --dry-run --kubectl kubectl
   ```

4. Review the printed diff (two lines), the checks and the render hash. The
   checks include `owner-provenance-signature` and
   `provenance-binds-commit-tree-digest`.
5. Write the promoted overlay into a new directory with the same flags and
   `--out ./promoted-prod-1` instead of `--dry-run`. Copy it into the private
   promotion repository, where the private patches (host, registry, filtering
   DNS address, secret-store names) apply on top. Commit the provenance record
   and its signature beside it.
6. The owner applies the private repository's render. `ztab-promote` always
   reports `mutatesCluster: false`.

## 2. Off-node encrypted backup

The server writes signed backups (`ztab-backup/2`) into `/data/backups` every
`ZTAB_BACKUP_INTERVAL_HOURS`. The `ztab-off-node-backup` CronJob runs
`scripts/prod-1/off-node-backup.ts` on the same node and mounts that directory
read-only. It reaches the object store only through the backup port of the
CONNECT proxy (`HTTPS_PROXY` with `NODE_USE_ENV_PROXY=1`). The script:

1. picks the newest backup directory and verifies the archive and anchor
   digests against its manifest.
2. seals all files into one `ztab-off-node-backup/1` envelope (AES-256-GCM,
   key derived with HKDF from a dedicated 32-byte envelope key, header bound as
   AAD).
3. uploads `<snapshot>.ztab-backup.json` with `If-None-Match: *`, a bearer token
   read from a file, and no redirects. A repeat upload of the same snapshot is
   accepted only if the stored object decrypts to identical files.
4. reads the object back and verifies it.

Setup:

1. Generate a dedicated envelope key (`openssl rand -base64 32`). Never reuse
   `ZTAB_MASTER_KEY`. Store the envelope key with the master key in the owner's
   offline escrow; without both, a backup cannot be restored.
2. Create the `ztab-off-node-backup` secret through the secret contract with
   `config.json`, `envelope.key` and `object-store.token`. `config.json`:

   ```json
   {
     "target": {
       "kind": "https",
       "endpoint": "https://objects.example.com",
       "prefix": "ztab/prod-1",
       "tokenFile": "/run/ztab-backup/object-store.token"
     },
     "keyFile": "/run/ztab-backup/envelope.key"
   }
   ```

   The object store must reject overwrites (`If-None-Match: *` → `412`) and
   should keep object versions or retention locks. Scope the token to that
   prefix only.
3. Allow the object store hostname on the proxy's backup port in the
   `ztab-egress` configuration. The CronJob ships `suspend: true`; unsuspend
   it only after the restore drill below passes.

## 3. Restore drill (before production secrets, then on a schedule)

Run the drill before the first production secret is loaded, after every key
rotation, before every release, and at least monthly. It runs in two stages
under two separate principals, for example two Pods with two Secrets in
`ztab-drill`, or two OS accounts on the owner seat. No principal holds the
object-store token together with the envelope key or the master key.

### Independent audit anchor

The drill verifies the backup against an audit anchor held apart from both the
cluster and the object store, never against the anchor copy inside the backup.
On the owner seat, after every backup you intend to drill and before every
release, read the live head with `ztab --json audit verify` and append its
`data` object as one JSON line (`{"seq":N,"hash":"…"}`) to the independent
anchor file. Keep that file in the private promotion repository or the offline
escrow.

### Stage 1: fetch

Holds only the object-store token. Its config names the target and nothing
else; a config with `keyFile` is refused. The stage also refuses to run if its
environment holds `ZTAB_MASTER_KEY`, and it accepts no key or anchor flag.

```sh
pnpm run drill:fetch -- --config ./fetch-config.json \
  --object <snapshot>.ztab-backup.json --out ./fetched.ztab-backup.json
```

It writes the still-encrypted envelope to a new `0600` file and prints
`{"object","out","bytes","envelopeSha256"}`. Hand only that file and its digest
to stage 2.

### Stage 2: decrypt, restore, verify

Holds the envelope key, the master key and the independent anchor, and no
object-store configuration or credential; it accepts no `--config` or
`--object`.

```sh
pnpm run drill:restore -- --envelope ./fetched.ztab-backup.json \
  --envelope-sha256 <digest from stage 1> --key-file ./envelope.key \
  --master-key-file ./master.key --anchor-file ./independent.anchor
```

The drill:

1. checks the envelope against the stage 1 digest.
2. decrypts it and verifies the manifest digests.
3. compares the backup's audit head with the independent anchor. A backup
   older than the newest anchored head fails as a rollback. A head that
   contradicts the anchor at the same sequence fails too.
4. stages the backup into a fresh `0700` temporary directory, with a copy of
   the independent anchor as the instance anchor.
5. runs `apps/server/src/restore.ts --apply` in a separate process. Its
   environment holds only `PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, the
   master key, the isolated database and anchor paths, and fake adapters. That
   step checks the manifest MAC, the archive hash, the migrations, the
   audit-chain verification and every earlier anchored hash. It never passes
   `--force`.
6. compares the restored head with `manifest.auditHead`.

It prints one JSON report:
`{"result":"pass"|"fail","checks":[envelope, decrypt, integrity, anchor, isolation, restore, audit-chain],"anchorSha256":…,...}`.
It exits `0` on pass, `1` on fail and `2` on usage errors, and deletes the
temporary instance unless `--keep` is passed. The independent anchor file is
only read.

Record the report, the object name, the audit head and the anchor digest in the
private promotion repository's drill log.

## 4. Rollback

- **Bad image:** re-run `ztab-promote` with the previous commit, digest and
  its signed provenance, then apply the private repository at that revision.
  The deployment uses the `Recreate` strategy, so only one server ever holds the
  PGlite volume.
- **Bad data:** scale the deployment to zero. Pick the last snapshot whose
  drill passed and run the drill with `--keep` to confirm it. Then restore
  on-node with `pnpm run restore -- --from <dir> --apply` in a maintenance pod
  that mounts the data and anchor volumes, with the server stopped. The
  previous data directory is kept beside the restored one. Restoring a backup
  older than the anchored history needs `--force`, which records the rollback
  in the anchor.
- **Lost node or volume:** provision new `ztab-retain` volumes. Restore the
  newest snapshot whose drill passed into the new data volume, and seed the
  anchor volume from the independent anchor, not from the backup's own copy.
  Then scale the server back to one.
