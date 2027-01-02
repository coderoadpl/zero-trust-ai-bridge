# Threat model

zero-trust-ai-bridge is a self-hosted proxy that stands between AI agents and one
personal Google account, and that also holds third-party API secrets and calls
those APIs for agents (§12). It exists because an agent must never hold a Google
refresh token or a third-party token, and because every write must be
reviewable, bounded and, where the provider allows it, reversible. The one
deliberate exception is secret release (§13): off by default, a secret the
owner marks releasable is handed to granted fleet devices, whose agents then
hold it. This document states what the bridge defends against, what it does
not, and which control carries each burden.

The bridge binds `127.0.0.1` by default. Owner routes require a valid owner
token or owner session and then pass the socket-derived peer guard. The peer
decision never uses `X-Forwarded-For`, `Forwarded`, `Host`, or any other
caller-controlled header.

The Phase 4 security audit and remediation record is
[`docs/security-audit-2026-09-24.md`](security-audit-2026-09-24.md). The v2
security audit is [`docs/security-audit-2026-10-13.md`](security-audit-2026-10-13.md).

## 1. The co-located agent (SR-23)

**Scenario.** An agent process runs on the same host as the bridge, under the
same OS user as either the bridge or the owner CLI user. It holds an agent
bearer credential. The approval gate is supposed to separate that agent from
owner capabilities.

**Control.** Owner capability requires a valid owner token (`ztabo_...`) or an
active server-side owner session, plus the peer guard. A co-located agent that
omits its bearer or presents its own `ztab_...` bearer is not the owner. A
request carrying any `Authorization` header is never authenticated by cookie.

**Residual risk.** Any process that can read the bridge's data directory, read
the owner token file, or write the checkout and `node_modules` executed by the
service or owner CLI is owner-equivalent. That includes the bridge's own uid,
which can read the setup code, database and `ZTAB_MASTER_KEY`, the uid that owns
the owner token file, and any uid that can alter the runtime code tree. By
default that owner-token uid is the owner's login user, which is exactly where
coding agents usually run.

A browser session on plain `http` is not isolated by port. If the owner signs in
on `http://127.0.0.1:47310` and then browses another service on the same host in
the same profile, that service can receive the host-only `ztab_session` cookie.
The bridge rejects replay when the stored session peer differs from the current
socket peer and revokes that session, but a browser on the same host and same
peer remains a residual until the UI is served under `https` with
`ZTAB_PUBLIC_ORIGIN`, served on a dedicated hostname, or kept in a profile that
never browses other ports of the bridge host.

**Deployment rule.** Run agents under a uid separate from both the bridge and
the owner CLI user, or run them on another host. The owner token file never
lives on a uid or host where agents run. Install the service and owner CLI from
a service-owned copy of the checkout and `node_modules` that agent uids cannot
write; never run production service code from an agent's working checkout.
`ztab doctor` warns (`code.writable`) when the repository root, `apps/`, `core/`,
`adapters/` or `node_modules` is group- or other-writable or owned by another
uid. The preferred setup keeps the owner token off the agent host and approves
through a web session.

**Sandbox-only deployment exception.** On the test cluster the deploying agent and every holder of the cluster kubeconfig are owner-equivalent: approval mode separates nothing on this instance, so it may hold only values an agent may hold directly, and a deployment that holds real secrets must not reuse this owner bootstrap. The deployment helper initializes an owner token in the namespace and deploying account; cluster administrators can read it. This requires a recorded exception to the deployment rule of threat model §1, limited to the test cluster (see [self-hosting](ops/test-server.md)). A deployment that holds real secrets uses another bootstrap: the owner initialises and holds the owner token, and agents hold no access to its namespace. Both sandbox exceptions require explicit operator acceptance before use; they permit only synthetic or agent-readable values and never authorize production custody.

**Related control.** `ztab --token <token>` puts the bearer into `argv`, where
any local process can read it via `ps`. Prefer `ZTAB_TOKEN` or
`ztab --token-file <path>`; `--token` warns on stderr.

## 1a. Remote owner mode over Tailscale

**Scenario.** The owner runs the bridge on one machine and reviews or administers
it from another machine over a private tailnet.

**Control.** Remote owner access is disabled by default. Setting
`ZTAB_OWNER_ALLOW_REMOTE=true` keeps the decision socket-derived but changes it
from loopback-only to `ZTAB_OWNER_PEER_ALLOWLIST`, a comma-separated CIDR list
that must include a non-loopback range such as a Tailscale subnet before the
server will bind a non-loopback host. Owner capability remains broad: credential
issuance, connection management, approvals, undo and audit reads all depend on
that peer boundary.

**Detection surface.** Boot writes a warning to stderr when the flag is enabled,
and `/api/owner/health` returns `ownerAllowRemote`, `ownerPeerAllowlist` and a warning
entry. The CLI prints that warning in human `ztab owner health` output.

**Operational rule.** Use this only on a private tailnet such as Tailscale. Do
not expose the port through public forwarding, shared Wi-Fi, reverse proxies, or
header-derived allowlists. A synthetic test cluster may use a reverse proxy only under the explicit sandbox exception (§2 on path hosting, [self-hosting](ops/test-server.md)).

## 1b. The owner token file

**Scenario.** An agent reads the owner token file and uses it as the owner.

**Control.** The CLI reads the owner token only from an explicit
`ZTAB_OWNER_TOKEN_FILE` or `--owner-token-file`; there is no default path. The
file must be owned by the CLI uid and mode `0600`, and the CLI refuses looser
permissions. `ztab owner init` writes it once from the setup code. `ztab owner
rotate` replaces it with a private temp file plus `rename`, and rotation revokes
the old owner token and every browser session atomically. `pnpm run owner:reset`
runs only with the server stopped and returns the bridge to setup-code
bootstrap.

**Operational rule.** `0600` does not protect against a process running under
the same uid. Keep the token on the owner's review machine or in a password
manager, not on an agent host. For routine approvals, sign in to the web UI with
the token and keep the token itself off-host.

For browser approvals, prefer `https` with `ZTAB_PUBLIC_ORIGIN` so the session is
carried in a Secure `__Host-` cookie, or use a dedicated hostname. Do not browse
other ports of the bridge host in the signed-in browser profile.

## 2. The owner's browser as a confused deputy

**Scenario.** The owner visits an attacker's page while signed in to the bridge
web UI. The page issues a cross-origin `POST` to
`http://127.0.0.1:47310/api/credentials`. A `text/plain` body makes it a CORS
*simple* request, so no preflight protects the route. With DNS rebinding the
attacker may also try to read the response.

**Control.** A rejection middleware ahead of every `/api/*` route:

- `Sec-Fetch-Site` present and not `same-origin`/`none` → `forbidden`.
- `Origin` present and not one of the server's own origins → `forbidden`. The
  comparison covers scheme, host and port: an allowed origin is
  `http://<allowed host>:<ZTAB_PORT>` (IPv6 hosts bracketed) or
  `ZTAB_PUBLIC_ORIGIN`, so another port on the same host, or `https` on an
  `http` bridge, is refused even when the browser sends no `Sec-Fetch-Site`.
- `Host` hostname not in `{127.0.0.1, localhost, ::1, ZTAB_HOST, ZTAB_PUBLIC_ORIGIN
  host}` → `forbidden`. IPv6 hosts are compared without brackets, so
  `[::1]:<port>` matches `::1`. This is a liveness check against rebinding, not
  an authorization decision, so SR-16 (no header-based authorization) is
  untouched.
- A `POST`/`PUT`/`PATCH` request with a body must carry
  `content-type: application/json` → otherwise `validation`.
- A non-`GET` request authenticated by owner-session cookie must carry an
  allowed `Origin` or `Sec-Fetch-Site: same-origin` → otherwise `forbidden`.

These checks are header predicates with no database access and run before the
global request limiter, so rejected browser traffic spends no limiter bucket.
`Sec-Fetch-Site`, `Origin` and `Host` are the load-bearing browser confused
deputy checks. The JSON content-type rule is defense in depth against simple
request shapes, not an authorization control. SameSite=Strict and HttpOnly on
the session cookie are necessary but not sufficient without the same-origin
mutation signal.

Cookies are host-scoped rather than port-scoped. A different HTTP service on the
same host can receive `ztab_session` if the owner visits it in the signed-in
profile. Session rows bind the browser session to the peer seen at login and a
replay from a different peer is revoked as expired. A service on the same host
can also toss a `ztab_session` cookie with a more specific `Path`, which the
browser sends first. The bridge reads up to four distinct session values in
header order, authenticates with the first active one, and records an auth
failure and clears cookies only when none is active. Under an `https`
`ZTAB_PUBLIC_ORIGIN` the bridge honours only `__Host-ztab_session` and ignores
and clears a plain `ztab_session`, so tossed plain cookies neither authenticate
nor push the real session out of the candidate list. The host prefix prevents
subdomain and path-scoped cookie tossing, but another HTTPS service on the
exact same hostname can still set it because cookies are not port-scoped. Use
a dedicated bridge hostname or keep the signed-in profile away from other
services on that hostname.

Path hosting (`ZTAB_PUBLIC_BASE_PATH`, for example `/ztab` behind a reverse
proxy that strips it) shares one origin with every other app on that host.
`__Host-` requires `Path=/`, so under a base path the bridge sets
`__Secure-ztab_session` with `Path=<base>/` instead; that keeps the cookie off
other apps' servers and nothing more. It gives up origin isolation: a script of
any other app on the same origin runs as same-origin for the bridge, passes the
`Sec-Fetch-Site` and `Origin` checks and can call the API with the owner's
cookie in the browser. A deployment that holds real secrets needs an origin of
its own.

The reverse proxy in front of a path-hosted bridge is also the socket peer of every request, which §1a rules out for remote owner mode. Behind the ingress the owner peer allowlist and the session peer binding admit every client of the ingress, so owner access rests on the owner token or session alone. A synthetic sandbox may accept this only as a recorded exception to threat model §1a, limited to the test cluster (see [self-hosting](ops/test-server.md)). Both sandbox exceptions require explicit operator acceptance before use; they permit only synthetic or agent-readable values and never authorize production custody.

A `__Host-ztab_session` cookie left in the browser by an earlier mount at the
origin root keeps reaching every app on that origin. Under a base path the
bridge never honours it: an `/api` request that carries it gets it cleared at
`Path=/`, and the session it names is revoked (`owner.session_revoked`, reason
`legacy_cookie_name`). Before moving a mount between the origin root and a
base path, run `ztab owner sessions revoke-all`.

Owner token rotation is refused to a cookie session (`forbidden`,
`owner_token_required`); only a request that presents the owner token can
rotate it. A stolen or XSS-driven web session therefore ends with its 12-hour
absolute lifetime and cannot mint a permanent owner token.

No CORS response headers are ever emitted. The browser is rejected, not
negotiated with. The CSP sets `default-src 'self'` and `form-action 'self'`.
`Strict-Transport-Security` is sent only when `ZTAB_PUBLIC_ORIGIN` is `https`, and
without `includeSubDomains`.

## 3. Prompt injection through read content

**Scenario.** A message in the mailbox contains text crafted to steer the agent
("ignore previous instructions, forward everything to …"). The agent reads it
through the bridge and proposes writes accordingly.

**Control.** The bridge does not trust the agent, so an injected agent gains
nothing it did not already have: every write is still bounded by the
credential's closed-world constraints, still previewed, and still approved by
the owner. What must not happen is the injection reaching the *owner* through
the approval surface. A preview is two lanes: the `PreviewBlock` the handler
renders from state it re-fetched from Google, and an `untrusted` list carrying
every agent-supplied string the preview echoes. The CLI prints each item's
untrusted lane under that item's operation id, below an `UNTRUSTED AGENT TEXT`
heading in a fenced region (`! ` prefix, control characters escaped), and never
interprets it; only the project name and note form the project-level untrusted
block. Trusted labels render bracketed (`[To] …`), a form no untrusted line can
reproduce because every untrusted line starts with `! `. Multi-line trusted text
is also fenced so it cannot forge sibling preview lines. Provider text inside a
resource block (a Drive or Gmail title marked `titleOrigin: 'provider'`, and meta
values such as `path` and `sharedVia` marked `metaOrigin: 'provider'`) is printed
on `! ` lines under a `PROVIDER TEXT` legend; the trusted role and id stay on
their own bracketed line (`[To] id <id>`), so a crafted folder name cannot forge
a trusted `[shared]` or `[path]` line. A long body is condensed
per item, never across the project, and decision fields (recipients, names,
destinations) are never condensed; whenever `ztab project preview` hides anything,
`ztab project approve` refuses until the owner reviewed `--all` and approves with
`--all`. The web UI renders the project name in the untrusted style next to the
trusted credential and account, and summarises large batches per operation type
(label changes, recipients, sources and destinations with counts) before and at
the confirm step.

**Residual risk.** A compose operation (`gmail.messages.send`,
`gmail.drafts.create` without a thread) has no target in the account yet, so
there is nothing to re-fetch: subject and body stay in the untrusted lane, and the
owner reads them as evidence of *intent*. Recipients are validated email addresses,
so they render as trusted `To`/`Cc`/`Bcc` text next to the recipient count; an
address can still carry agent-chosen words in its local part, so the owner reads
the address itself, not a summary of it. A Drive copy names its source file
(`Copy from`) next to the destination (`Copy into`), so the document that leaves
is visible before approval, with a trusted warning when the destination is shared. A preview that
cannot be rendered (deleted message, provider error) becomes
`{ kind: 'unavailable' }` and the item cannot be approved at all.

## 4. Confused-deputy credential issuance

**Scenario.** An agent persuades the owner (or the owner's browser, see §2) to
issue a credential wider than intended: an unconstrained grant, an `auto`
credential for a high-risk operation, or a grant whose constraint silently
matches nothing.

**Control.**

- Credential issuance is owner-only.
- Constraint compilation is closed-world: an argument that is constrainable and
  unconstrained widens scope, and issuance emits one warning per such path
  (`unconstrained_grant`). Warnings are printed by `ztab cred create` and stored
  in the `credential.issued` audit payload.
- `auto` mode is refused for non-reversible operations, and for `riskClass:
  'high'` unless `allowHighRiskAuto` is set. The check runs at proposal, at
  submission and again inside the executor, so a registry change between
  proposal and execution cannot smuggle an unattended write through.
- Constraint values are typed server-side against the operation's input schema,
  so a CLI cannot turn a string-typed `"50"` into a number that matches nothing.
- Patterns are whole-string by construction; a pattern carrying its own `^`/`$`
  anchor is rejected at issuance with an explicit message rather than silently
  matching nothing.
- Patterns compile through the `re2js` linear-time engine using RE2 syntax, so
  backreferences, lookaround and `\u` escapes are rejected. Evaluation refuses
  inputs longer than 512 characters. Issuance also refuses more than two bounded
  repeats whose upper bound is above 64, and refuses patterns whose compiled RE2
  program is too large.
- A `q` pattern on `gmail.messages.list` is advisory and is reported that way
  at credential creation and in the catalog; enforceable read scoping is
  `labelIds` plus `includeSpamTrash: false`, both required.

## 5. Ledger exfiltration

**Scenario.** An attacker copies or tampers with `ZTAB_DB_PATH` or a backup copy
(a stolen backup, a shared volume, a misconfigured sync client).

**Control.** Every sensitive column is AES-256-GCM ciphertext under
`ZTAB_MASTER_KEY`, which lives outside the database. Refresh and access tokens,
operation inputs, pre-state, previews, results and audit payloads are all
encrypted at rest.

Each blob is a `v: 2` envelope whose GCM additional authenticated data binds the
format, algorithm, key id, column purpose (for example
`operation_record.input` or `secret_version.value`), the owning row id and, for
secret values, the version. Decryption always supplies the expected context, so a
ciphertext copied into another row, another column or another secret version
fails authentication instead of decrypting, and so does a changed tag, IV or key
id. Runtime reads never accept an unbound `v: 1` envelope; there is no silent
legacy fallback.

**Legacy cutover.** A database written before context binding holds `v: 1`
envelopes. The server refuses to boot while any remain. The one-time upgrade
runs only through the migration entry with the explicit argv flag
`--upgrade-legacy-ciphertext` (never an environment variable, so it cannot
persist in deployment config). It decrypts each `v: 1` blob under its key id and
reseals it as `v: 2` under the current key, bound to the row it sits in, inside one
transaction. That upgrade trusts the legacy row placement, so run it once on a
database whose integrity you accept; afterwards a row swap is detected.

A pre-cutover backup is restored through the offline restore entry with the same
argv flag, for example
`pnpm run restore -- --from <backup-dir> --apply --upgrade-legacy-ciphertext`.
Without the flag restore refuses an archive that holds `v: 1` envelopes with a
`conflict` (exit 6) and changes nothing. With it, restore checks the manifest MAC
and archive hash as usual, upgrades the scratch copy in one transaction, and only
then verifies the audit chain, the manifest head and the anchors before it moves
the copy into place, so the restored directory boots with `v: 2` envelopes only. A
`v: 1` blob that fails authentication or names an unknown key id aborts the
upgrade, and a payload moved between audit rows or a broken hash chain fails the
chain check; each leaves the data directory and anchor untouched. Backup creation
keeps verifying archives without the flag, so a `v: 1` database cannot be backed
up again until it has been upgraded.

**Residual risk.** The copy still reveals metadata: how many operations, of
which operation ids, at which times, against which credential. An attacker who
also obtains `ZTAB_MASTER_KEY` obtains everything. With `ZTAB_MASTER_KEY` in a
LaunchAgent plist on the same host, encryption protects backups, copied data
directories and stolen disks, not a process running as the same user. Boot
checks `ZTAB_DB_PATH` for mode `0700`, and `ZTAB_AUDIT_ANCHOR_FILE` anchors the
audit head outside the database because a chain whose head lives only in the
rows it protects can be rewritten with them. See §1 and §7.

PGlite backup manifests are `ztab-backup/2` and carry `manifestMac`, an
HMAC-SHA256 over the canonical manifest under a key derived from
`ZTAB_MASTER_KEY`. The MAC covers the archive hash, audit head, migrations head,
master-key id and anchor hash, so backup tampering on shared volumes or through
sync clients is in scope and is refused before restore reads the archive. Legacy
`ztab-backup/1` manifests are accepted only with explicit `--allow-unsigned`,
which emits a warning and is recorded in the restore marker when applied.

Key rotation is an owner-surface action and therefore shares the SR-21
loopback/Tailscale boundary. A non-dry-run `ztab keys rotate` requires an
explicit acknowledgement that `ZTAB_MASTER_KEY` must be updated before restart,
and the rotation is audited as `keys.rotated` with key ids and counts only.
Retention purges operation inputs, pre-states, previews, result previews,
results and old `google.call` audit payloads while preserving the hash chain.

**Write access to the live database is owner-equivalent.** Authority rows carry
no authentication tag: owner token hashes, owner sessions and the credential
rows (`execution_mode`, `allow_high_risk_auto`, grants, `secret_hash`) are
plaintext columns. Anyone who can write the live database, which includes
connecting to Postgres as the bridge's database role, can mint an owner token or
widen a credential without knowing `ZTAB_MASTER_KEY`, and is therefore
owner-equivalent, like the bridge uid in §1 (SR-23). One narrower control
applies: submit binds the credential's `executionMode` and `allowHighRiskAuto`
onto the project, and the executor refuses an item whose live credential
disagrees (`approval_invalid`, `reason: 'execution_binding_changed'`), so an
edit of the credential row alone cannot change what an already submitted
project may do; a writer who also rewrites the project's bound columns is
owner-equivalent, as stated above. Per-row HMAC tags
under an HKDF key are deferred (owner decision NO-4): they would need re-tagging
on every key rotation and would only slow an attacker who is already
owner-equivalent. Backups are covered by the manifest MAC above.

## 6. TOCTOU between preview, approval and execution

**Scenario.** The owner approves a preview; the target changes before the
executor runs; the write lands on something the owner never saw.

**Control.** Approval is bound to `(operationRecordId, inputHash,
preStateHash, previewedAt, projectHash)`. The owner CLI sends the pre-state hash
for every preview it rendered; a re-preview changes `projectHash`, and a
per-item pre-state mismatch returns `approval_invalid`. When a preview is
missing or expired, the CLI refreshes it, renders it, and exits non-zero instead
of retrying approval on the owner's behalf. Rendering a preview captures the
target state, renders, then captures it again; if the two captures differ the
preview is `unavailable` and cannot be approved, so the bound `preStateHash`
always describes the state the owner saw. The executor re-captures the target
state and compares hashes; a mismatch fails the item with `stale_target` unless
the owner approved with `allowStale`. Project TTLs expire only when
`now > expiresAt`: the approve path and the executor use `isProjectExpiredAt`,
and the sweeper applies the equivalent SQL predicate `expiresAt < now`. In
approval mode the executor calls `validateApproval`, which rejects an approval
when `now >= expiresAt`. At a shared cutoff instant the project is not yet
expired, but the approval is invalid. Per-project execution holds a Postgres
advisory lock on a pinned connection, so two server processes cannot execute
the same project concurrently.

## 7. Tamper evidence at rest (SR-22)

The audit log is a hash chain: each row commits to its payload hash and its
predecessor's hash. `verifyChain` detects any edit *within* the stored chain,
but it cannot detect a chain that was truncated and rewritten wholesale by
someone holding `ZTAB_MASTER_KEY` — a shorter, internally consistent chain
verifies fine.

`ZTAB_AUDIT_ANCHOR_FILE` closes that gap. Every boot and every `ztab audit verify`
appends the current head `{seq, hash}` to the anchor file and, before
appending, compares the previous anchor against the live chain: a head whose
`seq` regressed, or whose row at the anchored `seq` no longer carries the
anchored hash even after later growth, aborts the boot and fails the CLI with
the `internal` taxonomy code. `/api/owner/health` reports whether the anchor is
configured and warns when it is off. The anchor file is only as trustworthy as
its own storage — keep it on a different device from the ledger, ideally
append-only.

The global request limit lives in `rate_limit_counters` under the reserved id
`00000000-0000-4000-8000-000000000000`, so every process sharing the database
shares one bucket. It uses the two-window sliding approximation
(`current + previous × (1 − elapsedFraction)`), which removes the burst a fixed
window allows across the minute boundary, and it fails closed: when the counter
write fails the request is answered `rate_limited`. Only public `GET /api/health`
falls back to a process-local fixed window at the same limit when the counter
store is unavailable, so it can still report `database: down`. A database-backed
rate-limit denial is still final. Requests from a verified
owner count in a separate `global_owner_requests_per_minute` bucket
(`ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE`), so an agent flood that exhausts the
global bucket cannot starve approve, revoke or the owner's view of health. The
limiter runs the cheap owner verification (the sha-256 owner-token lookup, or
the session-hash lookup for an active session bound to the request's peer)
before it picks the bucket. A forged owner-shaped request (a `ztabo_` bearer or
session cookie that does not verify) counts in the general bucket, and in
`failed_auth_owner_peer` once it reaches authentication, so a co-located agent
cannot spend the owner bucket and lock the owner out (PRD v2 §3.25, SR-25a).
Owner authentication failures are audited as `owner.auth_failed` up to the
`failed_auth_owner_peer` limit; once that bucket is full, the first refused
attempt in each one-minute window writes one aggregate `owner.auth_failed`
event (`reason: 'failed_auth_limit_reached'`), so a flood stays visible in the
ledger without growing it without bound.
Engaging `ZTAB_KILL_SWITCH` is a restart rather than a request, so no limiter
stands in its way. Owner diagnostics (`ztab owner health`, `GET /api/owner/health`)
report `globalLimiter: 'shared'`. Public `GET /api/health` uses a fixed six-field
allow-list: `sha`, `brokerSha`, `migrationsHead`, `database`, `broker`, and
`lastVerifiedBackupAt`.
Failed bearer authentication has separate DB-backed buckets by socket peer and
by credential id. The credential is looked up first: a known id consults only
its own `failed_auth_credential` bucket before scrypt, so forged unknown ids
that fill the shared loopback `failed_auth_peer` bucket cannot lock out valid
agents; an unknown id consults both buckets and runs scrypt against a dummy
hash. Every failure consumes both buckets.

## 8. Trashed mail and the 30-day window

**Scenario.** An agent trashes mail the owner wanted to keep. The reflex answer
is "Gmail holds trashed mail for 30 days" — a recovery path that expires, that
depends on the provider's retention policy, and that restores a message to the
inbox without the labels it carried.

**Control.** `gmail.messages.trash` is `riskClass: 'high'`, so an `auto`
credential may grant it only with the explicit `allowHighRiskAuto`
acknowledgement, recorded in `credential.issued`. The medium-risk
`gmail.messages.modify` and `gmail.threads.modify` refuse `TRASH` and `SPAM` in
`addLabelIds` at proposal, preview and execution, so they cannot reach the same
effect without that acknowledgement; removing those labels stays allowed. The
executor captures the
message's `labelIds` and its `trashed` flag before the call, and undo replays
that captured set: `messages.untrash` followed by a `modify` back to the
captured labels, so an archived or labelled message returns to the state it was
in rather than to the inbox. `messages.delete` and `threads.delete` are not
registry entries and `https://mail.google.com/` is never requested, so no
operation can empty the trash or delete a message outright.

**Gmail's own 30-day trash window is a second layer of safety, never the
primary one.** The primary one is the captured pre-state in the ledger plus
`ztab op undo` / `ztab project undo`. The window covers only the case where that
pre-state is gone; it restores no label state, it expires, and no part of the
bridge's undo model depends on it.

**Residual risk.** A pre-state purged after `ZTAB_LEDGER_RETENTION_DAYS` leaves
the provider window as the only remaining path, and only until it closes.

## 9. Google Drive's broad write scope

**Scenario.** Google Drive write consent is the broad `drive` scope. If the
bridge widened beyond its catalog, it could share, publish, watch, notify third
parties through comment mentions, permanently delete, or overwrite files outside
the folder the owner meant to grant.

**Control.** The bridge narrows that ceiling in code. Only the Drive client file
can call Drive v3, and a structural test pins its method allowlist. Registry
boot refuses sharing, publishing, watch/channel, comment/reply, shared-drive and
permanent-delete operation names. Every Drive request body is built from a
small allowlist, with the fake asserting the same body shape. Every Drive write
that names a file or destination must carry a `within` constraint unless the
owner grants an audited whole-Drive waiver.

**Shared destinations.** Content placed below a shared folder is disclosed to
that folder's collaborators, and undo cannot un-disclose what they already saw.
`auto` writes below a shared hop are refused unless the owner explicitly allows
shared destinations; approval-mode previews flag the shared path for the owner.
The hop counts anywhere in the ancestor chain, above the granted root too,
because Drive sharing is inherited; issuance warns when a root or any of its
ancestors is shared. The whole-Drive waiver does not lift the rule: `auto`
writes still resolve their target and destination chains and are refused below
a shared folder unless the grant carries the audited waiver-level
`allowShared`.

**Drive search is not an oracle.** No agent-authored query reaches Drive;
listing is always parent-scoped by the bridge (SR-31). One residual is accepted
on purpose: when an agent supplies a Drive id that fails containment, the
`constraint_violation` reason distinguishes unresolved, outside containment,
shared drive or multiple parents (`containment_refused`), and shared. An agent
holding ids it saw in readable mail can therefore learn coarse facts about files
outside its grant. It must already hold a high-entropy id, and the distinct
reasons let an honest agent fix its request, so the reasons stay (owner
decision NO-6).

**Containment race.** The executor re-checks containment immediately before the
Google call, using the just-captured leaf state for the target and fresh state
for destinations. Two residual windows remain: an ancestor folder can move
during the per-executor memo window, and Drive v3 offers no conditional write
between the final containment check and the provider call.

**Prompt injection and irreversible Docs writes.** Drive file names and content
are untrusted input when rendered to owners or agents; they stay out of trusted
preview labels and are never interpreted as markup. Replacing Google Doc content
is approval-only and irreversible by the bridge because Drive cannot provide a
byte-exact native Doc revision restore; recovery is the owner's Docs version
history.

## 10. Webhook notifications (SR-32)

**Scenario.** The optional webhook (`ZTAB_NOTIFY_WEBHOOK_URL`) tells the owner
that a project awaits approval, a connection needs reconnecting, an execution
failed or the executor crashed. A receiver, a relay or anyone on the path could
read what it carries, forge deliveries, or go down while the owner waits.

**Control.** The webhook is a nudge outside the trusted path: nothing it carries
authorises anything, and every decision still happens through an owner token or
session. Payloads follow the strict schema in `core/contract/notifications.ts`:
ids, counts, a status literal and timestamps only, never agent text, project
names, notes, operation input, mail or file content. Each request carries
`X-ZTAB-Delivery`, `X-ZTAB-Timestamp` (unix seconds) and `X-ZTAB-Signature:
v1=<hex HMAC-SHA256(secret, timestamp + "." + body)>`; receivers should verify
the signature in constant time and reject stale timestamps. The secret file
(`ZTAB_NOTIFY_WEBHOOK_SECRET_FILE`) must have no group or other access and hold at
least 32 bytes, or the server refuses to boot. URLs must be `https://`, or
`http://` to a loopback host for a local relay. The dispatcher follows no
redirects, gives up after 5 s and never reads the response body.

**Availability.** Deliveries live in the `notification_deliveries` outbox,
written after the triggering commit and never inside a ledger transaction, so a
dead receiver cannot block or roll back an approval. Failed attempts retry at
30 s, 2 min, 10 min, 1 h and 6 h, then the delivery is marked failed. Each
attempt is audited (`notification.delivered` / `notification.failed`: delivery
id, event, attempt, HTTP status; never the URL or the secret), and `ztab doctor`
warns when the most recent attempt failed. At boot a reconciler enqueues
`project.awaiting_approval` for submitted projects that lack one.

## 11. Several Google accounts (FR-74)

**Scenario.** The owner connects a second Google account. A credential bound to
one connection tries to read, write, undo or probe through the other, or a
reconnect swaps one account's grant for another's.

**Control.** Every credential is bound to one connection id, and every provider
client is resolved from that id alone: the token supplier refreshes and uses
only that connection's grant, and the fakes are per connection too, so tests see
disjoint mailboxes and Drive trees (the fake Drive state file is
`<name>.<connection-id>.json` beside `ZTAB_FAKE_DRIVE_STATE_FILE`, and fake call
logs record the connection id). Issuance refuses a grant for a provider the
bound connection lacks. A connection that needs reconnecting stops only its own
credentials. Reconnect refuses a consent for a different account email. A probe
targets the connection named by `--connection` and refuses to guess when
several are active. `e2e/multi-connection.test.ts` proves each of these.

Disconnecting is audited like every other path to Google: the token revocation
call is a `google.call` with `callKind: 'revoke'` (request method only, never the
token), followed by a `connection.revoked` event naming the owner. Whole-project
rejection and cancellation append `project.rejected` and `project.cancelled`.

**Residual risk.** Revoking one connection may revoke another connection of the
same Google account on Google's side (OA-7); `ztab google disconnect` warns.

## 12. Secret pools (PRD v3)

**Scenario.** The bridge also holds third-party API secrets (tokens and keys)
in named pools and performs outbound HTTP calls with them for agents. An agent
holds a credential with an `http.request` grant; it is honest but injected, or
hostile, unless stated otherwise. It wants the value, wants to send it to a host
of its choosing, wants to reach a private network through the bridge, or wants
calls to run without the owner. The normative design is PRD v3
(`tasks/prd-zero-trust-ai-bridge-v3.md` §3.28-§3.45); this section states what
is true in the code. SR-36 (no value leaves the bridge) holds for every secret
whose release mode is `off`, which is the default and the mode of every secret
the owner has not switched; a secret whose release mode is `approval` or `lease`
can also leave through `POST /api/releases/:id/collect`, and §13 (SR-44 to
SR-50) states what then holds for it. Every control of this section stays in
force for such a secret on the HTTP path.

**Assets.**

| # | Asset | Where it lives |
|---|---|---|
| A1 | Secret values | `secret_versions.value_cipher`, AES-256-GCM under `ZTAB_MASTER_KEY`, with the secret id and version inside the plaintext; plaintext only inside the egress adapter for one call |
| A2 | Secret bindings: placement, host allowlist, extra request headers, approval policy, rate limit, grace window | `secrets` row, plaintext columns, owner-only writes |
| A3 | The bridge host's network position | the egress adapter (`adapters/http/egress-client.ts`) is the only module that opens outbound sockets for secrets: dependency-cruiser (`egress-client-only`) and ESLint keep the socket, TLS, DNS and HTTP client modules out of every other file except the Google adapters, the CLI loopback, scripts and tests, and ESLint refuses the `fetch`, `WebSocket`, `EventSource` and `XMLHttpRequest` globals in `core/server`, `adapters` and `apps/server` outside the owner webhook (`apps/server/src/notifier.ts`), the Google adapters and tests; `child_process` and `dgram` are refused in the same directories, the egress adapter and the owner webhook included, outside the Google adapters and tests, by dependency-cruiser (`server-side-no-process-or-datagram`, static and dynamic imports) and by ESLint (static imports, and `import()` or any call whose first argument is a string literal naming either module); in the same directories, ESLint refuses `.jsx`, `.cjs`, `.cts`, `.mjs` and `.mts` files as a whole (typed rules are off for those refused files so lint reports rather than throws); for admitted `.ts`, `.tsx` and `.js` ES modules, outside the Google adapters (`adapters/google/**/*.ts`) and tests, the egress adapter and the owner webhook included, it works from allow-lists: a Node builtin may be imported, statically or by `import()` of a string literal, only when it is one the server side already uses (`crypto`, `fs`, `fs/promises`, `path`, `readline`, `url`, `zlib`) or a socket module, which ESLint refuses outside the egress adapter as a static import only, while an `import()` of one is refused by dependency-cruiser (`egress-client-only`) alone, so `module`, `vm`, `worker_threads` and every later builtin are refused in both spellings; `process` may appear only as the object of a non-computed member from the list in use (`argv`, `env`, `exit`, `getuid`, `kill`, `once`, `pid`, `stderr`, `stdin`, `stdout`), so a computed key of any kind, an alias, destructuring, passing `process` on and reaching it as a property (`globalThis.process`, `global['process']`) are refused; `import()` of anything but a string literal, every use of the identifiers `require`, `createRequire` and `getBuiltinModule`, `eval`, implied eval and `new Function` are refused as well; every reference to the global-object names `globalThis`, `global`, `self` and `window` and to the CommonJS scope objects `module` and `exports` is refused by the scope-aware `no-restricted-globals` rule, so the CommonJS scope is refused by name whatever makes a file CommonJS, while properties and strings named `self` or `module` and a local binding named `module` or `exports` stay legal; a tree test permits no `package.json` between the repository root and any server-side file, so the nearest `package.json` of every server-side file is the repository root's, whose `type` must be `module`, and every file must carry the lint rules or be on the closed list of existing data files; dependency-cruiser (`server-side-stays-inside`) confines every non-test server-side import, Google adapters included, to resolved non-test files in `core/server`, `core/domain`, `core/contract`, `adapters` or `apps/server`, a package in `node_modules` or a Node builtin; `server-side-resolves` makes an unresolved target an error, and the sole named data exception is `apps/server/src/version.ts` reading the root `package.json` as version data; ESLint also refuses unknown targets outside the Google adapters and tests (`boundaries/no-unknown`); these rules are a review tripwire, not a sandbox: an object reached from an admitted value (for example `process.stdout.constructor`), third-party packages and code built at run time remain outside them; the host may sit next to a LAN, a tailnet and a cloud metadata endpoint |
| A4 | Third-party accounts behind the secrets | the providers; the bridge holds only the token |

**Controls.**

- *No value leaves the bridge* (SR-36), for every secret whose release mode is
  `off`. No route, command or UI returns such a value, to agents or to the owner;
  the only response schema with a value field is the release collect output,
  and the release request and collect refuse an `off` secret
  (`release_disabled`; schema test, §13).
  Agents discover pool, name, placement, hosts and approval policy only
  (`GET /api/registry/secrets`, `ztab secrets available`). The owner re-reads a
  value from its source, never from the bridge.
- *Values never reach logs or argv* (SR-39). `ztab secret create` and `rotate`
  read the value from stdin (`--value-file -`) or from a `0600` regular file the
  caller owns, never from argv; request logging never records the create or
  rotate body, and the server replaces any thrown error on those routes with a
  fixed message.
- *Use is not read* (SR-38). The owner fixes the placement per secret (`header`,
  `query`, `basic`, `json_body`, `cookie`); the `http.request` input has no field
  that names a placement target. Agent headers pass a closed allowlist plus the
  secret's `extraRequestHeaders`; `authorization`, `cookie`, `range`, `if-range`,
  `accept-charset`, `accept-encoding`, method-override, path-override
  (`x-original-url`, `x-rewrite-url`, `x-override-url`) and hop-by-hop names are
  never admissible, and an agent header, query pair or body field that collides
  with the placement is refused. Whether a host could read an agent name as a
  placement name is decided by one rule in `adapters/http/placement.ts`, an
  over-approximation of every host parser rather than an imitation of each:
  both names are folded (NFKC, upper case, lower case, NFKC) and percent-decoded
  until they no longer change, so a letter that reaches ASCII only through its
  upper-case image (`ı`, `ß`) folds like the ASCII it reads as (a name still
  changing after eight rounds collides with every placement), and are also cut
  at their first control character; every prefix that ends at a `[`, `]` or
  `.`, and the whole name, is stripped of everything but Unicode letters and
  digits, a reduction left empty included, and two names collide when any of
  these reductions are equal. The rule is reflexive: a placement name of
  symbols alone (`_`, `-`, `.`, `$`) collides with itself and with every agent
  name that is symbols alone or starts with such a prefix (`[x]`, `.x`,
  `_[x]`). It applies to a query pair or form field and to a
  top-level JSON key beside a `query` placement, to a query pair beside the
  first segment of a `json_body` path whatever its length (Rails merges query
  parameters over body parameters key by key), and to a sibling key beside each
  segment of that path. It refuses look-alikes such as `apikey`, `api-key` and
  `apiKey` beside `api_key` on purpose, and it cannot cover a host that maps an
  unrelated name onto the placement name through a table of its own. A `text` body beside a
  `query` placement is accepted only when its whole content type, and an agent
  `Content-Type` header when one is set, is `text/plain` with at most a
  `charset=utf-8` or `charset=us-ascii` parameter (case-insensitive); every
  other text body (JSON, form or XML under any spelling, GraphQL, NDJSON, any
  other parameter) is refused (`body_not_allowed`) at proposal and again in the
  adapter, because hosts read field names out of such bodies, some by matching
  the whole header value, and the bridge cannot check them. The `json` and
  `form` body kinds stay available and their field names are checked. An agent
  `Content-Type` header must name the body kind whose field names were checked,
  by an allow-list in `agentContentTypeRefusal`, which preparation and the
  adapter both call: for a `json` body the whole value, compared
  case-insensitively, is `application/json` or `application/<subtype>+json`
  (the subtype at most 64 letters, digits or `!#$&^_.-`, not starting with
  `x-www-form-urlencoded`), for a `form` body `application/x-www-form-urlencoded`,
  each with at most one parameter, `charset=utf-8`, after one `;`; for a `text`
  body it is the body's own content type. Anything else (a comma, a second
  parameter or `;`, a blank inside the type) is refused (`content_type_mismatch`),
  because hosts read such a value up to a comma, a blank or a `;`, or by its
  prefix, and could take a JSON body for a form.
- *Closed-world egress* (SR-37). The host and port must match one of the
  secret's exact host rules at proposal and at execution; the bridge builds the
  URL, re-parses it and sends only when the parsed scheme, host and port equal
  the matched host rule and the path is byte-equal to the constrained input path
  (one helper, `adapters/http/sent-url.ts`, at preparation and in the adapter).
  The adapter resolves once, refuses unless every answer is public (IPv6
  only from `2000::/3`; mapped, NAT64 and 6to4 forms unwrapped; documentation
  and benchmarking ranges refused), connects to the validated address, verifies
  TLS with `rejectUnauthorized: true` against Node's bundled CA list whatever
  `NODE_TLS_REJECT_UNAUTHORIZED` and `NODE_EXTRA_CA_CERTS` say, ignores proxy
  settings, never follows a redirect (a cross-origin 3xx is `egress_refused`) and
  never retries. `http` needs an owner opt-in per host rule and warns. No
  environment key relaxes any of this.
- *Reflection is scrubbed.* Bodies, kept response headers, returned redirect
  targets, error messages and the stored request are scrubbed of the current and
  every undestroyed previous value in the encodings of PRD v3 §3.33 (literal,
  base64 and base64url cores, hex, percent forms, JSON escapes, HTML entities)
  before they leave the adapter. The text pass runs on every delivered body
  whatever its media type and searches the text itself and every view one or
  two decodings deep, built from four decodings (JSON string escapes, percent
  escapes read as UTF-8, a run that is not well-formed UTF-8 one byte per
  escape, form encoding, and decimal and hexadecimal character references and
  the named references of ASCII characters): each decoding alone and every
  ordered pair of them, the same decoding twice included. Secret values are
  printable ASCII, so no value set adds a reading of the escapes. A value nested
  under three or more encodings is not found and stays residual 3. A body of a JSON media
  type that parses is scrubbed again inside every decoded string; one that does
  not parse after the text pass is scrubbed again inside each decoded string
  literal, so both get the same depth. Only
  a fixed response header allowlist passes, plus `x-ratelimit-` headers whose name
  matches a closed pattern (`limit`, `remaining`, `reset`, `used`, `resource`,
  `scope`, at most 64 characters); a kept header whose name, in the case the
  host sent it, carries a form of a value is dropped, as is a kept `x-ratelimit-`
  header whose lowercased name holds a lowercased value, and `set-cookie` is
  always dropped. A body is decoded from at
  most one coding (`gzip`, `deflate`, `br` or `identity`) across every
  `content-encoding` line; a body under stacked or unknown codings, another
  charset or another media type is omitted, not delivered, and an empty body
  comes back as no body whatever its encoding.
- *Batch approval unless two owner decisions say otherwise* (SR-40). Every
  secret starts `batch`. An `http.request` runs without an owner approval only
  when the credential was issued `auto` with `--allow-high-risk-auto` **and** the
  secret's policy is `auto` at proposal, submit and execution; the executor
  re-checks the policy before the call. Smoke checks the G16 ledger invariant
  (no executed `http.request` item without an approval row outside that rule).
- *Custody is separated* (SR-41). A credential holds either Google-custody grants
  with a connection or secrets-custody grants without one, never both
  (`mixed_custody`). An `http.request` grant must constrain `pool` and `secret`.
- *Bounded and recorded.* Per-secret call buckets shared by every credential and
  the credential's outbound buckets bound every agent call. Every outbound
  attempt, including one refused before connecting (`blocked_address`,
  `dns_failed`, `tls_failed`), is exactly one `http.call` audit event carrying
  the secret id, version, call kind, approval policy and execution mode, and for
  an agent call the acting credential id in its subject, never a value. Every
  send that went out and every send that threw, probes included, sets the
  secret's `lastUsedAt`; a failed `lastUsedAt` write changes neither the call's
  outcome nor its `http.call` event. The ledger stores the agent input, the request with the
  value replaced by the marker `[ztab-secret:<pool>/<name>]`, and the scrubbed response.
- *Third-party responses are untrusted* (SR-43). Agent-authored path, query,
  headers and body, and the response headers and body, render in the untrusted
  lane of the approval surface; only the secret, host, method, status and scrub
  count are trusted labels. The human output of `ztab secret probe` prints the
  response body as escaped lines that start with `!`, under an
  `UNTRUSTED RESPONSE BODY` heading.
- *At rest and in backups.* Ciphertext only; a decrypt whose embedded id or
  version differs from the row is refused; key rotation re-encrypts secret
  values. Rotation with grace 0 (the default) destroys the previous version in
  the same transaction; the sweeper destroys superseded versions when their
  grace window ends, at boot and in the sweep loop. Revocation destroys every
  version, fails the queued items of the secret with `secret_revoked`, and its
  `secret.revoked` audit event names those items (`itemsThatWillFail`).
- *Restores can resurrect values* (SR-42). A backup holds every version that
  existed when it was taken. `pnpm run restore` lists the restored secrets with
  their current version and warns on every run, forced or not, that secrets
  rotated or revoked after the backup's `createdAt` are live again: revoke them
  at the provider or run `ztab secret revoke`.
- *Doctor.* `ztab doctor` warns on any `http` host rule (`secrets.transport`),
  any `query` placement (`secrets.query_placement`), every `auto` secret an
  unrevoked `auto` credential can use (`secrets.auto`, names only), a superseded
  version past its grace window that still holds ciphertext
  (`secrets.grace_overdue`) and a set `NODE_EXTRA_CA_CERTS`, and fails on
  `NODE_TLS_REJECT_UNAUTHORIZED=0` (`secrets.tls_env`).

**Residual risks.**

1. **The agent can still use the secret for anything the host allows.** The
   bridge narrows by host, method and path; the token's own scopes at the
   provider are the real inner limit. Where an API tunnels every operation
   through one path (GraphQL `/graphql`, JSON-RPC), path constraints are
   advisory and the token scope is the only limit; issuance returns an
   `advisory_constraint` warning for every `path` constraint of an
   `http.request` grant. Mint tokens with the narrowest scope the provider
   offers.
2. **Credential minting through the allowed host.** Many APIs let a token create
   or obtain other credentials: token self-rotation, login or session endpoints
   that answer a basic-auth secret with a bearer token in the body, token
   exchange, deploy-key and SSH-key creation, webhook creation. The minted
   credential is not the stored value, so scrubbing never touches it, and the
   agent can then call the provider directly, outside the ledger, approval and
   buckets. `set-cookie` is always dropped because a session cookie is such a
   credential. Keep credential, key and hook endpoints out of the grant's `path`
   and `method` constraints, keep such secrets on `batch`, and prefer tokens
   whose provider scope cannot mint credentials.
3. **Scrubbing defends against accidental reflection by a benign host, not
   against a hostile host.** An allowlisted host already receives the value in
   plaintext. A host that transforms the value (reverses it, splits it, hashes
   it, compresses or encrypts it, nests encodings deeper than the scrubber
   decodes) defeats scrubbing, and a named reference of a non-ASCII character
   (`&auml;`) is not decoded, so a value written with one is not found. Only
   hosts trusted with the token belong in its allowlist.
4. **API-level slicing.** An API that returns parts of a stored or reflected
   value (substring or truncation parameters, pagination over a stored string, a
   search that confirms prefixes) yields slices none of which equals a scrubbed
   form. Header-level slicing (`Range`) is closed by the header allowlist;
   API-level slicing is not, and only the token scope and batch approval bound
   it.
5. **Partial disclosure is not scrubbed.** A host that echoes a masked form
   (`ghp_…abcd`) reveals those characters; with a minimum value length of 16
   bytes this does not make guessing practical.
6. **Data exfiltration through the allowed host.** An agent can write owner data
   to the third party (a task title, an issue body). That is use, not a secret
   leak, and it is what batch approval exists for.
7. **Owner-equivalent attackers** (§1: the bridge uid, the owner-token uid, a
   live database writer) can widen an allowlist to their own host, or point a
   credential at it, and receive the value at the next call. Every such change
   is audited, but no step-up factor guards allowlist widening in this phase
   (PRD v3 §12 answer 25).
8. **Resolver trust.** The bridge trusts the host's resolver for public answers.
   A poisoned answer pointing at a public attacker address is stopped by TLS
   certificate and hostname verification against Node's bundled CA list, which
   is why an `http` host rule needs an explicit owner opt-in and makes doctor
   warn.
9. **Third-party response content is untrusted input** to the agent (prompt
   injection), as Gmail and Drive content already is (§3).
10. **Scrubbing stalls the server on a hostile body; accepted pending the
    owner's decision.** The scrubber runs synchronously on the event loop. For
    each trigger character (`\`, `%`, `+`, `&`) present in a text it builds a
    decoded string, then searches every triggered second decoding: four
    decodings, at most four first and sixteen second views. Secret values are
    printable ASCII, so no value set adds a decoding. Two 32-bit offset tables
    per code unit map a match back to the source and are built only for a view
    that holds a match.
    A text with none of the triggers costs one search. The literals of a JSON
    body that does not parse are found in one forward scan, and a literal cut
    off by the end of the body is decoded as if it closed there.
    Measured with Node 24.22.2 on the scrubber alone in separate child
    processes after incremental span merging: the complete product of
    layout (text, parsed literals, unparsed literals) and value (absent, held
    once), at 1 MiB and 2 MiB, has 12 cells. The maximum is unparsed literals
    holding a value: 2.44 s at 2 MiB and 1.21 s at 1 MiB. Text takes 0.70 s
    without a value and 1.43 s with one at 2 MiB; parsed and unparsed
    literals without a value take 1.70 s and 1.79 s at 2 MiB.
    Other residual shapes were also measured at both sizes: at 2 MiB, short
    literals take 0.15 s parsed and 0.26 s unparsed, no-trigger text 0.012 s,
    repeated `%41&amp;\n+` 0.65 s, and a JSON body of `\u`-escaped values
    beside a number past double range 0.18 s. Each of the three unclosed
    literal shapes (escaped quotes, a lone backslash tail, and `[` then `"a\`
    repeated) takes at most 0.17 s. These measurements describe those shapes
    only; they do not bound every possible body.
    The 64 MiB old-space test includes a 2 MiB text triggering every decoding
    once and at both layers, and a many-occurrences row with the value
    repeated behind a head that triggers every decoding at both layers (80658
    replacements). Spans from each searched view are merged immediately into
    one running list, so retained spans follow matches rather than views times
    matches. The highest resident figure of the 12 cells is 386 MiB (2 MiB
    text holding a value); the worst-time cell peaked at 347 MiB. The 64 MiB
    old-space test is not a
    resident-memory ceiling. While scrubbing, the single
    server process answers nothing else, owner routes and `/api/health`
    included, and no timer fires, so the call deadline cannot end it. The input
    is bounded by `ZTAB_HTTP_MAX_RESPONSE_BYTES` (2 MiB by default) and the call
    rate by the per-secret and credential buckets, so the effect is a bounded
    stall per call, never a disclosure; regression tests hold 2 MiB `text/plain`
    bodies that trigger every decoding once and at both layers inside a 64 MiB
    old-space heap, each 2 MiB unclosed literal shape under 5 s, and the short
    literal and both-layer shapes under their fixed budgets. Product budget
    rows cover only the worst cell at both sizes, 3.7/7.4 s, about three
    times its measured figures. Scrubbing large bodies in a worker thread would keep
    the server responsive and is not done in this phase; lowering
    `ZTAB_HTTP_MAX_RESPONSE_BYTES` shortens the stall in proportion.

**Token scope per secret.** The owner records here, without values, the scope
each secret was minted with at its provider (OA-13). Until the first real secret
is stored this list is empty.

## 13. Secret release (PRD v4)

**Scenario.** The bridge gives the current value of a stored secret to the
`ztab` CLI on a fleet device, once per release, and the CLI puts it into one
command it starts (an environment variable, standard input, a private
temporary file, one argument) or answers the `kubectl` exec credential or the
`git` credential helper protocol, or prints it. From then on the value is on the
device, and every agent there can read it. **A releasable secret is a secret the
granted devices' agents hold**; the bridge controls who gets the value, when,
how often and after which owner act, and records every release, but it does not
hide the value from the agents it releases to. The attacker is an agent on a
granted device, honest but injected, or hostile, unless stated otherwise. The
normative design is PRD v4 (`tasks/prd-zero-trust-ai-bridge-v4.md`
§3.47-§3.61); this section states what is true in the code. A secret whose
release mode is `off`, the default, is not on this path and §12 holds for it
unchanged.

**Assets.**

| # | Asset | Where it lives |
|---|---|---|
| A5 | Released values | on the device, for as long as the command or the tool keeps them: the CLI's memory, the child's environment, argument list, standard input pipe or private temporary file, `kubectl`'s in-process credential cache until `expirationTimestamp`, and whatever the tool itself persists (`docker login` writes its own file) |
| A6 | Release configuration: each secret's release mode, command profiles, release grants, leases | `secrets.release_mode`, `release_profiles`, `release_grants` (plaintext, owner-only writes) |
| A7 | Device credentials with release grants | the agent token file on each device; during a lease, a stolen token yields values without any owner act |
| A8 | The release ledger | `secret_releases` and the `release.*` audit events: which device got which version of which secret, when, approved by whom |

**Controls.**

- *Three owner switches and an owner act* (SR-44, G17). A value leaves only
  when the server switch `ZTAB_RELEASE_ENABLED=true` is on (default off), the
  secret's release mode is `approval` or `lease` (default `off`), and a live
  release grant names the requesting credential and the profile; then one
  owner act per release: an owner approval of that release, or a lease that an
  owner approval of the same grant opened and that has not ended. A request is
  checked in order (kill switch, server switch, grant, `clientRef` replay,
  release mode, secret, claim, pending cap, daily bucket); an unknown and an
  ungranted profile name give the same error, and a `clientRef` the credential
  used before returns that earlier release (or `client_ref_reused` when it
  named another profile or claim) before the release mode is read. With the server switch off every agent release route
  answers `release_disabled_server`, while the owner can still prepare profiles
  and grants. Smoke runs the G17 invariant query over every collected release.
- *One surface carries a value* (SR-44, SR-48, G18). Only
  `POST /api/releases/:id/collect` returns a value: once, to the credential that
  requested the release (any other caller gets `not_found`), within
  `ZTAB_RELEASE_COLLECT_SECONDS` of the approval, after re-checking every
  condition of the request and the approval against the current state; a
  failed re-check sets `refused` and returns its reason. The response carries
  `Cache-Control: no-store`, the server has no request logger, no column, audit
  payload, ledger row, backup manifest or other route holds a value, and the
  planted-value tests cover the server log, the audit payloads, every other
  release route, the decrypted ledger and the CLI's own output. Exactly one
  `release.collected` event records each delivery with credential, profile,
  secret and version.
- *No owner surface carries a value* (SR-45). No owner capability collects; the
  web UI never receives a value, so a confused-deputy page (§2) cannot make the
  owner's browser fetch one.
- *Approval binds what was shown* (SR-46). The approval carries
  `expectedReleaseHash`, the sha256 of the binding the owner rendered
  (credential, profile and its `configVersion`, secret and its release mode,
  grant mode, the lease length the approval would open as clamped to the
  `ZTAB_RELEASE_MAX_LEASE_SECONDS` in force, and the device's claim); any
  change in between, a restart with a bound that moves that length included,
  is `approval_invalid` (`release_hash_mismatch`).
- *Leases are bounded and fragile* (SR-47). A lease opens only from an owner
  approval of a `lease` grant on a `lease` secret, lasts at most
  `ZTAB_RELEASE_MAX_LEASE_SECONDS`, and ends on its time, `ztab release lease
  end`, removal of the grant, a profile change or delete, the secret's mode set
  below `lease`, a rotation, rollback or revoke of the secret, and revocation of
  the credential; each end is audited as `release.lease_ended` with its cause.
- *Bounded and recorded.* At most `ZTAB_RELEASE_MAX_PENDING` pending releases
  per credential, a daily bucket per grant, the credential's inbound bucket, and
  `ZTAB_KILL_SWITCH=agent-writes` or `all` refuse requests and collects. Every
  release is a `secret_releases` row and a sequence of `release.*` audit events
  in the tamper-evident chain (§7).
- *The device CLI does not widen exposure by mistake* (SR-49). It starts the
  child with no shell, removes `ZTAB_TOKEN`, `ZTAB_TOKEN_FILE` and
  `ZTAB_OWNER_TOKEN_FILE` from its environment, removes the private file and its
  directory when the child ends or the CLI is interrupted, refuses a plain
  `http:` server that is not loopback (`insecure_server`), and never writes a
  value to its own stdout for a child target; its `--json` envelope goes to
  stderr.
- *Doctor.* `ztab doctor` warns when the server switch is on
  (`release.enabled`), per grant in `lease` mode (`release.lease`, names only),
  per `arg` profile (`release.argv`), per `stdout` profile (`release.stdout`),
  and when approved releases past their collect window were not swept
  (`release.overdue`).
- *Restores can bring back a grant.* `pnpm run restore` lists the restored
  release profiles with their grants and leases, and warns that grants removed,
  leases ended and profiles deleted after the backup are live again.

**Attacker goals and mitigations.**

| Goal | Path | Mitigation |
|---|---|---|
| Read a non-releasable secret | any release route | release mode `off` refuses every new request and every collect (`release_disabled`); only these checks come first: at request the kill switch, the server switch, the grant check (an unknown and an ungranted profile name give the same error, so profile names stay hidden) and the `clientRef` replay (a replay returns the caller's own earlier release, never a value); at collect the kill switch and the server switch, the release status, the credential, the grant, the lease of a lease release, the profile and the secret's revocation; the HTTP path is unchanged (G19) |
| Read a releasable secret without an owner act | request releases in a loop; wait for the owner to approve by habit | approval per release by default; the approval screen names device, profile, secret and the free arguments the device claims; at most `ZTAB_RELEASE_MAX_PENDING` pending releases per credential; a lease only from an owner approval and only for a grant in `lease` mode |
| Get a value through another device's grant | present another credential | grants are per credential and profile; collect only by the credential that requested |
| Collect twice or late | replay `collect` | one collect per release, within `ZTAB_RELEASE_COLLECT_SECONDS` of the approval |
| Get a value after the owner changed the configuration | race a profile, grant or secret change against a pending or approved release | collect re-checks every condition; a profile change ends its leases and fails approved, uncollected releases |
| Make the owner approve something other than what was shown | change the release between render and approve | the approval carries `expectedReleaseHash` over the rendered binding; a mismatch is `approval_invalid` |
| Use the value outside the profile | call `collect` directly, read the child's environment, the temporary file or the pipe, replace the executable | **not mitigated**: the profile is enforced on the device only, against mistakes (residual 12) |
| Read the value in transit | a plain `http` server URL | the CLI refuses a non-loopback `http:` server for release commands (`insecure_server`) |
| Flood the owner's approvals or the ledger | many requests | per-credential pending cap (at most `ZTAB_RELEASE_MAX_PENDING` releases wait at one time; a cancel frees a place), per-grant daily bucket (it counts collects: once the day's collects of the grant reach `releasesPerDay`, requests and collects are refused), and the credential's inbound bucket, the only bound on requests that are never collected: a request-and-cancel loop adds a ledger row, two audit events and one owner notification per round |

**What the device can and cannot enforce.** The CLI on the device applies the
profile faithfully. That protects against mistakes, not against an agent that
wants the value: the agent runs the CLI, so it holds the device token the CLI
uses, and it runs under the same uid as the child.

| Control | Enforced by | Holds against a mistaken agent | Holds against an agent that wants the value |
|---|---|---|---|
| Server switch, release mode, grant, profile name | bridge | yes | yes |
| Owner approval or a lease the owner opened | bridge | yes | yes, until the collect |
| Pending cap, daily bucket, one collect per release, collect window | bridge | yes | yes |
| A record of every release with device credential and version | bridge | yes | yes |
| Re-check at collect after any configuration change | bridge | yes | yes |
| Executable path and digest | CLI | yes | no: the agent can collect without starting anything, or replace the file between check and start |
| Fixed arguments; free arguments only when admitted | CLI | yes | no |
| Value only in the target: not in the agent's own environment, shell history or argv, not on disk after the child ends | CLI | yes | no: a same-uid process can read the child's environment, the file while it exists, and the pipe |
| `ZTAB_TOKEN` and the token file variable removed from the child's environment | CLI | yes | no |
| Free arguments, host name, working directory in the ledger | CLI claim, bridge record | informative | no: untrusted text |
| Refusal of a plain `http` server | CLI | yes | no |

A grant therefore means "this device's agents may hold this secret, after an
owner act each time or within a lease". The profile names the purpose and keeps
an honest agent from spreading the value further than the command needs; it is
not a boundary. A device-side broker under a separate uid could narrow
residual 12 and is not built.

**Controls that stay.** §1 (agents never hold the owner token on a real
deployment), §1b, §2 (the web UI never receives a value), §7 (tamper-evident
audit chain), and every §12 control for every secret whose release mode is
`off`. A releasable secret used through `http.request` is still injected,
allowlisted and scrubbed exactly as in §12, which still protects against
accidental reflection; it no longer keeps the value from the granted devices'
agents.

**Where release is on.** The bridge ships with `ZTAB_RELEASE_ENABLED=false`.
The owner chose to switch it on for the test cluster instance only, where agents
are owner-equivalent anyway (§1, recorded exception), and to decide the back
office vault again after the Phase 12 audit (PRD v4 §12 answer 35).

**Residual risks** (numbered after §12's ten).

11. **A released value is held by every agent of the granted device.** The bridge cannot
    hide it from a process of the same uid, cannot stop it from being copied, sent to any host
    or kept after the command ends. Treat a releasable secret as a secret those agents hold,
    and mint it with the narrowest scope the provider offers.
12. **The command profile binds nothing on a hostile device.** An agent holding the device
    token can call the release routes itself and receive the value without starting the
    profile's command; it can also read the child's environment (on Linux,
    `/proc/<pid>/environ` of a same-uid process), the temporary file while it exists, or swap
    the executable between the CLI's check and the start. The profile is a declared purpose
    shown to the owner and checked by an honest CLI, not a boundary.
13. **A lease is a window of unattended releases.** During a lease every request of that
    grant is released without the owner, so a stolen device token or a hostile agent gets the
    value at once. Leases are off unless both the secret and the grant say `lease`, are bounded
    by `ZTAB_RELEASE_MAX_LEASE_SECONDS`, and end on any configuration change.
14. **Copies outlive revocation in the bridge.** Rotating or revoking a secret stops new
    releases; released copies stay valid until the token is revoked at the provider. The
    release ledger lists which devices received which version.
15. **The `arg` target is visible to every local user** of the device through the process
    list, not only to the same uid. It needs an owner acknowledgement per profile and makes
    doctor warn.
16. **Approval of untrusted claims.** Free arguments, host name and working directory are
    what the device says; the owner approves a release to a device credential, not a command.
17. **Owner-equivalent agents approve their own releases** wherever agents hold the owner
    token, which is the case on the test cluster (§1, recorded exception). There, approval
    separates nothing, as it already does for `http.request`.
18. **A request-and-cancel loop reaches the owner.** The daily bucket of a grant counts
    collects and a cancel frees a place under the pending cap, so a device that requests and
    cancels in a loop is bounded only by its credential's inbound bucket; each round adds a
    ledger row, two audit events and one `release.awaiting_approval` notification to the
    owner. No value leaves. Counting the day's requests against the grant is a follow-up
    (Phase 12 audit report, section 4.15).

## 14. Live approval (PRD v5)

**Scenario.** A client that waits for the owner learns the decision over a
server-sent event stream instead of polling alone. An agent credential opens
`GET /api/events`; the owner (session or owner token) opens
`GET /api/owner/events`. The server publishes a `project.status` or
`release.status` event after the transaction that changed the status
committed, the stream relays it, and the client then reads the item through
the GET routes it already may call (PRD v5 §3.65). The web panel follows the
owner stream and may raise a browser notification; `ztab call --note` fills the
project's untrusted note; `ztab secrets available` gives each secret's
`effectiveApproval`. The attacker is an agent holding its own credential, or a
page in the owner's browser, unless stated otherwise. The normative design is
PRD v5 (`tasks/prd-zero-trust-ai-bridge-v5.md` §3.62-§3.70).

**Assets.**

| # | Asset | Where it lives |
|---|---|---|
| A9 | Open event streams | in-process subscriptions of the event bus (`adapters/events/in-process.ts`) and their sockets |
| A10 | The event bus contents | ids, credential ids and statuses, held only in memory and never persisted |

**Controls.**

- *A stream says no more than a GET* (SR-51, G21). The event data schemas are
  strict and hold `projectId` or `releaseId`, `credentialId` and `status`; the
  stream control frames hold `scope`, `heartbeatSeconds`, `idleSeconds` and
  `reason`. Frames are written only through `encodeStreamEvent` after the
  schema parses them. A property-name test refuses any other field, and a
  planted-text test over the raw stream bytes looks for a note, a project name
  and a release claim.
- *Scoping.* An agent stream receives only events whose `credentialId` is its
  own (`statusEventVisibleTo`), and `release.status` only while
  `ZTAB_RELEASE_ENABLED=true`, as the agent release routes refuse otherwise.
  The owner stream receives every event. Tested with two credentials.
- *The same gate as every route.* The open runs the same authentication as
  `resolveActor` (`401 unauthorized`, `401 credential_expired`), the owner peer
  guard, the session and browser source checks (`SameSite=Strict` cookie, host,
  `sec-fetch-site` and origin, no CORS headers), the inbound bucket and the
  global request limit; then the capability (`event:subscribe` for agents,
  `event:watch` for the owner), the switch `ZTAB_EVENTS` (`404 not_found`,
  `events_disabled`), the kill switch `ZTAB_KILL_SWITCH=all` for agent streams
  (`403 forbidden`, `kill_switch`), and the caps.
- *Bounded* (SR-52). At most `ZTAB_EVENTS_MAX_PER_CREDENTIAL` open streams per
  agent credential or owner principal and `ZTAB_EVENTS_MAX_STREAMS` per process
  (`429 rate_limited`, `event_stream_cap`); a heartbeat every
  `ZTAB_EVENTS_HEARTBEAT_SECONDS`; an `idle` end after
  `ZTAB_EVENTS_IDLE_SECONDS` without a status frame; a reader that leaves more
  than 64 KiB unread is dropped without an `end` frame and frees its slot.
- *A stream ends when its principal ends* (SR-53). The open and every
  heartbeat read the session and never touch it, so reopening after an `idle`
  end does not move the session's idle expiry. Every heartbeat re-checks
  the principal without consuming a bucket and without touching the session:
  a revoked or expired credential, a rotated owner token, and a revoked or
  idle- or absolute-expired session end the stream with `revoked` within one
  heartbeat. Server shutdown ends every stream with `shutdown` before the
  listener closes; a change of the kill switch needs a restart, so that end is
  the kill switch's clean end.
- *Events only trigger reads.* The CLI and the panel act only on what the GET
  routes return; an event, forged or not, can only cause a read.
- *An agent cannot spend the owner bucket through the panel* (v2 SR-25a). The
  panel reads at once on the first event and then at most once per 10 s
  window, shares one project list read between the list and the waiting
  counter, reloads only the project detail, and caps the item reads of the
  notification and the pending release cards together at 8 a minute (a pending
  release card past the cap loads its details on the owner's click) and the
  credential list at one a minute, and again for a name it does not hold only
  out of the 8 item reads, so one panel spends about 30 owner requests
  a minute at most, whatever an agent publishes.
- *Nothing is written.* Opening, closing and every frame write no audit event,
  no ledger row and no table row; a failed publish never fails the request that
  changed the status, and a rolled-back transaction publishes nothing.
- *The agent's words stay untrusted* (SR-54). `ztab call --note` fills the
  existing project note (at most 2000 characters), which the panel shows under
  "Untrusted Project Note" and the CLI under `UNTRUSTED AGENT TEXT`. The browser
  notification is opt-in per browser (`ztab.notify=on` in `localStorage` plus
  the browser's permission), fires only while the tab is hidden, and is built
  only from trusted fields: the credential name, the profile name, counts and
  the kind of item. A planted-text test over every notification looks for a
  project name, a note and a claim.
- *Discovery and submit share one function* (SR-55, G22).
  `effectiveApproval` in `GET /api/registry/secrets` is
  `decideSecretCall(credential, approvalPolicy)`, the function propose and
  submit call for every secrets-custody operation; a table test runs a real
  submit for every combination and compares.

**Attacker goals and mitigations.**

| Goal | Path | Mitigation |
|---|---|---|
| Learn about another credential's projects or releases | open `GET /api/events` | an agent stream carries only events whose `credentialId` is the caller's (`statusEventVisibleTo`); test with two credentials |
| Read operation inputs, notes, results, claims or values | read event payloads | the payload schemas are strict and hold ids, `credentialId` and `status` only; a property-name test refuses any other field; a planted-text test over the raw bytes |
| Learn release statuses while releases are off | agent stream with `ZTAB_RELEASE_ENABLED=false` | agents get `release.status` only while the release switch is on, as the agent release routes refuse otherwise |
| Exhaust sockets or memory | open many streams, read none | per-credential and server caps (`429`), a write buffer bound that drops a slow reader, the idle limit, the global request limit and the credential's inbound bucket at open |
| Keep listening after revocation | hold the stream | the principal is re-checked at every heartbeat and the stream ends with `revoked` |
| Keep an owner session alive | hold or reopen the owner stream | the open and the re-check read the session and never touch it; idle and absolute session expiry end the stream (`revoked`); a hidden panel reads only for a notification |
| Read the owner stream cross-site | a page in the owner's browser fetches `/api/owner/events` with the cookie | the same checks as every owner route: `SameSite=Strict` cookie, host, `sec-fetch-site` and origin checks, no CORS headers, the owner peer guard |
| Make the panel or a notification speak for the product | text in a note, a project name or a release claim | the notification is built only from trusted fields; the note stays in the untrusted lane; planted-text test over every notification |
| Spoof a decision to a waiting agent | forge or alter a frame | a client acts only on what the GET routes return; an event only triggers a read |
| Fill the audit chain or the database | open and close streams in a loop | a stream writes nothing; the inbound bucket bounds the opens |

**Controls that stay.** §2 (the browser as a confused deputy), §3 (prompt
injection: the note is untrusted), §10 (webhooks, unchanged and still the
out-of-band announcement), §12 and §13. Polling stays correct with the stream
on or off, and every existing route answers as before.

**Residual risks** (numbered after §13's eighteen).

19. **Several replicas.** The in-process adapter reaches only the streams of
    the process that changed the status. With more than one server replica,
    set `ZTAB_EVENTS=false` (polling stays correct) until a Postgres
    `LISTEN/NOTIFY` adapter exists; with events on, a waiting client on another
    replica learns the decision only at its next read, at the latest after the
    idle limit.
20. **Panel reads keep a session warm.** A visible panel reads every 15 s
    while polling and once after each stream reopen, so a visible tab keeps its
    session until the absolute limit (`ZTAB_SESSION_ABSOLUTE_HOURS`). A hidden
    tab reads nothing on its own: `ready` and status events only mark it stale,
    and it reads once when it becomes visible. Only with notifications on does a
    hidden panel read, for the notification of a submitted project or a pending
    release, which refreshes the idle timer while agents ask; the absolute limit
    still ends it.
21. **Timing.** An agent learns the moment the owner decided its own request,
    as polling already shows at a coarser step.
22. **Notification text on the lock screen.** A notification shows credential
    and profile names and counts on the owner's device; it is opt-in per
    browser.

## 15. Production deployment

### What production protects

This section describes the A1 separated-broker deployment model, not an attestation of any running installation. Its adversary includes agent accounts, conversations with an agent shell, agent CI, and agent-written code later promoted by an operator. The two custody classes are different:

- **ZTAB never holds** provider tokens, off-node S3/restic credentials, the
  signing key, write access to the promotion repository, the cluster admin
  kubeconfig or the k3s server token. The broker, backup jobs and owner seat have
  different authority. An agent token on a host is deliberately readable by
  agents there and limited by the host's grants, not by the conversation (X2/X3).
- **ZTAB necessarily holds** its master key, owner-token verifier and PGlite
  data. No production database service or database password exists. Write access
  to its authority rows is owner-equivalent (§5). A malicious promoted ZTAB build
  can read runtime custody and act as ZTAB; it can invoke the broker's **whole
  catalogue**, not merely a particular agent grant. It still has no provider token
  by construction. A bad broker image, a provider response the projection doesn't
  strip, compromised provider endpoint ownership, or node root can defeat provider
  custody. The owner must read the broker source/diff and verify the candidate
  image equals the reviewed source before promotion.

Trusted dependencies include the owner, the protected administration OS and password manager, source hosting and builders, certificate authorities, private networking and hosting infrastructure. Start from an independently verified image and pinned build; do not treat an unverified datastore restore as a clean control plane. Compromised platforms and direct root access are outside the guarantees; a shared kernel makes container escape a relevant residual (X8).

### Owner and reconciler authority

- The product repo and agent CI cannot deploy themselves. Only the owner's
  private promotion repository is watched, not product `main`; the owner signs
  on the last Flux-applied revision and verifies the intervening signatures and
  the accepted owner-built digests. Owner-only repository write access is a
  prerequisite, not replaced by signature verification. Other apps while broker
  credentials are present are owner-promoted by digest, in restricted namespaces
  without rights to `ztab*`; `tag:ztab`, reserved name and PriorityClass are not
  theirs to use.
- The owner applies the restricted PSA namespaces `ztab`, `ztab-broker`,
  `ztab-egress`, `ztab-gitops`, `ztab-drill`, RBAC, Git source and initially
  suspended Kustomization, the deny/fail admission and scale guards, ingress,
  filtering DNS/proxy and NetworkPolicies. The owner alone provisions Secrets.
  Flux is configured with namespace/remote-source restrictions and uses
  `ztab-reconciler`, not admin. It applies only the named workload/service,
  ConfigMap and claim templates; drill objects are applied by the owner as the
  reconciler. The two production claims are not prunable and only the owner admin
  deletes them in E43a. A successful source apply is not Pod health or proof that
  an earlier partial apply left no foreign object.
- Admission binds the owner image map to exact workload/container slots and
  constrains execution (commands, args, environment, volumes and security
  contexts; no exec probes, lifecycle, ephemeral containers or mounted service
  account token). Only the server and its migration can read `ztab-server-env`;
  backup can read archived data read-only and its own backup Secret; only the
  broker container mounts `ztab-broker-tokens`. Fetch and restore use different
  Pods and Secrets: fetch only receives S3/restic access; restore only receives
  its master key. A different Pod can't become an allowed Secret reader by
  adding a volume or a second container. Deployment/ReplicaSet scale is capped
  separately, including the scale subresource; ephemeral containers are denied on
  their subresource.
- The narrowed agent Kubernetes identity cannot read production namespace objects,
  raw logs or events, Secret objects, exec/attach/port-forward, bearer-minting,
  proxy, impersonation or RBAC escalation; it has no write right. The owner
  accepts individually checked effective Secret readers (including indirect readers)
  before adding any real value. Agents see only the public health allow-list,
  not raw production status objects or credentials.
- A protected owner seat holds production sign-ins, provider consoles, recovery routes and signing authority outside all agent OS principals. Output to agents is filtered and one-way. Maintain an exact administration-route inventory with explicit accounts and independently authenticated host-key pins; missing pins fail closed. Review the [release integrity requirements](ops/release-review.md) before installing or promoting code.

### Network and broker

The Tailscale operator Ingress on `tag:ztab:443` exposes only `agent`; the
`owner` listener is Pod loopback, accessed by owner exec. A public ingress or sidecar owner route is outside this model. ZTAB can reach the broker and filtering
DNS only; the broker can reach the provider port of the CONNECT proxy and
filtering DNS only; backup and fetch can reach the backup port of that proxy
and filtering DNS only. The restore server has no allowed ingress or egress;
owner exec is not a network route. The proxy allows exact owner-approved
hostnames per port (provider versus the configured backup endpoint), TCP 443 and
public IP ranges only; filtering DNS forwards only exact known names. Kubernetes
policy does not restrict Pod-to-own-node traffic: F1/F2 measure the node ports
and the shared ingress from workload Pods, and a reachable marker requires a
host rule and retest before real values. An allowed provider endpoint remains a
channel (X5); a hostname policy is not a bucket policy.

The independent broker has no DB, master key or npm dependency. It starts with
an empty signed catalogue and accepts only named operation/resource/parameter
tuples; paths, verbs and credentials are never caller supplied. Per-attribute
projection (including nested content), credential-shaped field and token-URL
filtering, and size limits constrain responses. ZTAB approves and audits a
`broker.call`; the broker authenticates ZTAB and independently checks the tuple.

`POST /call` requires `Authorization: Bearer <caller token>`, a dedicated random
value of 32 to 512 printable ASCII characters. The broker compares SHA-256
digests of the presented and expected values with `timingSafeEqual` before it
reads the request body, and answers a missing or wrong bearer with `401` and a
closed connection. `GET /health` stays unauthenticated and reveals only the
validated commit. The broker refuses to start without a readable
`BROKER_CALLER_TOKEN_FILE`, with a malformed value, or with a value equal to the
provider token. The server refuses an environment that sets `ZTAB_BROKER_URL`
without `ZTAB_BROKER_TOKEN_FILE`, and refuses to boot when that file is missing,
not a regular file, readable by group or others, or malformed. The custody split
holds: the owner provisions the caller token in the dedicated
`ztab-broker-caller` Secret (key `caller-token`), apart from `ztab-server-env`
and the provider token. An init container copies it into a memory-backed
`emptyDir` at `/run/ztab-broker/caller-token` with mode `0600`, and the broker's
`BROKER_CALLER_TOKEN_FILE` holds the same value
([prod-1 deployment](ops/prod-1-deployment.md)). The server never receives the
provider token, and the caller token only grants what ZTAB can already ask the
broker for (X7). Network policy still limits who can reach the broker; the
bearer stops a peer that gets past it. Rotate the caller token by updating
`ztab-broker-caller` and the broker's copy, then restarting the broker and then
the server. The first read tuple's projection excludes `attributes`.
Only load a provider token when the registrar, DNS operator and machine that
both ends TLS and runs the app are the owner's alone. A separate reviewed
promotion and acceptance is required for any additional or write operation.

### Agent listener route inventory

This is the closed inventory of explicit contract handlers mounted by `buildApp`
on `agent` (D152), not a promise that each route succeeds. Missing auth, a feature
switch such as `ZTAB_RELEASE_ENABLED=false`, or a missing CLI bundle can still
reject on a mounted route. Hono also handles `HEAD` through the corresponding
`GET` handler, without a response body; middleware and not-found fallbacks are
not endpoints. No owner-only route or owner authentication is available here.
Every other contract method/path gets `404 not_found` / `No route on this listener`
when it reaches routing. The app test compares registered handlers with this
inventory and makes actual requests; F1-C8 repeats the check through the Ingress.

| Method | Path |
|---|---|
| `GET` | `/api/websocket` |
| `GET` | `/api/health` |
| `GET` | `/api/health/live` |
| `GET` | `/api/health/ready` |
| `GET` | `/api/registry/operations` |
| `POST` | `/api/read` |
| `GET` | `/api/projects` |
| `POST` | `/api/projects` |
| `GET` | `/api/projects/:id` |
| `POST` | `/api/projects/:id/operations` |
| `POST` | `/api/projects/:id/submit` |
| `POST` | `/api/projects/:id/cancel` |
| `GET` | `/api/operations/:id` |
| `GET` | `/api/registry/secrets` |
| `GET` | `/api/releases` |
| `GET` | `/api/releases/:id` |
| `POST` | `/api/releases/:id/cancel` |
| `GET` | `/api/registry/releases` |
| `POST` | `/api/releases` |
| `POST` | `/api/releases/:id/collect` |
| `POST` | `/api/releases/:id/report` |
| `GET` | `/api/cli/bundle` |
| `GET` | `/api/cli/manifest` |
| `GET` | `/api/events` |

### Production residuals and stronger alternatives

These risks require deployment-specific review; this list is not an operator acceptance record.

| ID | Residual and boundary | Stronger alternative |
|---|---|---|
| X1 | A promoted broker release can leak a provider token. Hermetic image/source checks, full broker diff review and provider scopes bound the risk; an accepted image is not inherently safe. | Independent second approval for every broker release. |
| X2 | A copied Home Assistant bearer works from any host reaching the agent listener until revoked. Named operations and approval limit the grant, not possession. | Require device-bound credentials before enabling the integration. |
| X3 | Conversations on a single host share the OS authority and its credential. | Isolated OS principals for separate trust domains. |
| X4 | An administrator of the owner seat can tamper with programs or observe an unlocked password manager. User separation, publisher/file checks and locking cannot detect every administrator action. | A separately administered dedicated device and verified clean installation. |
| X5 | An allowed provider endpoint is a channel; closed operations and provider scopes bound what it can carry. | Exclude write-capable destinations where the use case permits. |
| X6 | Not applicable with PGlite: there is no remote database connection credential. Moving to a database service introduces a separately reviewed custody boundary. | Review database isolation and credential custody before changing drivers. |
| X7 | A promoted ZTAB release can disclose the master key and database, including in responses. It cannot read provider tokens; broker authority is bounded by its catalogue. Isolate and rotate after a suspect release; rotation cannot protect a stolen historic copy. | Independent review of every ZTAB release. |
| X8 | Workloads sharing the broker kernel can bypass admission and Secret separation through root escape. Review all effective direct and indirect readers, writers, exec and impersonation rights, including system controllers. A stored admin bearer makes every reader of its Secret admin-equivalent. | Sandbox runtime, dedicated broker node or dedicated cluster; separately review short-lived admin custody. |
| X9 | Trust on first use cannot authenticate a first administration connection. A later mismatch must stop; it is not permission to accept a new key. | Require a fingerprint from an independent authenticated console before connecting. |
| X10 | Other applications' credentials on a shared host remain outside ZTAB's custody controls and can expose shared administration authority. | Isolate applications and rotate potentially exposed values at their issuers. |
| X11 | A point-in-time inspection cannot attest historical root or administrator changes to a host. | Rebuild from a verified clean image before accepting custody. |
| X12 | A one-time Home Assistant host read does not attest earlier state. An attacker controlling the issuer does not need its new broker token. Unexplained access blocks loading a value. | Restore the issuer from a verified source before issuing a new token. |
| X13 | PGlite runtime has DDL authority and a single Recreate replica incurs rollout downtime. Recovery loss depends on the last verified off-node backup; failed shipping removes any promised loss bound until repaired. | Independently operated PostgreSQL, or verified backup freshness and isolated recovery drills. |
| X14 | Reviewed scripts still run with owner authority, sometimes node root. Hashes bind exact inputs, not review correctness or independence. A suspect script requires clean rebuild and replacement of values exposed since. Read promotion entry points and pin every helper. | Independently inspect every privileged script and its transitive inputs. |
| X15 | Filtered reader lists, object diffs and network evidence can omit a line the operator never inspects. Fixed inventories and retained evidence permit later full inspection. | Read the complete relevant evidence, not just agent-selected highlights. |
| X16 | Another app can exhaust shared disk despite quotas; local-path PVC size is not enforced. Eviction or stopped PGlite writes remain possible despite resource constraints, Guaranteed Pods and PriorityClass. Off-node recovery is still required. | Dedicated filesystem or cluster for custody workloads. |
| X17 | Legacy provider tokens and administration credentials remain usable until explicitly revoked at their issuers. A new deployment or local key rotation does not revoke them. | Independently verify issuer revocation and closure of old access routes. |

## 16. Untrusted control plane (PRD v7)

**Design target, not a statement about A1 or the existing test cluster.** For a new v7 origin assume the operator controls the server process, TLS termination, storage, backups, web assets, account recovery and cluster root **at the same time**. Unlike §15, no broker next to the server handles upstream credentials. Trust only independently installed customer software, enrolled device keys, local clocks/state and the intended upstream. The [v7 protocol, migration and cutover gate](../tasks/prd-zero-trust-ai-bridge-v7.md) define the conditions for the claim. In this section a compromised *cloud* kernel is in scope; compromise of the *executor* kernel defeats custody. A1 sections above continue to apply to A1.

| Attacker / failure | What it gets | What stops it, and what remains |
|---|---|---|
| Database reader, backup reader, staging cluster admin or active relay operator | Opaque ciphertext, identities/relationships, sizes, frequency, coarse outcomes; can delete, delay or replace messages | No guarded-value key in the plane. Verify sender and recipient certificates, signed contextual envelope and tenant/version AAD on customer hardware. Backups and replicas give no extra decryptor. Not anonymous or denial-of-service resistant. |
| Operator changes a grant, host, injection slot, header, provider account, reply address or quota | Can propose bytes or replay a previously valid proposal | Signed agent intent, owner-signed constraints, local profile and enrolled recipients must agree. Executor checks actual normalized destination, TLS peer, address, provider containment and projection before sending. No redirect, arbitrary tunnel or dynamically downloaded handler. An already authorized upstream still sees the token. |
| Operator invents an approval, edits a batch or supplies an older snapshot | Can falsify the panel, suppress revocation or deliver duplicates | Native owner signs exact effects/nonce/version/expiry; local journal consumes once; high-water epoch/digest, clock and short leases reject stale states. A withheld *new* revocation is not observable immediately: previous authority expires within its signed lease, or owner stops the executor/revokes upstream directly. |
| Operator swaps owner root/executor/agent key on first use, recovery or update | Controls all directory and login responses | Compare independent fingerprints, certify purpose and recipient, prove possession, pin root and anti-rollback checkpoint outside the plane. No TOFU, emailed replacement root, cloud bundle update or server-held recovery key. Only one active executor per pool; fence before replacement. |
| Malicious web panel including same-origin JavaScript | Can mislabel queues, display a fake unlock prompt or refuse to show work | No legitimate browser secret entry, PRF-derived vault key, approving credential or raw-sign IPC. Independent signer decodes and displays verified effect. User who gives a secret to a counterfeit prompt or installs its binary falls outside this guarantee. |
| Compromised agent/conversation or stolen cloud bearer | Can exercise valid constrained operation rights if it controls the enrolled signer; sees only projected result | Device proof and signed intent independently verified at executor. No vault wraps, release or decrypted provider replies for agents. A shared signer/OS account cannot tell conversations apart; use isolated principals. File-backed keys can be copied and do not meet hardware-required real-data policy. |
| Executor root or malicious owner-installed executor build | Can read assigned tokens when decrypted, provider responses and local policy state; may act on upstream account | Outside confidentiality boundary. Limit pool assignment/upstream scopes, separate host/admin, pin builds, no dumps/telemetry. Isolate then reissue at provider; a new wrapping key alone does not revoke stolen values. |
| Stolen authorized review/signing device or recovery kit | Device can exercise delegated authority; kit plus ciphertext can recover values; root can change enrolled trust | Distinct key purposes and hardware use limit export, not misuse of an unlocked signer. Fence/revoke device; if root suspect, new independently pinned trust genesis and provider token rotation. No operator reset when customer loses every copy. |
| Compromised provider, unsafe output field, or broad account scope | Intended provider sees its own token. An overly broad projection or unchecked resource reference can expose business data | Local operation-specific containment, response allowlists, origin restrictions and scrubber; trial returns only typed numeric/status fields. No universal defense against a colluding provider encoding data in valid outputs. |
| Fork, crash, stale restore or network partition | Cloud may omit receipts; provider may have completed a call even without ACK | Signed chained receipts with independent checkpoints; durable local reservations, bounded leases, owner-fenced restore and fresh epoch. Unknown writes stay uncertain; no automatic retry/fallback to A1. No proof of availability or global ledger completeness from a cloud-only log. |

**Local supply chain and provider identity.** The same-server bundle and digest used by the A1 installer do not authenticate code independently of the relay; the wrapper executes as its installing user. Isolate that principal from all v7 files, updates, keychain and signer IPC. Use separate names and profiles; if A1 has admin rights, require a different machine or independently administered VM beyond its control. Test a legacy update plus denied v7 modification, key read and signing. The relay operator must neither administer the provider nor authenticate a substitute as that provider: validate TLS for a pinned approved name in an independently controlled domain; for a private name under operator DNS, also pin peer identity locally and rotate it independently. Pinning the genuine endpoint cannot hide its token from its administrator.

**Authorization over time.** Bound the signed pending intent independently of the one-shot challenge issued on opening trusted review; reevaluate intent, effect and policy at that point. A delayed hint is not renewed authority. Display last confirmed status, timestamp and unknown current reachability separately. Manual lease renewal is supervised; an unattended renewal design must bound stale authority even through withheld revocation. Authenticated storage quotas and scoped enqueue/poll/ACK protect an honest relay from unbounded retention; deduplicate, expire without the executor and bound inbox and instance counts/bytes. A malicious relay can ignore these checks, but cannot replace local signature, quota, replay and policy checks.

**Later provider-specific gates (not Z1–Z6).** Google preview metadata I/O requires its own field-, ID-, destination- and budget-limited grant. Keep raw metadata local; sign the effect and relevant state, recheck, and disable relation-sensitive operations absent a provider precondition covering that relation through execution. Grant and approval pin the owner-signed OAuth connection generation, not a mutable refresh token. Select the current valid revision before use. One delegated writer serializes exchanges and signs an encrypted, prior-digest-linked successor by CAS if the provider rotates refresh material; access-token-only refresh is a local cache change. A stale/foreign head or uncertain post-exchange crash cannot authorize retries with old material: use independent checkpoint evidence or require re-consent. Start with `drive.file` and selected IDs; the external Testing seven-day refresh-token lifetime and verification/assessment for actual production scopes and data route are separate release gates ([PRD §3.125](../tasks/prd-zero-trust-ai-bridge-v7.md#3125-feature-mapping-what-moves-what-stops)). For HA, only executor sees the upstream handshake; admit commands and projected ordered events on an authenticated sealed CLI–executor session, never as plaintext SSE. Deduplicate and close on gaps, overflow or lost authority. Legacy A1 only until send and subscribe/event/unsubscribe pass on a fixture.

**Release evidence:** inventory every reachable route, worker, command, UI asset, callback, initializer, image and backup path; prove the new plane does not contain legacy value ingestion/egress or serve trusted client code. Run `smoke:v7` against the dedicated image and single-replica PGlite PVC configuration, not the A1 smoke/deployer. Use a fake TLS provider, private key and observation channel outside relay administration; M105 proves the intended provider receives the sentinel and a mismatched peer receives no token-bearing request. Include negative recipient/policy/approval tests and a restored snapshot. The Z6 procedure checks host collision, inventories both origins before and after deployment and repeats synthetic A1/HA behavior checks; the procedure is not a cluster run record. Z3 is the earliest clean-v7 custody cut, Z5 the first scoped provider call, Z6 a fake trial kit. No retroactive guarantee for old values or archives.

## Out of scope

- A malicious Google. The bridge trusts the provider API's responses. A hostile
  third-party host in a secret's allowlist is covered by §12 residual 3.
- A compromised host kernel or a physically present attacker.
- Host-level CPU, memory and disk exhaustion by a co-located process. The bridge
  does apply a shared DB-backed global sliding limiter, a separate owner
  request bucket, and failed-auth buckets. Unknown forged agent ids can exhaust
  the peer failed-auth bucket without locking out known valid credentials; a
  process that knows a credential id can still throttle that credential's
  failed-auth bucket.
- Multi-tenant use. One bridge serves one owner; that owner's Google accounts
  are separate connections (§11).
- Dev-only dependency advisories are accepted when production audit is clean;
  `pnpm run check` fails on production advisories at high severity or above.
  `tsx`, which runs the service and the owner CLI, is a production dependency so
  that the production audit covers it.

## Home Assistant WebSocket delta

| Attacker action | Boundary and residual risk |
| --- | --- |
| An upstream echoes the injected token in JSON or handshake text | The egress adapter reuses the HTTP scrubber for each text message before returning it; binary data and upstream close reasons never enter the client stream. As with HTTP, a malicious upstream can encode its own token in novel ways, so treat an allowed upstream as a trusted secret recipient. |
| A client sends `auth` to obtain or replace the injected token | The adapter performs upstream auth, discards the initial client auth value, and closes on any subsequent auth including an array element. It rejects `auth/long_lived_access_token` and `auth/sign_path` before grant filtering: a new credential or signature would not be covered by scrubbing. |
| A live session outlasts credential revocation or a switch-off | The bridge rechecks credential, expiry, secret binding, the selected token version and switches every second, and enforces idle and absolute deadlines. A frame already in flight cannot be recalled. |
| A permitted hostname becomes an SSRF pivot | Origin and exact path are bound to the secret; all DNS answers must pass the existing HTTP policy, and the transport pins an approved answer while preserving TLS hostname verification. Redirects are off. |
| A client or upstream floods frames or fragments | Payload size, fragments, buffered writes, handshakes and concurrent sessions have caps. Compression is disabled. A peer can still spend its share of CPU and bandwidth before a cap is reached. |
| A local process connects to an agent's ephemeral proxy | The listener binds only to loopback, requires the private random path and accepts one client at a time. Browser origins default to denied, with an explicit option for one exact origin. A process that steals the private URL may use it; treat the URL as a local credential. |
| A copied agent bearer is used to request an upgrade or to redeem an approval | In the default `device-proof` mode, the route fails closed until the shared verifier is wired; the proof binds the canonical route, destination and approval reference before project creation or redemption. With the `bearer` opt-in used on test-1, a copied valid bearer can act within that credential’s grants and approvals, just as on the HTTP agent routes. |
