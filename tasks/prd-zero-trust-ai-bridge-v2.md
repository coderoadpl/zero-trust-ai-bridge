# PRD v2: zero-trust-ai-bridge after the PoC

Status: draft for implementation. Addendum to [`tasks/prd-zero-trust-ai-bridge.md`](prd-zero-trust-ai-bridge.md)
(cited below as *v1 §n*), whose 35 stories (US-001..US-035, phases 0-4) are implemented and
merged. Binary name: `ztab`. Research basis: [`docs/research/prior-art.md`](../docs/research/prior-art.md)
(*PA §n*). Security basis: [`docs/threat-model.md`](../docs/threat-model.md),
[`docs/security-audit-2026-09-24.md`](../docs/security-audit-2026-09-24.md) (*Audit A-n*),
[`docs/audits/phase1-audit.md`](../docs/audits/phase1-audit.md) §9.

---

## 0. How to read this addendum

v1 stays normative for everything this document does not change. Section numbers continue
v1's: architecture sections start at §3.16, requirements at FR-46 and SR-23, stories at
US-036, metrics at M11. Where this addendum and v1 disagree, **this addendum wins only where
the table below says so**; any other disagreement is a defect in this document.

Where v1's text and the merged code diverged, this addendum follows the code (file names,
env names, routes, CLI commands and error codes as they exist on `main` at `b95427d`).

| v1 text | Status in v2 | Replaced by |
|---|---|---|
| §7 Non-Goal "Owner authentication" | **removed** | §3.16, FR-46..FR-53, SR-23..SR-27, Phase 5 |
| §7 Non-Goal "Drive … in the PoC" | **removed** for Drive only (Calendar, Contacts, Sheets cell editing stay out, §8) | §3.17..§3.21, FR-54..FR-66, Phase 6 |
| §3.12 "owner routes carry no authentication"; "the owner surface is the absence of a bearer plus a loopback peer" | **superseded** | §3.16: owner = valid owner token or owner session, *and* the peer guard |
| §3.12 "A request carrying a bearer is always an agent" | **narrowed** | "A request carrying an *agent* bearer (`ztab_…`) is always an agent" (§3.16) |
| FR-38 second clause, FR-39 | **superseded / kept as defense in depth** | FR-46, FR-47 |
| SR-21 (trust boundary = host) | **superseded** | SR-23 (§7 restates the remaining residual: any process that can read the bridge's data directory or the owner token file) |
| §3.6 "reduced to four kinds"; review-log item 8 "vocabulary fixed at four kinds" | **superseded** | a fifth, provider-resolved kind `within` (§3.19) |
| §3.10 / §3.5 "a `reversible: false` entry must have … neither handler" | **relaxed** | an irreversible entry may declare `captureState` as a staleness anchor only; `undo` stays forbidden (§3.20, FR-64) |
| FR-35 "exactly the eleven Gmail operations" | **superseded** | FR-56: eleven Gmail + ten Drive operations, plus `drive.files.replaceDocContent` when enabled |
| v1 §3.5 `OperationHandlers.execute(ctx, input)` | **extended** | `execute(ctx, input, pre)` receives the captured pre-state (§3.27 E8) |
| G4 "zero files in ledger, approval, constraint or undo subsystems" | **kept with an explicit, enumerated exception list** | §3.27 |
| §10 Open Questions 8, 9 | **answered** | US-060, US-062 |
| §10 Open Question 2 | **no longer blocking** (still relevant to OQ 12) | §3.18 |

---

## 1. Overview

The PoC proved the model on Gmail: a mediator holds the broad grant, agents hold narrow
bridge credentials, every call is a ledger record, batches are approved as a whole, writes
capture pre-state and undo restores it by explicit set. Two gaps remain before the owner can
point real agents at a real account and walk away:

1. **The approval gate is only as strong as OS process isolation.** Owner identity is "no
   bearer from an allowed peer" (*Audit A-1*, high, pending owner acceptance). A co-located
   agent that omits its bearer can mint an `auto` credential with `allowHighRiskAuto`, trash
   mail with no approval row and rotate the master key. Phase 5 replaces that rule with a
   real owner credential. That closes A-1 for agents that can read neither the bridge's data
   directory nor the owner token file; an agent running as the owner's login uid on the
   machine that holds the token file stays owner-equivalent, and v2 says so (SR-23).
2. **The owner's original problem had two halves, and only the Gmail half is built.** The
   Drive half: agents should create new documents and save new versions of existing
   documents without receiving full Drive write access, ideally scoped to chosen folders.
   Google cannot express that (*PA §3(iv)*: `drive.file` is per-resource and not recursive,
   and creation inside a pre-existing folder fails under it). Phase 6 adds a Drive provider
   that holds the broad `drive` scope and narrows it inside the bridge, with a folder-subtree
   constraint the v1 vocabulary could not express.

Phase 7 makes the bridge operable unattended (preflight, service install, backup/restore,
shared limiter, Postgres lane, notifications, agent guide, multi-account proof). Phase 8 is a
second whole-system audit.

---

## 2. Goals

v1 G1-G7 remain in force and keep their owning tests. Added:

- **G8 — No owner capability without an owner credential.** 100% of owner-capability routes
  refuse a request that carries neither a valid owner token nor a valid owner session,
  regardless of peer. Measured by: a route × principal matrix test (no auth, agent bearer,
  revoked owner token, expired session, revoked session, disallowed peer, valid token, valid
  session) over every route whose capability admits `owner`; and smoke assertions, sent as
  raw HTTP from `scripts/smoke.ts` (no CLI-local short-circuit), that a loopback
  `POST /api/credentials` and `POST /api/projects/:id/approve` without `Authorization`
  return 401 `owner_auth_required`.
- **G9 — Drive writes stay inside the granted subtree at the final pre-call containment
  check.** Zero executed Drive writes whose target or destination lay outside the
  credential's `within` roots at the execution-time containment check that immediately
  precedes the Google call. Drive v3 has no conditional write, so the check-to-call window
  is a stated residual (SR-29), not a claim of this goal. Measured by: a property test over
  generated fake Drive trees that moves files and ancestor folders between approval and
  execution, an issuance test that a containment-required grant without `within` is refused,
  plus a ledger invariant in smoke.
- **G10 — Exact undo for Drive metadata and binary content.** Rename, move, trash and
  untrash restore the captured `name`/`parents`/`trashed` exactly; binary content undo
  restores byte-identical content (same `md5Checksum`). Measured by: property tests against
  the Drive fake (200 generated sequences each).
- **G11 — Honest reversibility.** No descriptor declares `reversible: true` with a lossy
  compensation. Measured by: a registry test asserting that `drive.files.replaceDocContent`
  is `reversible: false`, `riskClass: 'irreversible'`, approval-only, and that issuing it to
  an `auto` credential returns `not_reversible`. The test runs with `ZTAB_DRIVE_ADAPTER=fake`,
  where the descriptor is always registered.
- **G12 — Operable unattended.** `ztab doctor` is green on a configured host; a backup taken
  from a live server restores and verifies against the anchor; the service installer is
  idempotent. Measured by: US-054, US-056, US-057 and US-055 tests.
- **G4 (restated)** — adding Drive changes no approval-binding logic (`validateApproval`,
  `approveProject`), no undo logic (`core/server/usecases/undo.ts`), no state machine and no
  `PreviewBlock` kind, and touches the ledger, executor and constraint subsystems only in the
  enumerated places of §3.27. Measured by: the story log of US-053 listing every touched file outside
  `core/domain/operations/drive/` and `adapters/google/operations/drive/`, checked against
  §3.27.

---

## 3. Architecture additions (normative)

### 3.16 Owner authentication

**Principals after Phase 5.**

| Request carries | Resolved actor | Additional conditions |
|---|---|---|
| `Authorization: Bearer ztab_<uuid>_<secret>` | agent | unchanged (v1 §3.12, US-013); an owner cookie on the same request is ignored |
| `Authorization: Bearer ztabo_<uuid>_<secret>` | owner (`via: 'token'`) | token active; peer guard passes |
| any other `Authorization` value (malformed, unknown scheme, unparseable bearer) | none: `unauthorized` | the cookie is **ignored** whenever an `Authorization` header is present, so a malformed header never falls through to a session |
| cookie `ztab_session` / `__Host-ztab_session`, no `Authorization` header | owner (`via: 'session'`) | session active (idle + absolute); peer guard passes; cookie CSRF rule below; under an `https://` `ZTAB_PUBLIC_ORIGIN` only `__Host-ztab_session` is honoured, and a plain `ztab_session` is ignored and cleared |
| nothing | **anonymous** | owner routes → `unauthorized` (`details.reason: 'owner_auth_required'` or `'owner_not_initialised'`) |

There is **no configuration that restores "no bearer from loopback = owner"**, including in
tests. The peer guard (`ZTAB_OWNER_ALLOW_REMOTE`, `ZTAB_OWNER_PEER_ALLOWLIST`, socket-derived,
never header-derived) stays as defense in depth: an owner token presented from a disallowed
peer is still `forbidden` with `reason: 'owner_peer_denied'`.

**Owner token.** Format `ztabo_<ownerTokenId>_<43-char base64url secret>` (256-bit secret).
The prefix differs from agent tokens (`ztab_`) so the two can never parse as each other; the
agent token regex in `apps/server/src/app.ts` already rejects `ztabo_`. Server-side storage
is `sha256Hex(secret)`, compared in constant time. This deliberately differs from agent
credentials (scrypt): a 256-bit random secret gains nothing from a slow hash, and a cheap
verification is what makes the owner un-lockable (next paragraph). At most one owner token
is active at a time (partial unique index on `owner_tokens` where `revoked_at is null`).

**Failed-auth throttling cannot lock the owner out.** `peekFailedAuthentication` in
`apps/server/src/app.ts` checks the per-peer bucket before any verification, and a
co-located agent shares the loopback peer, so reusing the agent buckets would let an agent
flood bad tokens and make every owner request (approve, kill switch, revoke) `rate_limited`.
Owner authentication therefore never consults the agent buckets. Failed owner attempts
(bad `ztabo_` token, bad session cookie, bad setup code, bad login body) count in a separate
bucket `failed_auth_owner_peer` (`ZTAB_FAILED_AUTH_PER_MINUTE`), which is checked **after**
the cheap verification: a valid owner token or session always passes; only an invalid one
is answered `rate_limited` once the bucket is full. Failures are audited as
`owner.auth_failed` (peer, reason; never the presented value) up to the bucket limit, then
with one aggregate event per window: the first attempt refused by a full bucket in a
one-minute window writes `owner.auth_failed` with `reason: 'failed_auth_limit_reached'` and
the limit, and later refusals in that window are not audited one by one. A session cookie
that names a known session which is expired or revoked is answered `session_expired`, with
the session cookies cleared, even when the bucket is full; an unknown session value still
gets `rate_limited`. The same rule applies to `POST /api/owner/init` and
`POST /api/owner/sessions`. The v1 global request limiter keeps an owner-starvation path
open; US-058 closes it with a separate owner bucket that only verified owner requests spend
(§3.25).

**Bootstrap (trust anchor = the bridge's data directory).** At boot, when no active owner
token exists, the server generates a one-time setup code (`ztabs_<43-char base64url>`),
stores `sha256Hex(code)` in the single-row table `owner_setup_code` (replacing any earlier
unconsumed row), writes the code to `ZTAB_OWNER_SETUP_CODE_FILE` (default
`<ZTAB_DB_PATH>/owner-setup-code`) by **unlinking any existing file and then opening with
`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`**, logs a warning naming the file and the
remedy, and reports `ownerAuth: 'not_initialised'` in `/api/health`. Boot refuses when the
setup-code file's parent directory is not `0700` or not owned by the server's uid (the
default parent is the data directory, which `adapters/db/client.ts` already holds to
`0700`). Because the hash lives in the database, `init` works against any process sharing
it; with several processes the last uninitialised boot's file is the valid one, and every
process re-reads the owner-token state (at most every few seconds) while it still reports
`not_initialised`, so an `init` served by one process reaches the others' `/api/health`,
`whoami` and refusals. The default location sits inside the data directory, so a PGlite
backup taken before `init` archives an unconsumed code; restore therefore deletes the
setup-code file and the server lock file from the restored directory before moving it
into place (SR-33).
`ztab owner init` exchanges that code for the owner token:

```
ztab owner init --setup-code-file <path|->        # '-' reads stdin; never an argv value
  1. CLI opens ZTAB_OWNER_TOKEN_FILE with 'wx' and mode 0600 (dir 0700) BEFORE calling the server
  2. POST /api/owner/init { setupCode }   → { ownerToken } once; audit owner.initialised
  3. CLI writes the token, prints the file path, never the token
  4. server consumes the code row in the same transaction and removes the setup-code file
```

`POST /api/owner/init` and `POST /api/owner/sessions` run the peer guard **first** (a
disallowed peer is `forbidden`, `owner_peer_denied`, before the body is read), then verify,
then consult `failed_auth_owner_peer`. Once initialised, `init` returns `conflict` for any
code.

Reading the setup-code file requires being the bridge's OS user, which is exactly the
principal that already controls the database and the master key; an agent under a
different uid cannot read it. A remote owner (laptop over Tailscale) copies the code from
the server host over SSH and pipes it to `ztab owner init --setup-code-file -`.

**Recovery.** `pnpm run owner:reset` (`apps/server/src/owner-reset.ts`, a sanctioned
composition point like `adapters/db/migrate.ts`) runs only while the server is stopped
(refuses when the server lock file `<ZTAB_DB_PATH>/.ztab-server.lock` names a live pid),
revokes every owner token and session in one transaction, appends `owner.reset` (actor
`system`), and leaves the next boot to issue a fresh setup code. The lock file is
host-local, so under `ZTAB_DB_DRIVER=postgres` (where other hosts may share the database)
`owner:reset` refuses without `--force`.

**Web sessions.**

| Property | Rule |
|---|---|
| Login | `POST /api/owner/sessions { ownerToken }`; the owner pastes the token from the token file into a password field; the web UI never stores it |
| Session id | 43-char base64url random; the database stores `sha256Hex(id)` only (`owner_sessions.session_hash`, unique) |
| Cookie | `ztab_session=<id>; HttpOnly; SameSite=Strict; Path=/`; when `ZTAB_PUBLIC_ORIGIN` is `https://…` the cookie is `__Host-ztab_session` with `Secure`, it is the only session cookie the server honours, and a request carrying a plain `ztab_session` gets a response that clears it |
| Idle expiry | `ZTAB_SESSION_IDLE_MINUTES` (default 30); `last_seen_at` is written at most once per 60 s |
| Absolute expiry | `ZTAB_SESSION_ABSOLUTE_HOURS` (default 12), never extended |
| Cap | at most 10 active sessions; the 11th login revokes the oldest |
| Logout | `DELETE /api/owner/sessions/current` revokes the row and clears the cookie |
| Revoke all | `POST /api/owner/sessions/revoke-all`; also implied by token rotation and `owner:reset` |
| CSRF | every v1 check stays (`Host`, `Sec-Fetch-Site`, `Origin`, JSON content type; US-031). An `Origin` is allowed only when its scheme, host and port equal one of the server's own origins: `http://<allowed host>:<ZTAB_PORT>` (IPv6 hosts bracketed) or `ZTAB_PUBLIC_ORIGIN`. **Tightened for cookie auth:** a non-`GET` request authenticated by cookie must carry an allowed `Origin` or `Sec-Fetch-Site: same-origin`; absence of both is `forbidden` |

**Rotation.** `POST /api/owner/token/rotate` (owner authenticated with the owner token,
`via: 'token'`; a cookie session gets `forbidden` with `reason: 'owner_token_required'`, so
a short-lived web session can never turn into a permanent owner token) revokes the current
token, inserts a new one and revokes every session, in one transaction, and returns the new
token once;
`ztab owner rotate` writes it with write-to-temp (`0600`) + `rename` over the token file.
Audited as `owner.token_rotated` with token ids only.

**CLI token selection.** Every command declares its caller (`agent`, `owner` or `any`) in
one table in `apps/cli/src/cli.ts`. `agent` commands send only the agent token (`ZTAB_TOKEN`,
`--token`, `--token-file`); `owner` commands send only the owner token
(`--owner-token-file` or `ZTAB_OWNER_TOKEN_FILE`; **there is no default path**, so the token
does not sit at a well-known location an agent can guess); `any` commands send the agent
token, and send the owner token **only with an explicit `--as-owner`**: there is no
implicit fallback, so an agent process whose `ZTAB_TOKEN` is unset never acts as owner by
accident. Every command reports the principal it used (`actor: 'agent' | 'owner' |
'anonymous'` in `--json`, an `as owner` / `as agent` line in human mode). There is no
`--owner-token` flag (no argv exposure). The CLI refuses an owner token file that is
group/other-accessible or owned by another uid (`validation`, remedy `chmod 600 <path>`),
as OpenSSH does for private keys.

**Where the owner token may live (deployment rule).** `0600` does not stop a process
running as the same uid. In the common setup, coding agents (Claude Code, Codex) run as the
owner's login user on the machine where the owner also runs `ztab`; such an agent can read
the token file and is owner-equivalent. The rule, stated in the README, the threat model
and `ztab doctor`: **the owner token file never lives on a uid/host where agents run**.
Preferred: keep the token off the agent host (on the owner's laptop or in a password
manager), approve through a web session, and run owner CLI commands from that other
machine. `ztab doctor` warns (`owner.token_isolation`, §3.25) when it can tell the rule is
broken. A step-up factor for the most dangerous owner actions is Open Question 17.

**Unix-socket owner listener: deferred.** A `0600` socket would let a same-host CLI act as
owner without a token, but it adds a second owner-authentication path to audit, does not
serve the main remote client (a laptop over Tailscale) or the web UI, and closes nothing
the owner token does not already close. Recorded as Open Question 13.

**Actor and audit shape.** `Actor` becomes `{ kind: 'owner'; authId: string | null }` where
`authId` is the owner token id (`via: 'token'`) or session id (`via: 'session'`); the audit
actor schema gains the same optional `authId`. Old events without it still verify (the
chain hashes the event as stored). New capability `owner:manage` (owner only) covers
session listing/revocation and token rotation; new capability `ops:manage` (owner only)
covers doctor, backups and notification tests (Phase 7).

### 3.17 Connections per provider

**Decision: one `GoogleConnection` per (account, provider set), not one combined grant.**
`GoogleConnection` gains `providers: string[]` (non-empty, each a folder under
`core/domain/operations/`), and `POST /api/connections/start` takes
`{ label, providers }` (CLI `ztab google connect --label L --provider drive`, repeatable,
default `gmail` so existing scripts keep working). Justification against the existing model:

- **Least privilege per credential.** A credential is bound to exactly one connection
  (v1 §3.2). With separate connections a Gmail-only agent's connection holds no Drive token
  at all. This is enforced twice: by Google's scope check on the token, and by the bridge,
  whose `tokenSupplier.withProviderClient(provider, …)` (`apps/server/src/composition.ts`)
  refuses with `forbidden` (`reason: 'provider_not_in_connection'`) when
  `provider ∉ connection.providers`.
- **Independent lifecycle.** `needs_reconnect`, `reconnect` and `DELETE` act per
  connection (v1 FR-9), so re-consenting Drive never interrupts running Gmail projects and
  vice versa. The 7-day Testing expiry still hits both (same OAuth client).
- **Smaller consent screens.** Each connect requests the minimal covering set over the
  descriptors of *its* providers only (`minimalCoveringScopes` in `core/server/scopes.ts`,
  coverage map merged from `core/domain/operations/*/scopes.ts`).
- **No scope bleed.** The OAuth adapter already sends `include_granted_scopes: false`
  (`adapters/google/oauth.ts`); a test pins it, because with incremental authorisation the
  Drive connection's token would otherwise also carry Gmail scopes.

Rules: credential issuance refuses (`validation`) any grant whose operation provider is not
in `connection.providers`; reconnect keeps `providers`; existing rows migrate to
`['gmail']`. Google's granular consent lets the user untick scopes, so `completeConnection`
(and reconnect) checks that the granted scopes cover the minimal covering set of every
requested provider and fails with `validation` (`reason: 'scopes_not_granted'`, naming the
missing scope and the provider) instead of storing a connection that cannot serve its
providers. Whether revoking one connection's refresh token at Google also revokes the
other connection's token for the same client and account is unverified and is Owner Action
OA-7; until answered, `ztab google disconnect` warns that it may affect sibling connections
of the same account and lists them.

### 3.18 Drive scope strategy

Verified facts (*PA §3(iv)*): `drive.file` is per-resource and not recursive; selecting a
folder in the Picker does not grant its existing contents; creation under a pre-existing
folder the app was never granted fails. Writing a new version of a pre-existing document
and enforcing "only inside folder Z and its descendants" are therefore impossible under
`drive.file`.

**Decision.** Drive read descriptors declare `https://www.googleapis.com/auth/drive.readonly`;
every Drive write descriptor declares `https://www.googleapis.com/auth/drive`. The coverage
map (`core/domain/operations/drive/scopes.ts`) records that `drive` covers `drive.readonly`,
`drive.file`, `drive.metadata` and `drive.metadata.readonly`, so the minimal covering set
for a Drive connection is **`drive` alone** (plus `userinfo.email`, as today). The
owner-level ceiling is therefore the whole Drive, including permanent delete and sharing;
**the bridge is the narrowing**: the registry never contains a permanent-delete or
sharing-write operation (§3.20 denylist), the Drive API port has no method that could issue
one, and every Drive operation that names a file or folder is bounded by a **mandatory**
`within` constraint (`containmentRequired`, §3.19; a whole-Drive grant needs an explicit,
audited `--whole-drive`), closed-world grants, approval and the ledger. A `drive.file`-only "bridge-owned workspace" mode is deferred
(Open Question 12).

`drive` is a restricted scope: an unverified app in production shows the unverified-app
interstitial, exactly as `gmail.modify` already does (`docs/oauth-setup.md` §5). Shared
drives are out of v2 (§8): Drive calls never set `supportsAllDrives`, and an item carrying a
`driveId` is refused by containment resolution.

### 3.19 Containment constraint (`within`)

"Only inside folder Z and its descendants" needs an ancestry lookup, which no pure
argument-value constraint (`exact`, `one_of`, `pattern`, `range`) can express. The smallest
sound extension is **one** new constraint kind whose membership test is delegated to a
provider resolver through a port, evaluated at proposal and re-evaluated at execution.

```ts
const withinConstraintSchema = constraintBaseSchema.extend({
  kind: z.literal('within'),
  roots: z.string().min(1).max(256).array().min(1).max(20),
  allowShared: z.boolean().default(false),
});

export interface ConstrainableArg {
  path: string;
  absenceWidens?: boolean;
  absenceWidening?: string;
  advisory?: string;
  containment?: { relation: string; self: 'allowed' | 'denied'; required: boolean };
}
```

`containment.required: true` (every Drive containment arg) is the descriptor-level
**`containmentRequired`** rule: issuance refuses (`validation`,
`reason: 'containment_required'`) a grant for that operation that lacks a `within`
constraint on each such path (with `required: true` where the path is `absenceWidens`,
because an absent `parentId` means "anywhere" for `list` and "My Drive root" for `create`),
unless the owner passes `--whole-drive` (API: `wholeDrive:
true` on the grant), which is stored on the grant and audited in `credential.issued`. Under
v1 semantics an unconstrained grant is fully open with only a warning; for a connection
holding the full `drive` scope that would mean trash or overwrite over all of My Drive.

**Pure half (`core/domain/constraints.ts`).** `within` is legal only on a path whose
`ConstrainableArg` declares `containment` (else `validation` at issuance). The pure
`evaluate` treats it like every other kind for closed-world, absence, `required` and
per-array-element semantics, checks the value is a string, and does **not** decide
membership. A new pure function `containmentObligations(grant, meta, input)` returns one
`{ path, relation, value, roots, self, allowShared }` per present `within`-constrained value.

Closed world still applies to every other constrainable arg: because a Drive grant always
carries a `within` constraint, **every Drive grant must constrain every constrainable arg
present in the inputs it is meant to admit** (`name`, `mimeType`, `convertTo`,
`exportMimeType`, `pageSize`, …), or proposals carrying them fail with
`constraint_violation` (`unconstrained_present`). The catalog (§3.20) lists the
constrainable args per operation and `docs/agents/README.md` shows complete grants;
`pattern` `.+` is the idiom for "any value".

**Resolver half (`core/server/containment.ts`, provider-neutral).**

```ts
export interface ContainmentResolverPort {
  chain: (ctx: ProviderCtx, relation: string, id: string, memo: ContainmentMemo)
    => Promise<Result<ContainmentChain, AppError>>;
}
export type ContainmentChain =
  | { kind: 'resolved'; ids: readonly string[] }
  | { kind: 'refused'; reason: 'shared_drive' | 'ambiguous' | 'depth_exceeded' };
```

`ids` is `[value, parent, grandparent, …, top]`; the resolved chain also carries
`sharedHop: string | null`, the first id anywhere in the chain, from the value up to the
top, whose resource reports `shared: true` (**whole-chain rule**, owner decision C-4: Drive
sharing is inherited from ancestors, so a shared folder above the matched root discloses
the item just as one below it does). An obligation holds iff some root occurs
in `ids` (at index ≥ 1 when `self: 'denied'`, at any index when `self: 'allowed'`). The Drive
resolver (`adapters/google/operations/drive/containment.ts`, relation `drive.parents`) walks
`files.get(fields='id,parents,driveId,mimeType,trashed,shared')` one hop at a time.

**Shared destinations are a constraint outcome, not a risk class.** Placing or changing
content anywhere below a shared folder discloses it to that folder's collaborators, the
same effect as the sharing write the denylist forbids, and undo cannot un-disclose it. For
a **write** operation (`readOnly: false`) under an **`auto`** credential, a chain with
`sharedHop !== null` is `constraint_violation` (`reason: 'shared_destination'`) at proposal
and `stale_target` (`containment_changed`) at execution, unless the `within` constraint
sets `allowShared: true`. Under `approval` credentials it is never refused; the preview
flags it (§3.21) and the owner decides. This keeps `riskClass` input-independent (v1) and
answers v2's former Open Question 10.

**The shared rule under the `wholeDrive` waiver** (owner decision S-3). A waived path has no
`within` constraint and so no root, but SR-30 still holds: for a write under an `auto`
credential, every containment path of the grant that carries no `within` constraint and is
present in the input (the destination `parentId` of `create` and `copy`, `newParentId` of
`move`, and every `fileId` target, as under `within`) yields a waived obligation.
Its chain is resolved like any other, with no root test; a chain with `sharedHop !== null`
is refused exactly as above (`shared_destination` at proposal, `containment_changed` at
execution; `details.kind: 'waived'`), and an unresolvable or refused chain fails closed
with the reasons of the outcome table. The only opt-in is an explicit grant-level
`allowShared: true` next to `wholeDrive: true` (CLI `--whole-drive-allow-shared`), stored
on the grant and audited in `credential.issued`; a grant-level `allowShared` without the
waiver is `validation` (`allow_shared_without_waiver`). `approval` credentials and reads
resolve nothing for waived paths.

**Resolver contexts.** Resolve calls made for the agent (proposal, read, execution) use the
agent's `ProviderCtx` and consume its `googleCallsPerMinute`. Resolve calls made for the
owner (issuance root validation, `previewProject`) use an **owner context** built by
`ownerProviderCtx(connection)` in `core/server/containment.ts`: same audit sink (every hop
still emits `google.call` with `callKind: 'resolve'`), an unmetered quota, so an agent that
exhausted its bucket cannot block the owner's preview. Owner undo (`undoOperation`,
`undoProject`) is an owner context too (owner decision C-9): its `captureState` and `undo`
calls use the unmetered quota and never consume the agent credential's
`googleCallsPerMinute` or `googleCallsPerDay`, and every call is still audited as a
`google.call` (`callKind: 'capture'` / `'undo'`) next to `undo.requested`. Undo is the owner's
recovery tool, and an agent that burned its budget is exactly when the owner needs it.

**Closed world, fail closed.**

| Resolution outcome | Proposal / read | Execution |
|---|---|---|
| root found in chain | pass | pass |
| chain ends without a root | `constraint_violation` `reason: 'outside_containment'` | `stale_target` `reason: 'containment_changed'` |
| id not found / no access (404) | `constraint_violation` `reason: 'containment_unresolved'` | `stale_target` `reason: 'containment_changed'` |
| `driveId` present, >1 parent, a cycle, or depth > `ZTAB_CONTAINMENT_MAX_DEPTH` (32) | `constraint_violation` `reason: 'containment_refused'` | `stale_target` `reason: 'containment_changed'` |
| provider error / rate limit during the walk | `provider_error` / `rate_limited` (deny, retryable) | item `failed` with that code |

`allowStale` **never** overrides a containment failure: the executor applies it to the
pre-state hash comparison only.

**Where it runs.**

| Phase | Call site | Leaf hop | Ancestor hops |
|---|---|---|---|
| proposal | `proposeOperation` authorisation chain, new step 7a after the scope check | fresh | memo scoped to the inbound request |
| read | `executeRead`, same position | fresh | memo scoped to the inbound request |
| preview | `previewProject` re-runs the check **before** it calls the item's `captureState` or `preview` handler, so no content of an out-of-subtree file is ever downloaded for a preview; a failure renders `{ kind: 'unavailable' }`, so the item cannot be approved; owner context (unmetered) | fresh | memo scoped to the preview call |
| execution | executor, **after `captureState` and immediately before the staleness check and the Google call** | the target leaf reuses the `{ id, parents, driveId, mimeType, trashed, shared }` hop that `captureState` fetched in the same executor run (`ContainmentResolverPort.seedFromPre(relation, pre)`, optional); a destination leaf (`parentId`, `newParentId`) is fetched fresh; neither is memoised | memo scoped to one executor run, entries older than `ZTAB_CONTAINMENT_MEMO_SECONDS` (default 30) refetched |
| owner undo | not checked: undo is an owner action restoring captured state, not agent authority | — | — |

The memo is keyed by `(connectionId, relation, id)`, lives in memory only, and is never
shared across requests, executor runs or connections. Two residual windows are stated in
SR-29 and in the threat model: an *ancestor* folder moved out of Z within the memo window
during one executor run, and the **check-to-call window** between the final containment
check and the Google call (Drive v3 has no precondition on writes, so a move by a third
party in that window cannot be detected before the write). Seeding the target leaf from
`captureState` removes one round trip and keeps that window as small as the executor
allows; the leaf is never older than the current executor run.

Every hop is an outbound Google call: it emits `google.call` with the new
`callKind: 'resolve'` (G2), and it consumes the credential's `googleCallsPerMinute` bucket.
A within-constrained Drive item costs about three outbound calls at execution (resolve,
capture, execute) plus amortised ancestor hops, so the default 1200/min executes roughly
400 items per minute; larger batches should be issued with a higher
`--google-calls-per-minute`, and the catalog says so.

**Issuance.** `issueCredential` resolves every root through the resolver (owner context,
`callKind: 'resolve'`, unmetered): a root that does not resolve, is not a folder, or lives
in a shared drive is `validation`. Roots are compared literally against resolver chain ids,
so issuance **stores the canonical `id` returned by `files.get`** and refuses aliases
(`root`, `my-drive`) and any input whose canonical id differs from the given string
(`validation`, `reason: 'non_canonical_root'`, naming the canonical id). A root whose file
resource reports `shared: true` emits the warning `shared_root` ("anything placed under
this folder is visible to its collaborators; `auto` writes are refused there unless
`allowShared`"). Issuance also walks each root's chain (owner context) and emits
`shared_ancestor` when a folder above the root is shared, because the whole-chain rule
refuses `auto` writes there too; an ancestor that cannot be resolved is `validation`
(`containment_unresolved`). An `auto` grant with the `wholeDrive` waiver and without the
grant-level `allowShared` emits `containment_waiver_auto` ("wholeDrive auto: shared destinations
are refused unless allowShared") for each waived containment path of a write operation. Constraining a `within` path that is `absenceWidens` without `required`
emits the v1 `absence_widens_without_required` warning.

**CLI grammar** (extends v1 §3.13): `--constrain '<opId>:<path>[!]:within=<id>|<id>'`, or
`within+shared=` for `allowShared: true`, e.g.
`--constrain 'drive.files.create:parentId!:within=1AbCdEf'`; `ztab cred create --whole-drive`
sets `wholeDrive: true` on every Drive grant of the credential and prints a warning;
`--whole-drive-allow-shared` (only together with `--whole-drive`) also sets the grant-level
`allowShared: true`.

### 3.20 Drive operation catalog

Provider folder `drive`; metadata in `core/domain/operations/drive/*.meta.ts`, handlers in
`adapters/google/operations/drive/*.ts`, API port `DriveApiPort` (abstract class in
`adapters/google/drive-api.ts`, mirroring `GmailApiPort`), obtained through
`ProviderCtx.tokenSupplier.withProviderClient('drive', …)`.

Scopes: **R** = `drive.readonly`, **W** = `drive`. ⊂ = `within`-capable (`containment:
{ relation: 'drive.parents', self, required: true }`, *s* = `self: 'allowed'`, *d* =
`self: 'denied'`); every ⊂ arg is containment-required (§3.19). ° = `absenceWidens: true`.
Every constrainable arg listed must be constrained by a grant that wants to admit inputs
carrying it (closed world, §3.19).

| Operation id | Scope | Read-only | Reversible | Undo reversible | Idempotent | Risk | Constrainable args | Pre-state | Undo |
|---|---|---|---|---|---|---|---|---|---|
| `drive.files.list` | R | yes | n/a | n/a | yes | low | `parentId` ⊂*s* °, `nameContains`, `mimeType`, `modifiedAfter`, `pageSize` (1..100), `includeTrashed` ° | — | — |
| `drive.files.get` | R | yes | n/a | n/a | yes | low | `fileId` ⊂*s* | — | — |
| `drive.files.readContent` | R | yes | n/a | n/a | yes | medium | `fileId` ⊂*d*, `exportMimeType` | — | — |
| `drive.files.create` | W | no | yes | **no** | **no** | medium | `parentId` ⊂*s* °, `name`, `mimeType`, `convertTo` | `{ parentId, sameNameIds[] }` | trash the created file, guarded (unchanged `version`/`md5Checksum`, still in `parentId`, not trashed) |
| `drive.files.copy` | W | no | yes | **no** | **no** | low | `fileId` ⊂*d*, `parentId` ⊂*s* °, `name` | `{ parentId, sameNameIds[] }` | trash the copy, same guard |
| `drive.files.updateContent` | W | no | yes | yes | **no** | medium | `fileId` ⊂*d* | `{ headRevisionId, md5Checksum, size, mimeType, parents, trashed }` | upload the pinned pre-revision bytes as a new revision, md5-verified (below) |
| `drive.files.replaceDocContent` | W **(verify)** | no | **no** | n/a | **no** | irreversible | `fileId` ⊂*d*, `sourceMimeType` | staleness anchor only: `{ version, modifiedTime, parents, trashed, mimeType }` | — (approval-only) |
| `drive.files.rename` | W | no | yes | yes | yes | low | `fileId` ⊂*d*, `name` | `{ name, parents, trashed }` | set `name` to the captured value |
| `drive.files.move` | W | no | yes | yes | yes | medium | `fileId` ⊂*d*, `newParentId` ⊂*s* | `{ name, parents, trashed }` | set `parents` to the captured set (add captured \ current, remove current \ captured); `execute` computes `removeParents` from `pre.parents` (E8) |
| `drive.files.trash` | W | no | yes | yes | yes | high | `fileId` ⊂*d* | `{ name, parents, trashed, explicitlyTrashed }` | untrash, then restore `parents` by set (within Drive's 30-day trash horizon) |
| `drive.files.untrash` | W | no | yes | yes | yes | medium | `fileId` ⊂*d* | same as trash | trash, then restore `parents` by set |

Inputs (hand-written zod, strict): `list { parentId?, nameContains?, mimeType?,
modifiedAfter?, pageSize?, pageToken?, includeTrashed? }`; `get { fileId }`; `readContent { fileId, exportMimeType? }`;
`create { parentId?, name, mimeType, content? | contentBase64?, convertTo?: 'document' }`;
`copy { fileId, parentId?, name? }`; `updateContent { fileId, content? | contentBase64? }`;
`replaceDocContent { fileId, sourceMimeType: 'text/markdown' | 'text/html' | 'text/plain',
content }`; `rename { fileId, name }`; `move { fileId, newParentId }`; `trash { fileId }`;
`untrash { fileId }`. Exactly one of `content` (UTF-8) / `contentBase64` where both appear.
Every Drive write pre-state additionally records `leaf: { id, parents, driveId, mimeType,
trashed, shared }` for its `fileId` target (`create` has none; destinations are always
fetched fresh), which the execution-time containment check reuses as the leaf hop (§3.19 `seedFromPre`).

**Notes.**

- **`files.list`: no raw `q`.** Forwarding an agent-authored Drive query, even with
  post-filtering, would turn `q` into a boolean oracle over the whole Drive's metadata and
  full-text index (with `pageSize=1`, the presence of `nextPageToken` and the latency
  reveal whether files matching `fullText contains 'password'` exist anywhere). The
  bridge therefore **authors the query itself** from typed inputs:
  `'<parentId>' in parents and trashed = <includeTrashed>`, plus `name contains '<…>'`
  (`nameContains`), `mimeType = '<…>'` and `modifiedTime > '<RFC 3339>'`
  (`modifiedAfter`), each value validated by zod and escaped (`\` and `'`) by one tested
  function `driveQueryLiteral`. No input field reaches `q` unescaped, and there is no way
  to express `or`, `fullText` or another parent. As a second layer the handler requests
  `fields=nextPageToken,incompleteSearch,files(id,name,mimeType,parents,trashed,…)` and
  **post-filters** the page to items whose `parents` contain `parentId`; the agent receives
  the filtered page, the audit receives the raw response. Listing is one level deep; an
  agent walks a subtree by listing subfolders, each of which must itself satisfy `within`.
  Enforceable read scoping is `parentId` (`within`, `required: true`) plus `includeTrashed`
  (`exact: false`, `required: true`).
- **`files.readContent`.** Binary files: `files.get alt=media`. Native Google files:
  `files.export` with `exportMimeType` (defaults: Docs `text/markdown` **(verify)**, falling
  back to `text/plain`; Sheets `text/csv`, first sheet only; Slides `text/plain`). Shortcuts
  and folders are `validation`. The download is aborted once it exceeds
  `ZTAB_DRIVE_MAX_CONTENT_BYTES` (default 5 MiB) and the read fails with `validation`
  ("content exceeds …"); content is never silently truncated. Text types return
  `{ encoding: 'utf8' }`, others `{ encoding: 'base64' }`.
- **`files.create`.** `convertTo: 'document'` uploads `text/markdown` **(verify)**,
  `text/html` or `text/plain` with target `application/vnd.google-apps.document`. The
  request body carries only `name`, `parents`, `mimeType`; never `permissions`,
  `writersCanShare` or any other sharing field. Absent `parentId` means My Drive root, which
  is why it is `absenceWidens`. Content size is bounded by `ZTAB_DRIVE_MAX_CONTENT_BYTES`
  and, in practice, by `ZTAB_MAX_BODY_BYTES` on the proposal request.
- **Request bodies are allowlists.** Every `DriveApiPort` write method builds its request
  body field by field from a fixed allowlist: `createFile` → `name`, `parents`, `mimeType`;
  `copyFile` → `name`, `parents` (never `writersCanShare`, `copyRequiresWriterPermission`,
  `permissions`); `updateMetadata` → `name`, `trashed`, plus the `addParents` /
  `removeParents` query params; `pinRevision` → exactly `{ keepForever: true }` (never
  `published`, `publishAuto`, `publishedOutsideDomain`); `uploadContent` → media only.
  The Drive fake asserts the same allowlists and throws on any other field, so a handler
  that smuggles a field fails every test that reaches it.
- **Compensations never delete.** Undo of `create` and `copy` **trashes** the created file
  (Drive's own trash is then the second layer, as Gmail's is in v1 §3.9), and refuses with
  `undo_failed` (naming the guard) when the file changed since creation, moved, or is
  already trashed. They are `undoReversible: false`: re-creating content is not a
  restore-by-set operation. Folders cannot be copied (`validation`).
- **Undo cannot revoke a disclosure.** `create`, `copy`, `move`, `rename`, `updateContent`
  and `untrash` are `reversible` for the file's state, but content that sat in a shared
  folder was visible to its collaborators in the meantime; undo moves or trashes the file,
  it does not un-disclose it. That is why `auto` writes below a shared folder are refused
  unless `allowShared` (§3.19, SR-30).
- **`files.updateContent` (binary files only).** The executor persists the pre-state, then
  calls `execute(ctx, input, pre)` (E8), which (1) pins `pre.headRevisionId` with
  `revisions.update { keepForever: true }`, (2) uploads the new bytes **with
  `Content-Type: pre.mimeType`** and (3) re-reads the file and asserts `mimeType` is
  unchanged. A pin failure (including Drive's 200-pinned-revisions limit) **aborts before
  the upload**, with the item `failed` (`provider_error`, `reason: 'pin_failed'`). The
  result records `pinnedRevisionId`, the new `headRevisionId` and `md5Checksum`.
  `undo(pre, result)` refuses (`undo_failed`, `reason: 'modified_since'`) unless the
  current head equals `result.headRevisionId`; otherwise it pins the current head,
  downloads `revisions.get(pre.headRevisionId, alt=media)`, refuses
  (`reason: 'revision_md5_mismatch'` / `'revision_missing'`) unless the bytes hash to
  `pre.md5Checksum`, uploads them as a new revision with `Content-Type: pre.mimeType`,
  asserts `mimeType` unchanged and returns the new head. Because the undo pins what it
  overwrites, undo-of-undo uses the same handler (`undoReversible: true`). Pins are never
  removed automatically (Open Question 15). **Size bound:** a target whose current `size`
  exceeds `ZTAB_DRIVE_MAX_CONTENT_BYTES` is refused at preview (`unavailable`) and at
  execution (`validation`, `reason: 'content_too_large'`), so undo's download of the
  pre-revision is always within the same cap. A native Google file as target is refused at
  preview (`unavailable`, "use `drive.files.replaceDocContent`") and at execution
  (`validation`, `reason: 'wrong_target_kind'`).
- **`files.move`.** `execute(ctx, input, pre)` sends `addParents=newParentId` and
  `removeParents = pre.parents \ {newParentId}`, so the parents removed are exactly the ones
  captured, approved and hashed, never a re-read value. The executor's staleness check has
  already proven the live parents equal `pre.parents`.
- **`files.untrash`.** An item that is trashed only implicitly (`trashed &&
  !explicitlyTrashed`, its ancestor folder is trashed) is refused at preview and execution
  (`validation`, `reason: 'wrong_target_kind'`, remedy "untrash the trashed ancestor"),
  because untrashing it relocates it and re-trashing cannot restore the implicit state.
  The proposal path runs no provider handler (§3.27), so the proposal itself is accepted;
  the item can never be approved or executed (owner decision NI-2).
  Undo of `untrash` re-trashes and then restores `parents` by set. Drive empties trash after
  30 days, so trash undo is time-limited exactly like Gmail's; the preview says so.
- **`files.replaceDocContent` (Google Docs only): non-reversible, approval-only, by
  construction.** Google Docs revisions cannot be downloaded byte-exact (`revisions.get`
  media is binary-only; `headRevisionId` and `md5Checksum` are not populated for native
  files), the Drive API has no "restore revision", and export-then-reimport loses
  formatting, comments and suggestions. No exact compensation exists, so the descriptor is
  `reversible: false`, `riskClass: 'irreversible'`; `auto` issuance returns
  `not_reversible` (v1 FR-15). It declares `captureState` **only** as a staleness anchor
  (`version`, `modifiedTime`, `parents`, `trashed`, `mimeType`), so an edit by anyone
  between preview and execution fails the item with `stale_target`; this is the deliberate
  `assertHandlerInvariants` relaxation of §3.27 E5. The manual recovery path is Docs' own *File →
  Version history*; the result records `version`/`modifiedTime` before and after so the
  owner can find the overwritten version. Whether `files.update` with a media upload
  replaces a Doc's content is Owner Action OA-4; if it does not, this operation ships
  disabled (absent from the registry) rather than with a different mechanism.
- **Sheets and Slides content writes** are out of v2 (§8).
- **Hard denylist (boot-time, like `mail.google.com`).** `validateRegistry` refuses any
  descriptor id matching one entry of `DENIED_OPERATION_PATTERNS` (one table in
  `core/server/registry.ts`, absorbing the existing Gmail suffix list):

  | Pattern | Why |
  |---|---|
  | suffix `.files.delete`, `.files.emptyTrash`, exact `drive.revisions.delete` | permanent loss |
  | prefix `drive.permissions.`, `drive.accessproposals.`, `drive.drives.`, `drive.teamdrives.` | sharing / shared-drive management |
  | exact `drive.files.update`, `drive.revisions.update` | generic updates can set sharing fields or publish a Doc to the web (`published`, `publishAuto`) |
  | suffix `.watch`, prefix `drive.changes.`, `drive.channels.` | push notifications to an arbitrary webhook URL |
  | prefix `drive.comments.`, `drive.replies.` | mentions send email notifications to third parties |

  The denylist matches descriptor ids, which is a naming convention, so it is the second
  line, not the first. **The first line is the client allowlist:** only
  `adapters/google/drive-client.ts` may import the googleapis Drive types or the `drive`
  factory (dependency-cruiser rule `drive-client-only`, plus an ESLint
  `no-restricted-imports` entry everywhere else). An AST test
  (`adapters/google/drive-client.structure.test.ts`, TypeScript compiler API) lists every
  `<drive>.<resource>.<method>` call expression in that file, including element-access
  forms such as `files['delete']`, and fails unless the set equals the explicit allowlist
  `files.get`, `files.list`, `files.create`, `files.copy`, `files.update` (metadata/media,
  allowlisted body), `files.export`, `revisions.get`, `revisions.update` (pin only). The
  same test fails on any occurrence of the parameters `supportsAllDrives`,
  `includeItemsFromAllDrives`, `corpora` or `driveId`. `DriveApiPort` declares no method
  for any denied call. Sharing is exfiltration; permanent delete is irreversible; neither
  is a configuration option.

### 3.21 Drive previews

Previews use only the v1 provider-neutral `PreviewBlock` kinds; the union does not change.
File names, folder names and file content are **third-party-authored** and never trusted
text: names render in `resource` blocks with `titleOrigin: 'provider'` /
`metaOrigin: 'provider'`; content and agent-supplied names render in the `untrusted` lane.
No Drive handler puts a provider- or agent-authored string into a `diff` or `count` label.

| Operation | Trusted block | Untrusted lane |
|---|---|---|
| list / get / readContent | (reads have no approval preview) | — |
| create | `group[ resource(role 'Create in', destination folder, meta: path, shared), count('bytes', n), count('same-name files in destination', k), text('Warning', …) when the folder is shared ]` | proposed name; proposed content |
| copy | `group[ resource(role 'Copy from', source file, meta: path, shared), resource(role 'Copy into', destination folder, meta: path, shared), count('bytes', n), count('same-name files in destination', k), text('Warning', 'The copy becomes visible to everyone the destination folder is shared with') when the folder is shared ]` | proposed name |
| updateContent | `group[ resource(file, meta: path, mimeType, headRevisionId, size, shared), count('current bytes'), count('proposed bytes'), count('lines added'), count('lines removed') ]` | current content excerpt (from Drive); proposed content |
| replaceDocContent | `group[ resource(doc, meta: path, version, modifiedTime), count('proposed characters') ]` | current exported text excerpt; proposed content |
| rename | `resource(file, meta: path)` | proposed name |
| move | `group[ resource(role 'Moving', file), resource(role 'From', from folder, meta: path, shared), resource(role 'To', to folder, meta: path, shared) ]` | — |
| trash, untrash | `group[ resource(file or folder, meta: path), count('direct children', n) ]` (folders only), plus a trusted `text` block "Drive empties trash after 30 days; undo is possible only until then" | — |

A resource block may carry an optional trusted `role` label (an additive field of the
`resource` kind; the union of kinds does not change) that the CLI renders as `[To] …` and
the web UI as `To:` next to the resource, so a destination never reads as the item being
created. `meta.path` is built from the names the containment walk (§3.19) fetched,
root first, for the target and every ancestor the walk visited.

Untrusted content entries are capped at `ZTAB_DRIVE_PREVIEW_MAX_CHARS` (default 20 000)
with an explicit `[truncated: showing N of M characters, sha256 …]` marker; binary content
renders as size and sha-256 only. The owner reads the complete proposed input with
`ztab op show <id> --json`. When the containment check's chain has a `sharedHop` (§3.19),
the target or destination resource gets `meta.shared: 'yes'` (and `meta.sharedVia: <folder
name>` only when the shared hop is an ancestor, never when the target itself is shared), rendered as a warning by the CLI and web UI
(SR-30). Previews only exist for approval-mode items; `auto` items below a shared folder
never reach execution without `allowShared` (§3.19).

### 3.22 HTTP API additions

Same envelope, same `authorize(ctx, capability)` rule, same generated `docs/http-api.md`.

| Method + path | Capability | Purpose | Notable errors |
|---|---|---|---|
| `POST /api/owner/init` | — (setup code; peer guard runs first) | exchange the one-time setup code for the owner token | `forbidden` (`owner_peer_denied`), `unauthorized`, `conflict` (already initialised), `rate_limited` |
| `POST /api/owner/sessions` | — (owner token in body; peer guard runs first) | web login; sets the session cookie | `forbidden` (`owner_peer_denied`), `unauthorized`, `rate_limited` |
| `GET /api/owner/whoami` | — (public) | `{ actor: 'owner' \| 'agent' \| 'anonymous', via?, sessionExpiresAt?, ownerAuth }` | — |
| `GET /api/owner/sessions` | `owner:manage` | list sessions (id prefix, created, last seen, peer, current) | — |
| `DELETE /api/owner/sessions/current` | `owner:manage` | logout | — |
| `POST /api/owner/sessions/revoke-all` | `owner:manage` | revoke every session | — |
| `POST /api/owner/token/rotate` | `owner:manage`, owner token only (`via: 'token'`) | new owner token once; revokes the old token and all sessions | `forbidden` (cookie session, `owner_token_required`), `conflict` |
| `POST /api/connections/start` | `connection:manage` | **changed:** body `{ label, providers }` | `validation`, `conflict` |
| `GET /api/owner/doctor` | `ops:manage` | server-side preflight checks (§3.25) | — |
| `POST /api/owner/backups` | `ops:manage` | write a verified backup to `ZTAB_BACKUP_DIR` | `validation`, `internal` |
| `GET /api/owner/backups` | `ops:manage` | list backups with manifest summaries | — |
| `POST /api/owner/notifications/test` | `ops:manage` | enqueue a `test` webhook delivery | `validation` |

Drive operations need no new route: reads go through `POST /api/read`, writes through
`POST /api/projects/:id/operations`.

### 3.23 CLI additions

| Command | Caller | Maps to |
|---|---|---|
| `ztab owner init --setup-code-file <path\|->` | anonymous | `POST /api/owner/init`, writes `ZTAB_OWNER_TOKEN_FILE` |
| `ztab owner status [--as-owner]` | any | `GET /api/owner/whoami` + local token-file check; sends the owner token only with `--as-owner` |
| `ztab owner rotate` | owner | `POST /api/owner/token/rotate`, atomic rewrite of the token file |
| `ztab owner sessions list` / `ztab owner sessions revoke-all` | owner | session routes |
| `ztab google connect --label L [--provider gmail\|drive]…` | owner | changed start body |
| `ztab drive ls --parent <id> [--name-contains s] [--mime-type t] [--modified-after <iso>] [--page-size n] [--include-trashed]` | agent | `POST /api/read` `drive.files.list` |
| `ztab drive get <fileId>` | agent | `drive.files.get` |
| `ztab drive read <fileId> [--export-as <mime>] [--out <file>]` | agent | `drive.files.readContent` (`--out` writes `0600`, `wx`) |
| `ztab drive create --project P --parent <id> --name N --from-file <path\|-> [--mime-type t] [--convert document] [--client-ref R]` | agent | propose `drive.files.create` |
| `ztab drive update-content --project P <fileId> --from-file <path\|->` | agent | propose `drive.files.updateContent` |
| `ztab drive replace-doc --project P <fileId> --from-file <path\|-> [--source-type text/markdown]` | agent | propose `drive.files.replaceDocContent` |
| `ztab drive rename --project P <fileId> --name N` | agent | propose `drive.files.rename` |
| `ztab drive move --project P <fileId> --to <folderId>` | agent | propose `drive.files.move` |
| `ztab drive copy --project P <fileId> --to <folderId> [--name N]` | agent | propose `drive.files.copy` |
| `ztab drive trash --project P <fileId>` / `ztab drive untrash --project P <fileId>` | agent | propose |
| `ztab doctor [--strict]` | owner (degrades to local checks when no owner token file is configured) | local checks + `GET /api/owner/doctor` |
| `ztab backup create` / `ztab backup list` | owner | backup routes |
| `ztab notify test` | owner | `POST /api/owner/notifications/test` |

Server-side scripts (run as the bridge's OS user, server stopped where noted):
`pnpm run owner:reset` (stopped), `pnpm run restore -- --from <dir> [--apply] [--force]`
(stopped), `pnpm run service -- install|uninstall|status [--apply]`, `pnpm run start`,
`pnpm run test:postgres`.

### 3.24 Error taxonomy additions

One code is added; every Phase 5/6 failure maps to an existing code with a `details.reason`.

| Code | HTTP | Exit | Meaning |
|---|---|---|---|
| `preflight_failed` | 503 | 33 | `ztab doctor` found at least one `fail` check (or a `warn` with `--strict`); the envelope carries every check |

Reasons introduced (in `details.reason`): `owner_auth_required`, `owner_not_initialised`,
`owner_token_missing` (CLI-local), `session_expired`, `owner_peer_denied` (existing),
`provider_not_in_connection`, `scopes_not_granted`, `containment_required`,
`non_canonical_root`, `outside_containment`, `containment_unresolved`,
`containment_refused`, `containment_changed`, `shared_destination`, `modified_since`,
`revision_missing`, `revision_md5_mismatch`, `pin_failed`, `content_too_large`,
`wrong_target_kind`.

### 3.25 Operations

**`ztab doctor`.** The CLI runs local checks, then (when an owner token is available) asks
the server for its checks; output is one envelope `{ checks: [{ id, status:
'ok'|'warn'|'fail', message, remedy? }], worst }`, never a secret value.

| Check id | Runs in | `warn` when | `fail` when |
|---|---|---|---|
| `server.reachable` | CLI | — | health unreachable |
| `version.match` | CLI | CLI and server versions differ | — |
| `owner.token_file` | CLI | `ZTAB_OWNER_TOKEN_FILE` unset (owner checks skipped), or the token file's parent directory is group/other-writable or owned by a uid other than the current uid or root | set but missing, group/other-accessible, or another uid's |
| `owner.token_isolation` | CLI | the token file is owned by the uid the server reports for itself (loopback server only), or an agent token (`ZTAB_TOKEN`, `--token-file`) is configured in the same environment: "agents running as this uid can read the owner token; keep it off agent hosts (SR-23)" | — |
| `owner.initialised` | server | — | no active owner token |
| `master_key` | server | ledger also contains payloads under an older key id | no encrypted ledger payload uses the current key id (boot refuses this state) |
| `paths.mode` | server | `ZTAB_BACKUP_DIR` or the anchor file's parent directory is group/other-accessible (`ZTAB_DB_PATH` itself needs no check: boot already refuses a non-`0700` data directory) | — |
| `anchor` | server | unset, or on the same device (`st_dev`) as `ZTAB_DB_PATH`, or history contains a forced-restore marker | last anchor contradicts the live chain |
| `oauth.client` | server | `GOOGLE_CLIENT_ID`/`SECRET` unset | — |
| `connections` | server | any `needs_reconnect` | — |
| `grants.patterns` | server | a non-revoked credential has a stored grant constraint that no longer compiles with the current RE2 engine; reports credential id, operation id and path only | — |
| `refresh_token.age` | server | `ZTAB_OAUTH_APP_STATUS=testing` and any active connection's `refreshTokenIssuedAt` ≥ 5 days old ("Testing-status refresh tokens expire 7 days after consent: reconnect before <date> or publish the app") | same, ≥ 7 days |
| `kill_switch` | server | engaged | — |
| `retention` | server | `ZTAB_LEDGER_RETENTION_DAYS=0` (informational warn) | — |
| `notifications` | server | URL set and last delivery failed | URL set without a `0600` secret file (boot refuses too) |
| `backups` | server | `ZTAB_BACKUP_DIR` unset or newest backup older than 7 days | — |
| `version` | server | — | — (reports version and commit) |

`GoogleConnection` gains `refreshTokenIssuedAt` (set at complete and reconnect; migration
backfills from `createdAt`). The bridge cannot read the OAuth app's publishing status from
Google, hence the explicit `ZTAB_OAUTH_APP_STATUS` (`testing` default, `production`).

**Service install.** Templates `ops/launchd/zero-trust-ai-bridge.plist.template` and
`ops/systemd/zero-trust-ai-bridge.service.template`; driver `scripts/service.ts`. The service
runs `pnpm run start` (`tsx --env-file=$ZTAB_ENV_FILE apps/server/src/entry.node.ts`)
from the repository root; `ZTAB_ENV_FILE` must be `0600` and owned by the service user (the
installer refuses otherwise), so `ZTAB_MASTER_KEY` never appears in the plist or unit file.
Dry-run is the default and prints the rendered file, a diff against the installed one and
the exact commands; `--apply` writes and (re)loads only when the content changed. Tests
render templates and drive the installer through injected fs/exec fakes; no test ever
calls `launchctl` or `systemctl`.

**Backup and restore (PGlite only).** `POST /api/owner/backups` calls PGlite's
`dumpDataDir('gzip')` on the live instance and writes
`<ZTAB_BACKUP_DIR>/ztab-backup-<iso>/` (`0700`) containing `pgdata.tar.gz`, a copy of the
anchor file, and `manifest.json` (`0600` each):

```json
{ "format": "ztab-backup/2", "createdAt": "…", "appVersion": "…", "commit": "…",
  "dbDriver": "pglite", "archiveFile": "pgdata.tar.gz", "archiveSha256": "…",
  "archiveBytes": 0, "auditHead": { "seq": 0, "hash": "…" },
  "migrationsHead": "0014_…", "masterKeyKid": "…",
  "anchorFile": "audit.anchor", "anchorSha256": "…", "manifestMac": "…" }
```

`migrationsHead` and `anchorSha256` are null when there is no migration journal or anchor file.
The head in the manifest is appended to the anchor file and audited as `backup.created`.
The master key is never in a backup. The v2 manifest carries `manifestMac`,
HMAC-SHA256 under a key derived from `ZTAB_MASTER_KEY`; it covers every manifest field except
`manifestMac`. Restore (`pnpm run restore`, server stopped) checks the key id and verifies
the MAC before reading the archive. A legacy
`ztab-backup/1` manifest is refused unless the owner passes `--allow-unsigned`, which emits
a warning and records the unsigned restore in the anchor marker when applied. Restore then
verifies `archiveSha256`, extracts into a temp directory, opens it with the configured
master key, migrates forward, runs `verifyChain` (head must equal `manifest.auditHead`),
then checks the current `ZTAB_AUDIT_ANCHOR_FILE`: every anchored `seq ≤ head` must carry the
hash found at that `seq`; any anchored `seq > head` means the backup predates anchored
history and restore **refuses unless `--force`**, which appends a
`{"kind":"restore",…}` marker line followed by the restored head so the next boot's anchor
check passes and the regression stays visible. Without `--apply` restore only verifies.
With `--apply` it renames the current data directory to
`<ZTAB_DB_PATH>.pre-restore-<iso>` (never deletes it) and moves the restored directory into
place with mode `0700`. `ZTAB_DB_DRIVER=postgres` is refused with a pointer to `pg_dump`.

**Shared global limiter.** The per-process fixed window in `apps/server/src/app.ts` is
replaced by `GlobalRateLimitPort` backed by `rate_limit_counters` under the reserved id
`00000000-0000-4000-8000-000000000000`, bucket `global_requests_per_minute`, using the
two-window sliding approximation (`current + previous × (1 − elapsedFraction)`) so the
v1-documented 2× boundary burst disappears and every process sharing the database shares
the bucket. So that an agent flood cannot starve the owner's emergency controls, requests
from a verified owner count in a second bucket `global_owner_requests_per_minute` (same
reserved id, limit `ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE`, default 120). The limiter runs
the cheap owner verification of §3.16 before it picks the bucket: the sha-256 owner-token
lookup for a `ztabo_` bearer, or the session-hash lookup for the session cookies (an active,
unexpired session bound to the request's peer). Only a request that passes counts in the
owner bucket. An unverified owner-shaped request (a forged `ztabo_` bearer or session cookie)
counts in `global_requests_per_minute`, and in `failed_auth_owner_peer` once it reaches
authentication, so forged owner-shaped requests cannot drain the owner bucket and lock the
owner out (SR-25a).

**Notifications.** Off unless `ZTAB_NOTIFY_WEBHOOK_URL` is set; then
`ZTAB_NOTIFY_WEBHOOK_SECRET_FILE` (`0600`, ≥ 32 bytes) is mandatory at boot. Events:
`project.awaiting_approval`, `connection.needs_reconnect`, `project.execution_failed`
(derived status `failed`/`partially_failed` after an executor run), `executor.crashed`,
`test`. Payload (strict schema in `core/contract/notifications.ts`), never agent text, never
mail or file content, never the project name:

```json
{ "v": 1, "deliveryId": "uuid", "event": "project.awaiting_approval", "at": "…",
  "projectId": "uuid", "connectionId": "uuid",
  "counts": { "items": 12, "awaitingApproval": 12, "failed": 0 }, "status": "submitted" }
```

Headers `X-ZTAB-Delivery`, `X-ZTAB-Timestamp`, `X-ZTAB-Signature: v1=<hex HMAC-SHA256(secret,
timestamp + "." + body)>`. Deliveries live in a `notification_deliveries` outbox
(enqueued after the triggering commit; at boot a reconciler enqueues
`project.awaiting_approval` for submitted projects lacking one), are sent by an in-process
dispatcher (`apps/server/src/notifier.ts`), retried at 30 s, 2 min, 10 min, 1 h, 6 h, then
marked failed, with a 5 s timeout, no redirects followed and the response body never read.
URLs must be `https://`, or `http://` to a loopback host (a local relay). Each attempt is
audited (`notification.delivered` / `notification.failed`: delivery id, event, attempt,
HTTP status). The webhook is a nudge, not part of the trusted path: nothing it carries
authorises anything (answers v1 Open Question 8).

### 3.26 Configuration additions

Server (`core/server/config.ts`, mirrored in `.env.example`):

| Key | Default | Story |
|---|---|---|
| `ZTAB_OWNER_SETUP_CODE_FILE` | `<ZTAB_DB_PATH>/owner-setup-code` (parent must be `0700` and owned by the server uid) | US-036 |
| `ZTAB_SESSION_IDLE_MINUTES` / `ZTAB_SESSION_ABSOLUTE_HOURS` | 30 / 12 | US-039 |
| `ZTAB_PUBLIC_ORIGIN` | unset (when `https://…`: `Secure` + `__Host-` cookie, the only session cookie honoured; host added to the allowed hosts and the origin to the allowed origins) | US-039 |
| `ZTAB_DRIVE_ADAPTER` / `ZTAB_FAKE_DRIVE_CALL_LOG` / `ZTAB_FAKE_DRIVE_STATE_FILE` | `real` / unset / unset (fake only, §9) | US-042 |
| `ZTAB_CONTAINMENT_MAX_DEPTH` / `ZTAB_CONTAINMENT_MEMO_SECONDS` | 32 / 30 | US-044 |
| `ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE` | 120 | US-058 |
| `ZTAB_DRIVE_MAX_CONTENT_BYTES` / `ZTAB_DRIVE_PREVIEW_MAX_CHARS` | 5 242 880 / 20 000 | US-046 |
| `ZTAB_DRIVE_ENABLE_DOC_REPLACE` | `false` (registers `drive.files.replaceDocContent` against the real client once OA-4 confirms the mechanism) | US-051 |
| `ZTAB_OAUTH_APP_STATUS` | `testing` | US-054 |
| `ZTAB_BACKUP_DIR` | unset (backups refused with `validation`) | US-056 |
| `ZTAB_NOTIFY_WEBHOOK_URL` / `ZTAB_NOTIFY_WEBHOOK_SECRET_FILE` | unset | US-060 |

CLI (`apps/cli/src/config.ts`): `ZTAB_OWNER_TOKEN_FILE` (no default; owner commands without
it or `--owner-token-file` exit 3 with `owner_token_missing`).
Service: `ZTAB_ENV_FILE` (installer input only).

### 3.27 Deliberate exceptions to G4

Adding Drive must not change approval-binding or undo logic. It does touch the authorisation
chain, the executor, the ledger and the constraint subsystems in exactly these places, each
provider-neutral (no file under `core/server/usecases/**` gains the strings `gmail`, `drive`
or `google`, v1 §3.3):

| # | File(s) | Change | Why it cannot live in the provider folder |
|---|---|---|---|
| E1 | `core/domain/constraints.ts` | `within` kind (with `allowShared`), `containment` (with `required`) on `ConstrainableArg`, `containmentObligations` | the constraint vocabulary is shared; a fifth kind is a vocabulary change by definition |
| E2 | `core/server/containment.ts` (new), `core/server/ports.ts` | `ContainmentResolverPort` (`chain`, optional `seedFromPre`), `checkContainment(phase)`, `sharedHop` rule, memo rules, `ownerProviderCtx` (unmetered, audited) | membership needs I/O, which `core/domain` may not do |
| E3 | `core/server/usecases/projects.ts` (`proposeOperation`, `previewProject`), `read.ts` (`executeRead`), `executor.ts` | one `checkContainment` call each at the positions of §3.19; in `previewProject` it runs before the item's `captureState`/`preview` handlers | these are where the authorisation chain runs (v1 §3.5), plus the preview that gates approval |
| E4 | `core/domain/audit.ts`, `adapters/db/schema.ts` + migration | `callKind: 'resolve'` | G2 requires every outbound call to be audited with a kind |
| E5 | `core/server/registry.ts` | `DENIED_OPERATION_PATTERNS`; `assertHandlerInvariants` lets an irreversible descriptor declare `captureState` (anchor only). Capture, preview hashing and approval are already generic enough that no other file changes for this | registry invariants are global |
| E6 | `core/domain/connection.ts`, `core/server/usecases/connections.ts`, `core/server/usecases/credentials.ts`, schema + migration | `providers` on the connection and the granted-scope check at completion; issuance provider check, root resolution and canonicalisation, `containmentRequired` / `wholeDrive` | §3.17, §3.19 |
| E7 | `apps/server/src/composition.ts`, `core/domain/operations/index.ts`, `core/server/config.ts` | register the provider, route `withProviderClient('drive')`, refuse providers outside `connection.providers`, merge scope coverage, env keys | composition is the sanctioned wiring point |
| E8 | `core/server/ports.ts` (`OperationHandlers.execute`), `core/server/usecases/executor.ts` | `execute(ctx, input, pre: JsonValue \| null)`: the executor passes the pre-state it just captured and persisted (one-line change at the `execute` call); Gmail handlers ignore the third argument | `updateContent` must pin the captured head and `move` must remove the captured parents; re-reading inside `execute` would open a new race, and pinning inside `captureState` (which also runs at preview) would leave permanent pins for previews that never execute |

Untouched, and asserted unchanged by the US-053 story log: `core/domain/state-machine.ts`,
`deriveProjectStatus`, `core/server/usecases/undo.ts`, `validateApproval`/`approveProject`
binding logic, every `OperationRecordRepository` MUST-ATOMIC method, and the
`PreviewBlock` union.

---

## 4. User Stories

The v1 §4 rules apply unchanged: each story is one focused implementation session, "check
and smoke pass" means `pnpm run check` (which already includes `pnpm run e2e:web`) and
`pnpm run smoke` are both green, smoke is a moving gate that only grows, and every story
that changes the runtime path states its **smoke content at this story**. Owner rules for
every story: **zero code comments except a non-obvious `// why:`** (the
`no-code-comments` lint rule enforces it), TypeScript only, no Docker, PGlite default,
ports in 47xxx, never weaken a lint rule. Stories that state no smoke content leave the gate
unchanged; Drive runtime added in US-042..US-052 is exercised by `e2e/` and `e2e-web/` tests
until US-053 grows the smoke gate.

### Phase 5 — Owner authentication

### US-036: Owner token storage, setup-code bootstrap and the init route
**Description:** As an owner, I want the bridge to issue me an owner token through a one-time setup code only the bridge's OS user can read, so owner identity stops depending on which socket a request arrives on.

**Acceptance Criteria:**
- [ ] `core/domain/owner.ts`: zod schemas for `OwnerToken` (`id`, `tokenHash`, `createdAt`, `lastUsedAt`, `revokedAt`) and `OwnerSession`, token/setup-code format constants (`ztabo_`, `ztabs_`), and a test asserting no schema field holds a plaintext secret
- [ ] Migration adds `owner_tokens` (partial unique index: one row with `revoked_at is null`), `owner_sessions` (`session_hash` unique, `owner_token_id`, `created_at`, `last_seen_at`, `idle_expires_at`, `absolute_expires_at`, `revoked_at`, `peer`) and the single-row `owner_setup_code` (`code_hash`, `created_at`, `consumed_at`), plus audit actions `owner.initialised`, `owner.token_rotated`, `owner.session_created`, `owner.session_revoked`, `owner.reset`, `owner.auth_failed`
- [ ] `OwnerAuthRepository` port in `core/server/ports.ts` with `replaceSetupCode(hash)` and MUST-ATOMIC `initialise(codeHash, token, auditEvent)` (consumes the unconsumed matching code row, refuses when an active token exists) implemented in `adapters/db/repositories.ts`, with a PGlite round-trip test
- [ ] `owner:manage` added to `CAPABILITIES` and `CAPABILITY_MATRIX` (owner only); the matrix snapshot test is updated in the same commit
- [ ] At boot with no active owner token the server stores the code hash, writes `ZTAB_OWNER_SETUP_CODE_FILE` per §3.16 (unlink, then `O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`), refuses boot when the file's parent is not `0700` or not owned by the server uid, logs a warning naming the file and `ztab owner init`, and `/api/health` reports `ownerAuth: 'not_initialised' | 'initialised'`; tests cover a leftover file from an earlier boot and a symlink planted at the path
- [ ] `POST /api/owner/init { setupCode }`: peer guard first, sha-256 constant-time compare, failures counted in `failed_auth_owner_peer` and audited `owner.auth_failed`; returns the owner token once, audits `owner.initialised`, removes the setup-code file, and returns `conflict` once initialised
- [ ] Owner routes still accept the v1 loopback rule in this story (enforcement is US-040); tests cover init success, replay of a consumed code, wrong code, a disallowed peer and owner-bucket throttling
- [ ] **Smoke content at this story:** v1 smoke plus raw HTTP from `scripts/smoke.ts`: boot shows `ownerAuth: 'not_initialised'` → `POST /api/owner/init` with the code read from `<tmp data dir>/owner-setup-code` returns 200 and a `ztabo_` token → replaying the consumed code returns 409 `conflict` → health shows `initialised`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-037: `ztab owner init`, the server lock file and `owner:reset`
**Description:** As an owner, I want a CLI command that turns the setup code into a protected token file, and an offline reset for when I lose it, so bootstrap and recovery never require hand-written HTTP.

**Acceptance Criteria:**
- [ ] `ztab owner init --setup-code-file <path|->` requires `--owner-token-file` or `ZTAB_OWNER_TOKEN_FILE` (no default path; missing is exit 3 `owner_token_missing`), creates the parent directory `0700`, opens the token file with `wx` and `0600` **before** calling the server, writes the token, prints only the path; an existing file is `conflict` with a remedy; the setup code is never accepted as an argv value
- [ ] A server lock file `<ZTAB_DB_PATH>/.ztab-server.lock` (pid, `wx`, stale-pid takeover) is written at boot and removed at shutdown
- [ ] `pnpm run owner:reset` (`apps/server/src/owner-reset.ts`, MUST-ATOMIC `OwnerAuthRepository.reset`) refuses while the lock names a live pid and refuses under `ZTAB_DB_DRIVER=postgres` without `--force`; otherwise revokes all owner tokens and sessions in one transaction and audits `owner.reset`; the next boot writes a fresh setup code
- [ ] Tests: CLI init happy path (file mode `0600`, dir `0700`), pre-existing token file, stdin code, reset with a live lock, reset under postgres without `--force`, reset then re-init
- [ ] **Smoke content at this story:** the raw-HTTP init of US-036 is replaced by `ztab owner init --setup-code-file <tmp data dir>/owner-setup-code --owner-token-file <tmp>/owner-token` exiting 0 with a `0600` file; the raw 409 replay check stays
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-038: Owner bearer in the server, the CLI and the harnesses
**Description:** As an owner, I want every owner CLI command to authenticate with my token file, so the move away from loopback trust is proven end to end before the old rule is removed.

**Acceptance Criteria:**
- [ ] `resolveActor` in `apps/server/src/app.ts` accepts `Bearer ztabo_<uuid>_<secret>` as owner (`via: 'token'`, `authId` = token id) after the peer guard, by sha-256 constant-time compare; owner requests never consult the agent failed-auth buckets; failures count in `failed_auth_owner_peer`, which is checked after verification so a valid owner token always passes; a revoked token is `unauthorized` with no detail distinguishing unknown from wrong secret
- [ ] Matrix test: an agent bad-token flood from 127.0.0.1 that fills the agent peer bucket, then a flood of bad `ztabo_` tokens that fills `failed_auth_owner_peer`, and afterwards a valid owner token still succeeds on approve and on kill-switch engage
- [ ] A `ztab_` bearer stays an agent even if an owner cookie or owner token is also present; any other `Authorization` value is `unauthorized` (tests for both)
- [ ] `Actor` gains `{ kind: 'owner'; authId: string | null }`; the audit actor schema gains optional `authId`; a chain written before this story still verifies
- [ ] `apps/cli/src/cli.ts` declares `caller: 'agent' | 'owner' | 'any'` for every command in one table; owner commands read only `--owner-token-file` / `ZTAB_OWNER_TOKEN_FILE` (no default path) and refuse a group/other-accessible or foreign-uid file (`validation`, remedy `chmod 600`); an owner command with no configured token file exits 3 with `reason: 'owner_token_missing'`
- [ ] `any` commands send the owner token only with `--as-owner`; a test runs an `any` command with no agent token and a configured, readable owner token file and asserts (through a recording server) that no `ztabo_` bearer was sent; every command's `--json` envelope carries `actor` and human mode prints the principal used
- [ ] `ztab owner status` prints whoami plus the local token-file verdict; `GET /api/owner/whoami` added to `core/contract/routes.ts`
- [ ] `e2e/harness.ts`, `scripts/server-harness.ts` and `scripts/smoke.ts` initialise the owner through the setup code and send the owner token on every owner call; no harness relies on the loopback rule any more (a grep test fails on an owner call without credentials in `e2e/**`)
- [ ] **Smoke content at this story:** every owner step of the v1 lifecycle runs with `ZTAB_OWNER_TOKEN_FILE` set; a `chmod 644` token file makes `ztab cred list` exit 2
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-039: Web UI login with server-side sessions
**Description:** As an owner, I want to sign in to the web UI with my owner token and get a short-lived HttpOnly session, so the browser never holds the token and a stolen tab cannot outlive its session.

**Acceptance Criteria:**
- [ ] `POST /api/owner/sessions { ownerToken }` runs the peer guard first, verifies the token (failures counted in `failed_auth_owner_peer` after verification, §3.16), creates a session row storing `sha256Hex(sessionId)`, sets the cookie per §3.16 (`__Host-` + `Secure` when `ZTAB_PUBLIC_ORIGIN` is https), caps active sessions at 10, audits `owner.session_created`
- [ ] Cookie resolution only when no `Authorization` header is present (a malformed header plus a valid cookie is `unauthorized`, test): idle and absolute expiry enforced on every request, `last_seen_at` written at most once per 60 s, an expired or revoked session is `unauthorized` with `reason: 'session_expired'`; `DELETE /api/owner/sessions/current` (`owner:manage`, added in US-036) revokes and clears the cookie
- [ ] Cookie-authenticated non-`GET` requests without an allowed `Origin` and without `Sec-Fetch-Site: same-origin` are `forbidden`; the v1 `Host`, `Origin`, `Sec-Fetch-Site` and content-type checks are unchanged (tests for each, including a cross-site form post and a DNS-rebinding `Host`)
- [ ] `apps/web` gains a sign-in screen (password field, no autocomplete persistence, never written to storage), a header with session expiry and Sign out, and renders the sign-in screen on `unauthorized`; the existing "owner surface unreachable from this host" screen stays for `owner_peer_denied`
- [ ] `apps/web` still talks only through `core/client` (`credentials: 'same-origin'`); no direct `fetch` (lint)
- [ ] `e2e-web/*.spec.ts` sign in through the form with the token from the seeded token file and screenshot the sign-in screen, the signed-in header and the expired-session screen
- [ ] Verified in browser (headless Playwright gate `pnpm run e2e:web`)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-040: Remove "no bearer from loopback = owner"
**Description:** As an owner, I want every owner capability to require my token or my session, so a co-located agent that drops its bearer gets nothing (closes Audit A-1 for agents that cannot read the owner token file or the data directory).

**Acceptance Criteria:**
- [ ] `resolveActor` returns `unauthorized` (`reason: 'owner_auth_required'`, or `'owner_not_initialised'` with the setup-code remedy) for a credential-less request to any owner capability, from any peer; the peer guard still runs after a valid owner credential
- [ ] The G8 matrix test in `apps/server/src/app.test.ts` iterates every route of `API_ROUTES` whose capability admits `owner` × {none, agent bearer, revoked owner token, expired session, revoked session, disallowed peer, valid token, valid session} and asserts the code for each cell
- [ ] A-1 regression test: from 127.0.0.1 with no bearer, `POST /api/credentials` (auto + `allowHighRiskAuto`), `POST /api/projects/:id/approve` and `POST /api/keys/rotate` each return 401 and write nothing (row counts and audit head unchanged)
- [ ] A test asserts no env key or code path re-enables loopback-as-owner (`serverEnvSchema` has no such key; a grep test over `apps/server/src` for the removed branch)
- [ ] The web UI's unauthenticated first load lands on the sign-in screen, and on the setup-code remedy screen when `ownerAuth` is `not_initialised`
- [ ] **Smoke content at this story:** before the authenticated lifecycle runs, raw HTTP from `scripts/smoke.ts` on loopback with no `Authorization` header: `POST /api/credentials` and `POST /api/projects/:id/approve` each return 401 with `details.reason: 'owner_auth_required'` (asserting the server, not the CLI); separately, as a CLI-level check, `ztab cred create` with no owner token file configured exits 3 with `owner_token_missing`
- [ ] Verified in browser (headless Playwright gate `pnpm run e2e:web`)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-041: Owner token rotation, session revocation and the A-1 fix record
**Description:** As an owner, I want to rotate my token and sign out every session at once, and I want the threat model and the audit to say what is now true, so a leaked token has a remedy and the documents state exactly which part of the hole is closed and which deployment rule keeps it closed.

**Acceptance Criteria:**
- [ ] `POST /api/owner/token/rotate` (MUST-ATOMIC `OwnerAuthRepository.rotate`: revoke old token, insert new, revoke all sessions, audit `owner.token_rotated`) returns the new token once; `ztab owner rotate` writes it via temp file (`0600`) + `rename`; the old token is `unauthorized` immediately after; a cookie session gets `forbidden` (`owner_token_required`)
- [ ] `GET /api/owner/sessions`, `POST /api/owner/sessions/revoke-all` (`owner:manage`), `ztab owner sessions list|revoke-all`, and an admin-page sessions table with "Sign out everywhere" in `apps/web`
- [ ] `docs/threat-model.md`: §1 rewritten to SR-23 (owner token + session; peer guard as defense in depth; the residual is **any process that can read the bridge's data directory or the owner token file**: the bridge's own uid, and the uid that owns the token file, by default the owner's login user, which is exactly where coding agents usually run); §2 gains the cookie CSRF rule; a new section on the owner token file (no default path, `0600`, the deployment rule "never on a uid/host where agents run", web-session login with the token kept off-host as the preferred setup, rotation, `owner:reset`)
- [ ] `docs/security-audit-2026-09-24.md`: the "Pending owner acceptance" section is replaced by an A-1 fix record (problem, fix with story ids US-036..US-041, regression test files) and A-1 joins the findings table with status **`fixed for agents under a uid separate from both the bridge and the owner CLI user`**, never an unconditional `fixed`; the record states that an agent able to read the owner token file remains owner-equivalent; the blank "Accepted by" line is removed, not filled; residual risk 1 is rewritten to the SR-23 statement. No agent signs or accepts anything in that document
- [ ] `docs/http-api.md` regenerated; `README.md` and `docs/oauth-setup.md` describe `ztab owner init`, `ZTAB_OWNER_TOKEN_FILE` and the deployment rule
- [ ] Verified in browser (headless Playwright gate `pnpm run e2e:web`)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### Phase 6 — Google Drive provider

### US-042: Drive API port, fake, fixtures and provider wiring
**Description:** As a developer, I want a `DriveApiPort` with an in-memory fake, wired into composition beside Gmail, so every Drive story builds on one seam that tests can drive.

**Acceptance Criteria:**
- [ ] `adapters/google/drive-api.ts`: abstract `DriveApiPort` with `getFile`, `listFiles`, `download`, `exportFile`, `createFile`, `copyFile`, `updateMetadata` (name / add-remove parents / trashed only), `uploadContent`, `getRevision`, `downloadRevision`, `pinRevision`, plus `driveApiFromUnknown`; **no** method for any denied call of §3.20; each write method's request type admits only the allowlisted body fields of §3.20
- [ ] `adapters/google/fake/drive.ts` (`FakeDriveProvider extends DriveApiPort`) with a tree of folders and files (binary files with revision lists, md5 and `keepForever`, a 200-pin limit; native Docs with exportable text, `version`, `modifiedTime`, no downloadable revisions), `shared`, `driveId`, shortcuts, multi-parent legacy items, explicit and implicit trash, a call sink (`ZTAB_FAKE_DRIVE_CALL_LOG`), and a runtime assertion that throws on any request-body field outside the §3.20 allowlists
- [ ] Fake-only control channel: when `ZTAB_FAKE_DRIVE_STATE_FILE` is set (accepted only with `ZTAB_DRIVE_ADAPTER=fake`; boot refuses it otherwise) the fake loads its tree from that JSON file before every call and writes it back after every mutation; the file may hold `triggers` (`{ after: { method, fileId }, then: { move | edit | trash } }`), applied once right after the matching call, which gives tests a deterministic "third party acts between two executor items" window; `scripts/fake-drive-state.ts` exports `seedTree`, `moveItem`, `readItem` and `armTrigger` for smoke and e2e to mutate and inspect the tree from another process; no HTTP route exists for it
- [ ] Fixtures in `adapters/google/fake/drive-fixtures.ts`: `Agents/` root with `Reports/`, `Drafts/x`, a binary `report.md`, a native Doc, a `Shared/` folder with `shared: true`, an `Outside/` folder, a shared-drive item, an implicitly trashed file
- [ ] `core/domain/operations/drive/scopes.ts` coverage map; `core/domain/operations/index.ts` registers the `drive` provider folder; composition merges coverage maps and routes `withProviderClient('drive', …)` to the fake (`ZTAB_DRIVE_ADAPTER=fake`); the real adapter value fails boot with a clear message until US-043
- [ ] G2 test: fake Drive call count equals `google.call` event count for a scripted sequence driven through a test-only descriptor
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-043: Real Drive client, call allowlist and boot denylist
**Description:** As an owner, I want the real Drive client to be structurally unable to share, publish, watch or permanently delete, and the registry to refuse such operations at boot, so the broad `drive` scope is narrowed by code that cannot drift.

**Acceptance Criteria:**
- [ ] `adapters/google/drive-client.ts` on googleapis Drive v3 with the existing error mapping (`adapters/google/errors.ts`) and the idempotency-gated retry policy; request bodies built field by field from the §3.20 allowlists (`pinRevision` sends exactly `{ keepForever: true }`)
- [ ] dependency-cruiser rule `drive-client-only` and an ESLint `no-restricted-imports` entry: only `drive-client.ts` imports the googleapis Drive types or factory
- [ ] `adapters/google/drive-client.structure.test.ts` (TypeScript compiler API) lists every `<drive>.<resource>.<method>` call, including element-access forms, and fails unless it equals the §3.20 allowlist; it also fails on `supportsAllDrives`, `includeItemsFromAllDrives`, `corpora` or `driveId`; a planted `files['delete']` fixture proves the test catches aliasing
- [ ] `validateRegistry` uses one `DENIED_OPERATION_PATTERNS` table (§3.20) covering the Gmail suffixes and every Drive pattern; a table-driven test proves each pattern refuses boot with a fixture descriptor
- [ ] Drive probe calls (`files.list pageSize=1`, `files.get` on an absent id, `files.update` metadata on an absent id) in `adapters/google/operations/drive/probe.ts`, merged into the composition probe port; `docs/scope-matrix.md` gains a Drive table with every row `not probed`
- [ ] `ZTAB_DRIVE_ADAPTER=real` boots; a unit test drives the real client against a local stub server (the `adapters/google/fake/stub-server.ts` pattern) for error mapping and retry gating
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-044: The `within` kind and the provider-neutral containment check
**Description:** As an owner, I want to grant an agent "this folder and everything below it" and have the bridge check ancestry at proposal and again right before execution, so a file moved out of the folder after I approved is never touched.

**Acceptance Criteria:**
- [ ] `within` constraint kind (with `allowShared`) and `ConstrainableArg.containment` (with `required`) in `core/domain/constraints.ts` (E1); issuance rejects `within` on a path without `containment` (`validation`); the pure evaluator applies closed-world, absence, `required` and per-element rules to it; `containmentObligations` is pure and table-tested
- [ ] `containmentRequired` at issuance: a grant lacking `within` (with `required: true` on `absenceWidens` paths) on any containment-required path is `validation` (`containment_required`) unless `wholeDrive: true`, which is stored and audited in `credential.issued`; tests for refusal, waiver and audit
- [ ] `ContainmentResolverPort` (`chain`, optional `seedFromPre`), `checkContainment(deps, ctx, obligations, phase)` and `ownerProviderCtx` in `core/server/containment.ts` (E2) implementing the outcome table, the `sharedHop` rule for `auto` writes, and the memo rules of §3.19, with no provider string in the file
- [ ] Call sites per §3.19 (E3): propose step 7a, `executeRead`, `previewProject` (before the item's `captureState`/`preview` handlers; failure → `unavailable`; owner context), executor after capture and before the staleness check with the target leaf seeded from the pre-state; at execution every failure is `stale_target` with `reason: 'containment_changed'` and `allowStale` does not override it (test)
- [ ] `callKind: 'resolve'` in `core/domain/audit.ts` and the DB enum (E4); agent-phase resolve calls consume the credential's outbound bucket; owner-context calls are unmetered but audited (test: an agent with an exhausted bucket does not block the owner's preview)
- [ ] All tests use a fixture provider with a fixture resolver and fixture descriptors carrying a `containment` arg; a property test over generated fixture trees with moves between approval and execution asserts zero executed writes outside the roots at the final pre-call check; a planted mutant that skips the execution-phase check fails it
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-045: Drive containment resolver, root canonicalisation and CLI grammar
**Description:** As an owner, I want folder-scoped Drive grants to resolve against real Drive ancestry and to reject roots that would silently never match, so the containment check is sound on the provider that needs it.

**Acceptance Criteria:**
- [ ] Drive resolver (`adapters/google/operations/drive/containment.ts`, relation `drive.parents`): single-parent walk over `files.get(fields='id,parents,driveId,mimeType,trashed,shared')`, refusal on `driveId`, multiple parents, cycles and depth > `ZTAB_CONTAINMENT_MAX_DEPTH`, `sharedHop` computed, `seedFromPre` reading the `leaf` hop that Drive `captureState` handlers record (§3.20; first used in US-048)
- [ ] Issuance (E6, `core/server/usecases/credentials.ts`) resolves every root in the owner context: resolvable folder, not in a shared drive, canonical id stored; aliases and non-canonical ids refused (`non_canonical_root`); `shared_root` warning
- [ ] CLI grammar `:within=<id>|<id>` and `:within+shared=<id>` with `!` for required, and `ztab cred create --whole-drive`; `ztab cred create` prints containment warnings
- [ ] Property test (G9) against the Drive fake with a test-only write descriptor backed by `updateMetadata`: random trees, random grants, random moves of files **and of ancestor folders** between approval and execution; zero executed writes outside the roots at the final pre-call check; `auto` writes below a shared hop refused unless `allowShared`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-046: Drive read operations
**Description:** As an agent, I want to list a folder, read file metadata and read file content through the bridge, so I can work with documents under the same audit and constraints as mail.

**Acceptance Criteria:**
- [ ] Descriptors `drive.files.list`, `drive.files.get`, `drive.files.readContent` per §3.20 (`readOnly: true`, R scope, constrainables with `containment`)
- [ ] `files.list` accepts no `q`: the handler authors the query from `parentId`, `includeTrashed`, `nameContains`, `mimeType` and `modifiedAfter` through `driveQueryLiteral` (escaping table-tested, including `'`, `\` and `or`-injection strings) and post-filters each page to items whose `parents` contain `parentId`; a test proves an input with an extra `q` field is `validation` (strict schema) and that injection strings in `nameContains` stay literal
- [ ] `files.readContent`: download for binary, export for native types with the §3.20 defaults, `validation` for folders and shortcuts, download aborted past `ZTAB_DRIVE_MAX_CONTENT_BYTES` with `validation` (never truncated); `utf8`/`base64` encoding by type
- [ ] `parentId`/`includeTrashed` carry the `absenceWidens` metadata and every ⊂ arg is containment-required; issuing `drive.files.list` without `parentId!:within=…` is `containment_required` (test)
- [ ] CLI: `ztab drive ls|get|read` (`--out` writes `0600` with `wx`), all `--json`; the generic `ztab read drive.files.get --input …` works too
- [ ] e2e `e2e/drive-reads.test.ts` against the fake: within pass, outside-root `constraint_violation` (exit 20), shared-drive item refused, oversize content refused
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-047: Connections bound to a provider set
**Description:** As an owner, I want my Drive grant to be a separate connection from my Gmail grant, so a Gmail agent's connection holds no Drive authority and re-consenting one never interrupts the other.

**Acceptance Criteria:**
- [ ] `GoogleConnection.providers: string[]` (non-empty, each in `OPERATION_PROVIDER_IDS`, which now includes `drive`) with a migration backfilling `['gmail']`
- [ ] `POST /api/connections/start { label, providers }`; `startConnection` requests the minimal covering set over descriptors whose provider is in `providers` only; reconnect keeps `providers`; a unit test proves a `gmail`-only connect never requests a Drive scope and a `drive`-only connect requests exactly `drive` plus `userinfo.email`
- [ ] `completeConnection` and reconnect refuse (`validation`, `scopes_not_granted`) when the granted scopes do not cover every requested provider's minimal covering set (granular-consent test with the OAuth stub dropping `drive`)
- [ ] `withProviderClient(provider, …)` in `apps/server/src/composition.ts` refuses with `forbidden` (`provider_not_in_connection`) when `provider ∉ connection.providers`; unit test with a Gmail-only connection asking for `drive`
- [ ] A test pins `include_granted_scopes: false` in `adapters/google/oauth.ts`
- [ ] `issueCredential` refuses (`validation`, naming the operation and the connection's providers) any grant whose provider is not in `connection.providers`
- [ ] `ztab google connect --provider` (repeatable, default `gmail`); `ztab google list` and the web connection list show providers; `ztab google disconnect` lists other active connections of the same `accountEmail` and warns that Google may revoke them too (OA-7)
- [ ] `adapters/db/seed.ts` seeds the fake connection with `providers: ['gmail', 'drive']` so earlier Drive e2e tests keep passing, and a Gmail-only fake connection for the refusal tests
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-048: Rename, move, trash and untrash with restore-by-set undo
**Description:** As an owner, I want Drive metadata changes to be exactly reversible, so a misfiled batch of documents is one command away from where it was.

**Acceptance Criteria:**
- [ ] E8: `OperationHandlers.execute(ctx, input, pre: JsonValue | null)` in `core/server/ports.ts` and the one-line executor change passing the persisted pre-state; Gmail handlers unchanged (they ignore the argument); a test proves the executor passes exactly the persisted pre-state
- [ ] Descriptors and handlers for `drive.files.rename`, `drive.files.move`, `drive.files.trash`, `drive.files.untrash` per §3.20; `captureState` stores the absolute `{ name, parents, trashed, explicitlyTrashed, leaf }`, undo restores by explicit set, never by inverse delta
- [ ] `move` computes `removeParents` from `pre.parents` (E8), not from the agent's input or a re-read; moving a folder into its own descendant surfaces Google's refusal as `provider_error`
- [ ] Trash undo = untrash then parents by set; untrash undo = trash then parents by set; `untrash` of an implicitly trashed item is `validation` (`wrong_target_kind`); a test trashes a file that was also moved and asserts both are restored; trashing a folder previews its direct-child count and the 30-day trash horizon
- [ ] `trash` is `riskClass: 'high'` (auto requires `--allow-high-risk-auto`, test); an `auto` move into `Shared/` is `shared_destination` unless `allowShared` (test)
- [ ] Previews per §3.21 with provider-origin markers; a test asserts no Drive preview puts a file name into a `diff` or `count` label
- [ ] Property test (G10): 200 generated rename/move/trash/untrash sequences on the fake, including implicitly trashed items, project undo restores exact `name`/`parents`/`trashed` for every file
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-049: Create (with conversion) and copy with guarded compensation
**Description:** As an agent, I want to create new documents, including Google Docs converted from markdown, inside my folder, so I can deliver work the owner reviews in Drive.

**Acceptance Criteria:**
- [ ] `drive.files.create`: `reversible: true`, `undoReversible: false`, `idempotent: false`; `captureState` snapshots same-name files in the destination; request body limited to `name`, `parents`, `mimeType`; `convertTo: 'document'` from `text/markdown`, `text/html`, `text/plain`; a timeout or 5xx lands in `failed` with `uncertain_outcome` (v1 US-018 rule)
- [ ] `drive.files.copy`: same flags; folders refused with `validation`; request body limited to `name`, `parents` (the fake's allowlist assertion is exercised by a test that tries `writersCanShare`)
- [ ] e2e grants constrain every present constrainable arg (`parentId!:within=…`, `name~=.+`, `mimeType=…`, `convertTo=document`); a test proves a grant that omits `name` makes a create with `name` fail `unconstrained_present`
- [ ] Undo trashes the created file only when `version` and `md5Checksum` (or `modifiedTime` for native files) still match the result, it is still in the original parent and not trashed; otherwise `undo_failed` naming the guard; never a delete
- [ ] Previews per §3.21: proposed name and content in the untrusted lane, capped at `ZTAB_DRIVE_PREVIEW_MAX_CHARS` with the truncation marker and sha-256; binary content as size and hash only; shared destination flagged
- [ ] CLI `ztab drive create|copy` with `--from-file` (including `-`), `--client-ref`
- [ ] e2e: create markdown→Doc inside `Agents/Drafts`, a create into `Outside/` denied at proposal (exit 20), undo trashes the untouched file, undo after a third-party edit fails with `undo_failed`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-050: New content revision for binary files with pinned-revision undo
**Description:** As an owner, I want an agent to save a new version of an existing file and to undo it byte-exactly, so revising documents carries no risk of losing the previous content.

**Acceptance Criteria:**
- [ ] `drive.files.updateContent` per §3.20: `captureState` records `headRevisionId`, `md5Checksum`, `size`, `mimeType`, `parents`, `trashed`, `leaf`; `execute(ctx, input, pre)` pins `pre.headRevisionId` (`keepForever: true`), uploads with `Content-Type: pre.mimeType`, asserts the `mimeType` is unchanged, and returns `pinnedRevisionId`, the new head and md5
- [ ] A pin failure, including the fake's 200-pin limit, aborts before the upload (`provider_error`, `pin_failed`) and the fake records no upload call (test)
- [ ] `undo(pre, result)` follows §3.20 exactly: `modified_since` guard, pin current head, download the pre-revision, md5 check (`revision_md5_mismatch`, `revision_missing`), upload with `pre.mimeType`, mimeType assertion, return the new head; undo-of-undo restores the agent's version through the same handler
- [ ] Targets larger than `ZTAB_DRIVE_MAX_CONTENT_BYTES`: preview `unavailable`, execution `validation` (`content_too_large`)
- [ ] Native Google file targets: preview `unavailable` with the remedy, execution `validation` (`reason: 'wrong_target_kind'`)
- [ ] Staleness: a third-party revision between preview and execution fails the item with `stale_target` (approval mode)
- [ ] Property test (G10): 200 generated byte payloads, update → undo restores identical md5; undo → undo-of-undo restores the agent's md5
- [ ] CLI `ztab drive update-content`; preview shows current and proposed excerpts in the untrusted lane plus trusted byte/line counts
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-051: Replace Google Doc content (irreversible, approval-only)
**Description:** As an owner, I want an agent to be able to propose new content for an existing Google Doc that only I can approve, with the bridge saying plainly that it cannot be undone, so I get the capability without a fake safety net.

**Acceptance Criteria:**
- [ ] Registry relaxation (E5) in `assertHandlerInvariants` (`core/server/registry.ts`), the only shared file this story changes: a `reversible: false` descriptor may declare `captureState`, never `undo`; tests prove `undo` on an irreversible descriptor still refuses boot and that `undoOperation` returns `not_reversible`
- [ ] `drive.files.replaceDocContent`: `reversible: false`, `riskClass: 'irreversible'`, `idempotent: false`, `captureState` as the staleness anchor of §3.20; accepted only for `application/vnd.google-apps.document` targets (`wrong_target_kind` otherwise)
- [ ] `auto` issuance refused with `not_reversible`; an `auto` credential row inserted out of band gets `approval_required` at submit (v1 US-023 pattern)
- [ ] An edit to the Doc between preview and execution fails with `stale_target`; `--allow-stale` lets the owner proceed and the audit records it
- [ ] Preview: current exported text excerpt and proposed content in the untrusted lane, an explicit trusted `text` block "Cannot be undone by the bridge; recovery is Docs' File → Version history", `version`/`modifiedTime` in the resource meta; the result records `version`/`modifiedTime` before and after
- [ ] The descriptor carries `scopes` marked **(verify)** in the catalog; until OA-4 confirms the mechanism the descriptor is registered only when `ZTAB_DRIVE_ADAPTER=fake` or `ZTAB_DRIVE_ENABLE_DOC_REPLACE=true`, and `docs/scope-matrix.md` records that gate
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-052: Drive previews, containment editing and shared-folder warnings in the web UI
**Description:** As an owner, I want Drive approvals to read well in the browser and to grant folder-scoped credentials there, so reviewing an agent's document work is as easy as reviewing mail triage.

**Acceptance Criteria:**
- [ ] The project detail page renders Drive previews from the existing `PreviewBlock` renderer: provider-origin names styled as such, folder paths, `shared: yes` as a warning badge, untrusted content in a monospace, whitespace-preserving, collapsible block that cannot render markup, with the truncation marker visible
- [ ] Grouping by operation type works for mixed Gmail + Drive projects; the irreversible `replaceDocContent` item shows the "cannot be undone" notice beside its reject checkbox
- [ ] Credential form: a `within` editor (root ids, `required` toggle, `allowShared` toggle with an explanation that undo cannot un-disclose) offered only on paths with `containment`, a "whole Drive" checkbox with a warning, inline `shared_root` / `containment_required` / `non_canonical_root` / `absence_widens_without_required` messages from the issue response, and the provider check from US-047 surfaced as a field error
- [ ] Connection list shows `providers`; the `needs_reconnect` banner names the provider
- [ ] `e2e-web/drive-ui.spec.ts` seeds a Drive project (create, update-content, move, replaceDoc) on the fake and screenshots the detail page, the truncated-content block and the credential form with a `within` constraint
- [ ] Verified in browser (headless Playwright gate `pnpm run e2e:web`)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-053: Drive end-to-end smoke, G4 record and Drive threat model
**Description:** As a developer, I want the runtime gate to drive a full Drive lifecycle and the docs to state the Drive risks, so Drive regressions turn the gate red and the owner knows what the broad scope implies.

**Acceptance Criteria:**
- [ ] The smoke server boots with `ZTAB_DRIVE_ADAPTER=fake` and `ZTAB_FAKE_DRIVE_STATE_FILE=<tmp>/drive-state.json`; `scripts/smoke.ts` mutates and inspects the tree only through `scripts/fake-drive-state.ts` (US-042)
- [ ] **Smoke content at this story:** the v1 Gmail lifecycle plus a Drive phase on the fake. Issue an `approval` credential bound to a `['drive']` connection with the complete grant below (closed world: every present constrainable arg is constrained) → create (markdown → Doc) + `updateContent` on `report.md` + move `Drafts/x` → `Reports/` + a create into `Outside/` asserting exit 20 → submit → preview → `armTrigger({ after: { method: 'uploadContent', fileId: <report.md> }, then: { move: { id: <Drafts/x>, to: <Outside> } } })` via the state file (items execute in order: create, `updateContent`, move) → approve with `--expect-hash --wait` → assert the move item ends `stale_target` (`containment_changed`) while create and `updateContent` executed → project undo → `readItem` asserts `report.md` has its original md5, the created Doc is trashed, and `Drafts/x` is still where the third party put it (the bridge never touched it)
- [ ] The smoke grant, verbatim in `scripts/smoke.ts`:
  `drive.files.create:parentId!:within=<Agents>`, `drive.files.create:name~=.+`,
  `drive.files.create:mimeType=text/markdown`, `drive.files.create:convertTo=document`,
  `drive.files.updateContent:fileId!:within=<Agents>`,
  `drive.files.move:fileId!:within=<Agents>`, `drive.files.move:newParentId!:within=<Agents>`
- [ ] Smoke ledger invariants include Drive: zero executed Drive writes without an authorisation record (G1); fake Drive calls including `resolve` equal `google.call` events (G2)
- [ ] Story log lists every file touched by Phase 6 outside the two Drive provider folders and checks it against §3.27; a structural test asserts `core/server/usecases/**` still contains no `gmail`/`drive`/`google` string and `PreviewBlock` kinds are unchanged
- [ ] `docs/threat-model.md` gains a Drive section: broad `drive` ceiling and how it is narrowed (client allowlist, boot denylist, body allowlists, mandatory `within`), sharing, publishing, watch channels and comment mentions as exfiltration paths, shared destinations refused under `auto` and undo's inability to un-disclose, containment TOCTOU with the ancestor-memo and check-to-call residuals, file content as prompt-injection surface, irreversible Doc replace
- [ ] `docs/oauth-setup.md` documents enabling the Drive API and connecting with `--provider drive`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### Phase 7 — Operations, packaging and agent ergonomics

### US-054: `ztab doctor` preflight
**Description:** As an owner, I want one command that tells me whether the bridge is safe and healthy to leave running, so a dying refresh token or a misplaced anchor file shows up before an agent hits it.

**Acceptance Criteria:**
- [ ] `preflight_failed` added to `ERROR_CODES` with HTTP 503 and exit 33 in `core/contract/http-status.ts`; `ops:manage` added to `CAPABILITIES` and `CAPABILITY_MATRIX` (owner only) with the matrix snapshot updated
- [ ] `GET /api/owner/doctor` (`ops:manage`) implements every server check of §3.25 in `core/server/usecases/doctor.ts` with injected filesystem facts (mode, owner uid, `st_dev`) supplied by an adapter, and reports the server's own uid only to a loopback peer; no check returns a secret or a token-shaped value (schema test)
- [ ] CLI checks `owner.token_file` and `owner.token_isolation` (§3.25): table-driven tests for "token file owned by the server's uid" and "agent token configured in the same environment" (both `warn`, remedy citing SR-23)
- [ ] `refreshTokenIssuedAt` column (migration backfills `createdAt`), set on complete and reconnect; `ZTAB_OAUTH_APP_STATUS` env; the age check warns at 5 days and fails at 7 in `testing`, naming the expiry date and both remedies
- [ ] `ztab doctor [--strict]`: local checks always, server checks when owner-authenticated, one envelope, exit 0 / 33 per worst status; human mode prints a table with remedies
- [ ] Table-driven tests per check and status
- [ ] **Smoke content at this story:** `ztab doctor --json` on the smoke server exits 0 with `oauth.client`, `backups` and `owner.token_isolation` as `warn` (smoke runs server and owner CLI as one uid); `ztab doctor --strict` exits 33
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-055: Service templates and an idempotent installer
**Description:** As an owner, I want to install the bridge as a macOS LaunchAgent or a Linux user service with one dry-run-first command, so it survives reboots without me hand-editing plists.

**Acceptance Criteria:**
- [ ] `ops/launchd/zero-trust-ai-bridge.plist.template` (`RunAtLoad`, `KeepAlive`, `WorkingDirectory`, logs under `~/Library/Logs/zero-trust-ai-bridge/`) and `ops/systemd/zero-trust-ai-bridge.service.template` (user unit, `EnvironmentFile`, `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths` for `ZTAB_DB_PATH` and `ZTAB_BACKUP_DIR`, `PrivateTmp`)
- [ ] `pnpm run start` script; `scripts/service.ts` with `install|uninstall|status`, `--platform darwin|linux` (default: host), `--label`, `--env-file`; dry-run by default prints the rendered file, a diff and the commands; `--apply` writes and reloads only when content changed (second `--apply` is a no-op)
- [ ] The installer refuses an env file that is not `0600` or not owned by the current uid, and refuses an env file inside the repository; the rendered files never contain `ZTAB_MASTER_KEY`
- [ ] Tests render both templates (snapshot) and run install/uninstall/status through injected fs/exec fakes; a test asserts no test file spawns `launchctl` or `systemctl`
- [ ] README "Running as a service" section
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-056: Backups from the running bridge
**Description:** As an owner, I want a verified backup taken from the running bridge with one command, so I always have a restorable copy whose audit head is anchored.

**Acceptance Criteria:**
- [ ] `POST /api/owner/backups` / `GET /api/owner/backups` (`ops:manage`) and `ztab backup create|list` per §3.25: PGlite `dumpDataDir('gzip')`, manifest with `archiveSha256`, `auditHead`, `migrationsHead`, `masterKeyKid`, anchor copy, `0700`/`0600` modes, head appended to the anchor, audit `backup.created`; `postgres` driver refused with `validation`; `ZTAB_BACKUP_DIR` unset refused with `validation`
- [ ] The manifest schema lives in `core/contract/backup.ts` and is strict; a test asserts the master key, `ZTAB_MASTER_KEY` and any token-shaped value never appear in a backup directory
- [ ] The doctor `backups` check reads the newest manifest
- [ ] Tests: backup while a project executes yields a chain that verifies to `manifest.auditHead`; archive hash recorded matches the file; a second backup in the same second gets a distinct directory
- [ ] **Smoke content at this story:** `ztab backup create` on the smoke server exits 0, `ztab backup list --json` shows it, and the anchor file's last line equals the manifest head
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-057: Verified offline restore and the anchor restore marker
**Description:** As an owner, I want a restore that refuses an unverifiable or rolled-back ledger, so recovery never silently rewrites audited history.

**Acceptance Criteria:**
- [ ] `pnpm run restore -- --from <dir> [--apply] [--force]` (`apps/server/src/restore.ts`): refuses while the server lock names a live pid; verifies the archive hash, opens and migrates a temp copy, `verifyChain` must reach `manifest.auditHead`; anchor comparison per §3.25 with refusal on anchored `seq > head` unless `--force`, which appends the restore marker and head
- [ ] `--apply` renames the current data directory to `<ZTAB_DB_PATH>.pre-restore-<iso>` and moves the restored one into place (`0700`); nothing is deleted
- [ ] `syncAuditAnchor` and the doctor `anchor` check understand the restore marker line; a test boots after a forced restore and passes, and boots after an unforced truncation and fails as before
- [ ] Tests: round trip (backup → mutate → restore → chain and rows equal the backup), tampered archive refused, wrong master key refused, older-than-anchor refused, forced restore recorded
- [ ] **Smoke content at this story:** after the US-056 backup step, stop the server, `pnpm run restore -- --from <backup>` (verify only) exits 0
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-058: Shared DB-backed global request limiter
**Description:** As an owner, I want the global request limit shared across every process using the database and free of the 2× boundary burst, so the limit means what it says (closes v1 residual risk 2).

**Acceptance Criteria:**
- [ ] `GlobalRateLimitPort` in `core/server/ports.ts`, implemented in `adapters/db/rate-limit.ts` on `rate_limit_counters` under the reserved id and bucket of §3.25 with the sliding approximation
- [ ] `globalRequestLimitMiddleware` in `apps/server/src/app.ts` calls the port; the in-process counter is deleted
- [ ] Verified owner requests count in `global_owner_requests_per_minute` (`ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE`, §3.25); unverified owner-shaped requests count in the global bucket; tests: an agent flood that exhausts the global bucket leaves a valid owner token able to engage the kill switch and approve, and 200 forged-cookie and 200 forged `ztabo_` requests leave a valid owner approve and a valid session `whoami` working
- [ ] Tests: two `buildApp` instances on one database share the bucket; the boundary-burst case that previously allowed 2× is now bounded by the limit; the limiter fails closed (`rate_limited`) if the counter write fails
- [ ] `/api/health` reports `globalLimiter: 'shared'`; `docs/threat-model.md` §7 and `docs/security-audit-2026-09-24.md` residual risks drop the per-process statement
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-059: Real-Postgres test lane without Docker
**Description:** As a developer, I want an opt-in lane that runs migrations, the repository suite and the cross-process contention test against a real Postgres binary, so the `postgres` driver stops being unproven (phase-1 audit §9 item 6).

**Acceptance Criteria:**
- [ ] An embedded Postgres npm package (binaries shipped as npm packages, e.g. `embedded-postgres`; no Docker, no system install, no daemon left running) added as a dev dependency after a license and `minimumReleaseAge` check; any lifecycle script it needs is allowlisted explicitly with a justification in `package.json`
- [ ] `scripts/test-postgres.ts` (`pnpm run test:postgres`): temp data dir, ephemeral port in 47400-47499, random password, starts Postgres, runs `db:migrate`, runs a `postgres` vitest project, always stops Postgres and removes the temp dir
- [ ] The repository suite is factored into `adapters/db/repository-suite.ts` and run by both the existing PGlite test and `adapters/db/repositories.postgres.test.ts`
- [ ] The lane runs the SEC-16 contention test with two child processes executing the same project (exactly one runs, the other gets `conflict`) and the US-058 shared limiter across two processes
- [ ] Not part of `pnpm run check` (it is excluded from the default vitest projects); knip knows the script; README documents it
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-060: Approval and failure notifications over a signed webhook
**Description:** As an owner, I want a ping when a project awaits my approval, a connection needs reconnecting or an execution fails, so I stop polling `ztab project list --status submitted`.

**Acceptance Criteria:**
- [ ] `notification_deliveries` outbox migration; `NotifierPort.enqueue(event)` in `core/server/ports.ts`; calls added after commit in `submitProject` (approval items present), connection access on `invalid_grant`, and the executor's terminal status update; boot reconciler for submitted projects without a delivery
- [ ] Strict payload schema in `core/contract/notifications.ts` per §3.25; a test asserts no field can carry project name, note, operation input, mail or file content
- [ ] `apps/server/src/notifier.ts` dispatcher: HMAC signature headers, 5 s timeout, no redirects, body not read, backoff 30 s / 2 min / 10 min / 1 h / 6 h then `failed`; audit `notification.delivered` / `notification.failed` without the secret
- [ ] Config: URL must be https or loopback http; secret file mandatory, `0600`, ≥ 32 bytes, else boot refuses; off by default
- [ ] `ztab notify test` / `POST /api/owner/notifications/test`
- [ ] Tests with a local receiver on an ephemeral 47xxx port verifying signature, retries, give-up and audit; a test proves an approval works identically with the webhook down
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-061: Agent guide and Claude Code skill template, kept honest by CI
**Description:** As an agent author, I want a guide and a ready-to-copy skill that teach the ztab flow with examples that are proven to work, so agents use the bridge correctly from their first session.

**Acceptance Criteria:**
- [ ] `docs/agents/README.md`: what a credential is and that the owner issues it, the read → project → propose/batch → submit → wait loop, `clientRef` idempotency, JSONL batches, `--wait`, and an exit-code table with the action for each (20 narrow the input, 21 wait for the owner, 22 re-preview is owner work, 24 back off, 27 tell the owner to reconnect, 29 re-read and re-propose), Gmail and Drive examples, an owner-side section showing complete closed-world Drive grants (every present constrainable arg constrained, `within` required), and the rules that an agent never asks for or reads the owner token and never passes `--as-owner`
- [ ] `docs/agents/skill/SKILL.md` with frontmatter (`name: zero-trust-ai-bridge`, a trigger-oriented `description`) and the same flow condensed for an agent context window
- [ ] Every example is a fenced block with info string `sh ztab-example`; lines `# capture: NAME=<json path>` and `# expect-exit: <n>` are the only annotations
- [ ] `e2e/agent-guide.test.ts` extracts every example from both files, boots a bridge with Gmail and Drive fakes and a pre-issued credential, runs each block in order with captures substituted, asserts exit codes, and fails on an unannotated block or a command that is not a registered `ztab` command
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-062: Two accounts end to end
**Description:** As an owner, I want proof that credentials bound to one Google account can never touch another, so adding a second account is safe.

**Acceptance Criteria:**
- [ ] Composition creates fakes per connection id (Gmail and Drive), so two seeded connections have disjoint mailboxes and trees; `adapters/db/seed.ts` can seed `personal` (gmail, drive) and `second` (gmail)
- [ ] `e2e/multi-connection.test.ts`: a credential on `personal` reading a message id that exists only in `second` gets `not_found` and the `second` fake records zero calls; project undo on `personal` never calls `second`; `needs_reconnect` on `personal` leaves `second` working; reconnect of `personal` with `second`'s account email is refused (`validation`, existing guard); `ztab google probe --connection` targets only the named connection
- [ ] Issuance refuses a grant for a provider the bound connection lacks (US-047) in the two-account setup
- [ ] Web admin page lists both connections with their providers and statuses (asserted in the existing admin e2e-web spec)
- [ ] Verified in browser (headless Playwright gate `pnpm run e2e:web`)
- [ ] `pnpm run check` and `pnpm run smoke` pass

---

## 5. Phase 8 — Second whole-system audit (process)

No user stories; this is a gate between Phase 7 and pointing `auto` Drive credentials at the
owner's real Drive (SR-18 requires an audit when a provider or interface is added).

**Scope.** Everything merged since `docs/security-audit-2026-09-24.md`: owner
authentication (token, setup code, sessions, cookie CSRF, rotation, reset, owner throttling
and the token-file deployment rule), connection providers, the Drive provider and every
Drive descriptor, the client allowlist and body allowlists, the `within` constraint and its
call sites, the §3.27 exceptions (including E8), the registry relaxation, doctor, service installer,
backup/restore, shared limiter, Postgres lane, notifications, the agent guide, and
regressions in every v1 subsystem those touched.

**Auditors** (independent of the implementing agent and of each other; each gets the PRDs,
the threat model, the previous audits and the tree, not the implementers' notes):

| Role | Focus | Output |
|---|---|---|
| Security A and Security B (different model families) | owner auth bypass, session fixation/CSRF, setup-code race, containment TOCTOU, sharing exfiltration paths, denylist completeness, webhook leakage, backup/restore integrity, secrets in logs, doctor output | findings with severity, exploit sketch, file:line |
| Correctness | state machine and executor interaction with containment and the registry relaxation, undo exactness for Drive, restore marker semantics, limiter math, outbox reconciliation | findings + failing test where possible |
| Test quality | coverage of every SR, plus **mutation probes**: planted mutants that each must be killed by the suite — drop the peer guard after owner auth; accept an expired session; skip the execution-phase containment check; treat `containment_unresolved` as pass; let `allowStale` override containment; remove one Drive denylist pattern; add `published: true` to the `pinRevision` body; forward a raw `q` to `files.list`; let an `any` command fall back to the owner token; let agent failed-auth floods throttle owner requests; accept a Drive grant without `within`; allow an `auto` write below a shared hop; include `project.name` in a webhook payload; skip `md5` verification in binary undo; let restore accept anchored `seq > head` without `--force` | kill matrix, surviving mutants as findings |
| UX (CLI + web) | `ztab` human and `--json` output for every new command, error remedies, the sign-in and Drive approval screens; screenshots from the headless Playwright gate at 1366×900 and 390×844 | annotated screenshots under `artifacts/screenshots/system-audit-2/`, findings |

**Arbiter.** One reviewer reconciles duplicates, assigns final severity and disposition
(`fix`, `accept-proposed`, `reject` with reason), and writes the findings table.

**Remediation.** The implementing agent fixes every `fix` finding with one regression test
each (a surviving mutant counts as fixed when a test now kills it), re-runs both gates and
the Postgres lane, and updates the threat model where a control changed.

**Report.** `docs/audits/system-audit-2.md` with the same shape as
`docs/security-audit-2026-09-24.md`: scope, method, findings table (id, severity, area,
status, fix, regression test file), mutation kill matrix, UX screenshot index, residual
risks. Findings proposed for acceptance go into a "Pending owner acceptance" section with a
blank acceptance line; **only the owner fills it**.

**Done when:** zero open critical/high findings that are neither fixed nor accepted by the
owner in writing; 100% of the listed mutation probes killed; `pnpm run check`,
`pnpm run smoke` and `pnpm run test:postgres` green; threat model and README current.

---

## 6. Functional Requirements

v1 FR-1..FR-45 remain, except as superseded in §0.

**Owner authentication**
- FR-46: Every capability that admits `owner` requires a valid owner token (`Bearer ztabo_…`) or a valid owner session cookie; a request with neither is `unauthorized` from every peer. No configuration restores loopback-as-owner. (Supersedes FR-38's second clause.)
- FR-47: The socket-derived peer guard (`ZTAB_OWNER_ALLOW_REMOTE`, `ZTAB_OWNER_PEER_ALLOWLIST`) still applies after owner authentication, as defense in depth. (FR-39 kept.)
- FR-48: A request carrying an agent bearer (`ztab_…`) is always an agent, whatever else it carries; a request carrying any `Authorization` header is never authenticated by cookie.
- FR-49: The owner token is issued once through a one-time setup code written by the server to a `0600` file (`O_EXCL | O_NOFOLLOW`, parent `0700` and owned by the server uid), whose sha-256 is stored in the database and consumed atomically by `ztab owner init`; the server stores only `sha256Hex` of the owner token; at most one owner token is active.
- FR-50: The CLI reads the owner token only from an explicitly configured file (`ZTAB_OWNER_TOKEN_FILE` or `--owner-token-file`; no default path), refuses group/other-accessible or foreign-uid files, sends it on `owner` commands and on `any` commands only with `--as-owner`, and reports the principal used.
- FR-50a: Owner authentication never consults the agent failed-auth buckets; failed owner attempts are counted in `failed_auth_owner_peer` after a cheap verification, so a valid owner credential is never `rate_limited` by failed-auth throttling.
- FR-51: Web sessions are server-side rows keyed by the sha-256 of a random id, carried in an HttpOnly, SameSite=Strict cookie (`Secure` + `__Host-` prefix under an https public origin), with idle and absolute expiry, logout, revoke-all and a cap of 10.
- FR-52: Owner token rotation revokes the old token and every session atomically; `owner:reset` (server stopped) revokes everything and returns the bridge to setup-code bootstrap.
- FR-53: Without an initialised owner token the server boots, serves agent routes, refuses owner routes with `reason: 'owner_not_initialised'` and the remedy, and reports `ownerAuth` in `/api/health`.

**Connections and Drive**
- FR-54: A connection carries a non-empty `providers` set; connect requests the minimal covering set over that set's descriptors only and completion refuses a grant that does not cover it; issuance refuses grants outside the set; `withProviderClient` refuses providers outside it.
- FR-55: The Drive provider holds `drive` (writes) / `drive.readonly` (reads) and narrows in the bridge; the minimal covering set for a Drive connection is `drive`.
- FR-56: The registry contains the eleven Gmail operations of v1 §3.11 and ten Drive operations of §3.20, plus `drive.files.replaceDocContent` when `ZTAB_DRIVE_ADAPTER=fake` or `ZTAB_DRIVE_ENABLE_DOC_REPLACE=true`. (Supersedes FR-35.)
- FR-57: Every Drive call outside the explicit client allowlist of §3.20 is structurally impossible (only `drive-client.ts` reaches googleapis Drive; an AST test pins its call set); permanent delete, empty trash, revision delete/update, permissions, access proposals, shared-drive management, watch/changes/channels, comments/replies and generic metadata update are additionally refused at registry boot; every write request body is built from a field allowlist.
- FR-58: The constraint vocabulary is `exact`, `one_of`, `pattern`, `range` and `within`; `within` is legal only on arguments whose descriptor declares a `containment` relation, and is mandatory (with `required` on `absenceWidens` paths) on every containment-required argument unless the owner sets the audited `wholeDrive` waiver. (Supersedes FR-13's vocabulary sentence.)
- FR-59: `within` is evaluated at proposal and read, re-checked at preview before any preview handler fetches content, and re-evaluated at execution after capture and before the call; an execution-time failure is `stale_target` (`containment_changed`) and is never overridden by `allowStale`. `auto` writes whose chain contains a shared folder are refused unless the constraint sets `allowShared`.
- FR-60: Containment resolution is closed-world and fail-closed (unresolvable, shared-drive, multi-parent, cyclic or too-deep chains deny); every hop is an audited `google.call` with `callKind: 'resolve'`, charged to the credential's outbound bucket for agent phases and unmetered for owner phases (issuance, preview); roots are stored as canonical ids.
- FR-61: Drive `files.list` accepts no agent-authored query: the bridge composes the query from typed, escaped fields under a mandatory parent clause and post-filters results by parent.
- FR-62: Drive content reads and writes are capped by `ZTAB_DRIVE_MAX_CONTENT_BYTES`; oversize content fails with `validation`, never truncation.
- FR-63: Drive metadata undo restores captured `name`/`parents`/`trashed` by explicit set; binary content undo restores the pinned pre-revision byte-exactly with the captured `mimeType`, verified by md5; create and copy undo trash the created file only while unchanged; no Drive compensation deletes. `execute` receives the captured pre-state (§3.27 E8).
- FR-64: An irreversible descriptor may declare `captureState` solely as a staleness anchor; it may never declare `undo`. `drive.files.replaceDocContent` is irreversible and approval-only.
- FR-65: Drive previews use only the v1 `PreviewBlock` kinds; names are provider-origin, content and agent-supplied names are untrusted, capped with an explicit truncation marker and hash.
- FR-66: `ztab drive …` commands cover every Drive operation, all with `--json` and taxonomy exit codes.

**Operations and ergonomics**
- FR-67: `ztab doctor` reports the checks of §3.25 as one envelope and exits 33 (`preflight_failed`) on any `fail` (or `warn` with `--strict`).
- FR-68: `pnpm run service` installs, uninstalls and reports a LaunchAgent or systemd user unit, dry-run by default, idempotent with `--apply`, secrets only in a `0600` env file.
- FR-69: Backups of the PGlite data directory are taken from the live server with a manifest MAC and anchor copy; restore runs offline, verifies the manifest MAC, archive hash, chain and anchor, refuses rollback past anchored history without `--force`, and never deletes the previous data directory.
- FR-70: The global request limit is a shared DB-backed sliding-window bucket, with a separate bucket for owner-credentialed requests.
- FR-71: `pnpm run test:postgres` runs migrations, the repository suite, the cross-process contention test and the shared limiter against an embedded Postgres binary, outside `pnpm run check`.
- FR-72: An optional HMAC-signed webhook notifies project-awaiting-approval, connection-needs-reconnect, execution-failed and executor-crashed events with a minimal payload, retried with backoff and audited.
- FR-73: `docs/agents/README.md` and `docs/agents/skill/SKILL.md` exist and every example in them runs in CI against the fakes.
- FR-74: Credentials bound to one connection can neither read nor write through another; fakes are per connection.
- FR-75: Ports remain in 47xxx (the Postgres lane uses 47400-47499; webhook receivers in tests use ephemeral 47xxx ports).
- FR-76: TypeScript only, pnpm, Node ≥24, no Docker, PGlite default (FR-43..FR-45 restated for every new script).

---

## 7. Security Requirements

v1 SR-1..SR-20 and SR-22 remain. **SR-21 is superseded by SR-23.**

- SR-23: **The trust boundary is the owner credential plus the OS users that can read or rewrite trusted runtime material.** Owner capability requires an owner token or owner session (FR-46); a co-located agent that omits or presents its bearer cannot act as owner **provided it can read neither the bridge's data directory nor the owner token file and cannot write the checkout or `node_modules` executed by the service or owner CLI**. The remaining residual: any process that can read the data directory (the bridge's uid: setup code, database, `ZTAB_MASTER_KEY`), read the owner token file (by default the owner's login uid, which is where coding agents usually run), or change the executed code tree is owner-equivalent. Deployment rule: agents run under a uid separate from both the bridge and the owner CLI user, or on another host; the owner token never lives on a uid/host where agents run; production service and owner CLI commands run from a service-owned copy not writable by agent uids, never an agent working checkout. `ztab doctor` warns when it can detect a violation (`owner.token_isolation`, `code.writable`). This is the first entry of `docs/threat-model.md` after Phase 5, and A-1 is recorded as fixed only under this condition.
- SR-24: **Owner secrets never travel in argv or logs.** Setup code and owner token are read from files or stdin, never flags; the redaction layer covers `ztabo_`, `ztabs_` and session ids; a planted-secret log test covers them.
- SR-25: **Owner secrets are hashed at rest:** owner token, setup code and session ids by sha-256 (all 256-bit random, so a slow hash adds nothing), compared in constant time; plaintext exists only in the owner's token file, the setup-code file until consumed, and the browser cookie.
- SR-25a: **Agents cannot lock the owner out.** Owner authentication never reads the agent failed-auth buckets, its own bucket is consulted only after verification, and verified owner requests have their own global-limiter bucket that forged owner-shaped requests cannot spend. Owner contexts (issuance root validation, preview and undo) never consume an agent credential's outbound Google-call buckets; their calls stay audited.
- SR-26: **Cookie sessions are CSRF-hardened** by SameSite=Strict, HttpOnly, the v1 `Host`/`Origin`/`Sec-Fetch-Site`/content-type checks, and the requirement that cookie-authenticated mutations present a same-origin signal.
- SR-27: **Bootstrap cannot be raced by another uid:** the setup code lives only in a `0600` file created with `O_EXCL | O_NOFOLLOW` in a `0700` directory owned by the server uid, and in the database as a hash; it is single-use (consumed in the `initialise` transaction); the peer guard runs before the code is checked.
- SR-28: **No Drive operation shares, publishes, notifies or permanently deletes, ever.** Enforced three times: a client allowlist (only `drive-client.ts` reaches googleapis Drive, its call set pinned by an AST test), request-body field allowlists asserted by the fake, and the registry denylist at boot.
- SR-29: **Containment is re-evaluated at the durability boundary.** At execution the target leaf comes from the `captureState` fetch of the same executor run and the destination is fetched fresh; ancestor edges may be memoised for at most `ZTAB_CONTAINMENT_MEMO_SECONDS` within one executor run. Two residual windows are stated in the threat model: the ancestor memo, and the check-to-call window (Drive v3 offers no conditional write).
- SR-30: **Disclosure through shared folders is controlled.** `auto` writes whose containment chain includes a `shared: true` item anywhere up to the top are refused unless the grant opts in with `allowShared`; under the `wholeDrive` waiver the chains are still resolved and the same rule applies unless the grant sets the audited grant-level `allowShared`; approval previews flag shared targets and destinations; issuance warns on shared roots, shared ancestors of roots and `wholeDrive` `auto` grants. Undo moves or trashes a file but cannot revoke a disclosure that already happened.
- SR-31: **Drive content and names are untrusted everywhere** (approval surfaces, CLI, web UI): never interpreted as markup, never placed in trusted preview labels, capped with explicit truncation. **Drive search is not an oracle:** no agent-authored query string reaches Drive; listing is always parent-scoped by the bridge.
- SR-32: **Notifications are outside the trusted path** and carry no agent text, project names, mail or file content; signed with HMAC over timestamp and body; no redirects; secret file `0600`.
- SR-33: **Backups hold ciphertext only** (the master key is never included) and are integrity-protected by a manifest MAC derived from the master key; restore verifies the manifest MAC and chain with the configured key and refuses a rollback past anchored history unless the owner forces it, which is recorded in the anchor file.
- SR-34: **Service files carry no secrets**; the env file is `0600`, owned by the service user and outside the repository.
- SR-35: **Doctor output contains no secret or token-shaped value** (schema test, like SR-1).

---

## 8. Non-Goals for v2

- **MCP.** Still a possible later transport, never the permission model (*PA §4 Avoid 4*). Not in v2: the CLI and HTTP API cover every capability, and adding an interface triggers an audit (SR-18) that v2 does not budget. SR-19 stands for when it comes.
- **Calendar, Contacts, Sheets API cell editing, Slides editing, Docs API structural edits (`documents.batchUpdate`).** Drive file-level operations only.
- **Shared drives and "shared with me" writes.** Containment refuses `driveId`; `supportsAllDrives` is never set.
- **Permanent deletion and sharing changes**, in Drive as in Gmail, forever (SR-13, SR-28).
- **Exact undo for native Google Docs content.** No exact mechanism exists; the operation is honest about it instead (§3.20).
- **Multi-user, roles, tenancy.** One bridge, one owner, possibly several of the owner's own Google accounts.
- **A unix-socket owner listener** (deferred, Open Question 13).
- **A `drive.file`-only mode** (deferred, Open Question 12).
- **Docker, hosted/SaaS deployment, mobile apps, third-party approval services** (v1 §7 stands).
- **Workspace / service-account / domain-wide delegation** (v1 §7 stands).

---

## 9. Technical considerations

**Migrations** (continuing `drizzle/0008_…`, one per story that needs one): owner tokens and
sessions + setup-code row + owner audit actions (US-036); connection `providers` (US-047); `resolve` call
kind (US-044); `refresh_token_issued_at` (US-054); backup audit action (US-056); notification
outbox + notification audit actions (US-060). Every enum addition is additive; no migration
rewrites existing audit rows.

**MUST-ATOMIC additions** (v1 §8.2 rule):

| Port method | Covers |
|---|---|
| `OwnerAuthRepository.initialise(codeHash, token, auditEvent)` | consume the setup-code row + first active token + `owner.initialised` |
| `OwnerAuthRepository.rotate(oldId, newToken, auditEvent)` | revoke old token + insert new + revoke all sessions + audit |
| `OwnerAuthRepository.revokeAllSessions(auditEvent)` | every active session + audit |
| `OwnerAuthRepository.reset(auditEvent)` | revoke all tokens and sessions + `owner.reset` |

The notification outbox is deliberately **not** in the ledger transactions (enqueue after
commit, boot reconciliation), so no v1 MUST-ATOMIC method changes.

**Testing.** The Drive fake backs every Drive test; property tests cover containment (G9)
and Drive undo exactness (G10); the Postgres lane covers the `postgres` driver; live-account
behaviour is verified only through the Owner Actions of §11 and recorded in
`docs/scope-matrix.md`. Cross-process tests (smoke, e2e) control the Drive fake only through
`ZTAB_FAKE_DRIVE_STATE_FILE` and `scripts/fake-drive-state.ts` (US-042): a JSON file the
fake re-reads before and rewrites after every call, with one-shot triggers for "a third
party acts between two executor items". It is refused at boot unless
`ZTAB_DRIVE_ADAPTER=fake`, and no HTTP route exposes it.

**Layering.** `apps/server/src/{owner-reset,restore,notifier}.ts` and `scripts/service.ts`
are composition points; `apps/cli` and `apps/web` still import only `core/client` and
`core/contract`; only `adapters/google/drive-client.ts` imports googleapis Drive.

---

## 10. Success Metrics

| # | Metric | Target | How measured |
|---|---|---|---|
| M11 | Owner-capability route × unauthenticated-principal cells that succeed | 0 | G8 matrix test, smoke |
| M12 | Executed Drive writes outside the `within` roots at the final pre-call containment check | 0 | G9 property test, smoke invariant |
| M13 | Drive metadata and binary content exactly restored by undo | 100% | G10 property tests |
| M14 | Descriptors labelled reversible with a lossy compensation | 0 | G11 registry test, audit 2 |
| M15 | Files touched in approval/undo subsystems to add Drive | 0 (ledger/constraint: only §3.27) | US-053 story log + structural test |
| M16 | Mutation probes of Phase 8 killed | 100% | `docs/audits/system-audit-2.md` |
| M17 | Weekly reconnect chores caught by doctor before an agent hits `reauth_required` | 100% in Testing status | doctor warn at 5 days, owner tally |
| M18 | Backup → restore round trip verifying chain and anchor | passes | US-056 and US-057 tests, smoke |
| M19 | Agent-guide examples passing in CI | 100% | `e2e/agent-guide.test.ts` |

---

## 11. Owner actions

Things only the owner can do, against the live personal account, in order. Each records its
outcome in the named file; none is performed by an agent.

| # | Action | Command / place | Record in |
|---|---|---|---|
| OA-1 | Initialise the owner token and keep it off every uid/host where agents run (SR-23): pipe the setup code over SSH from the server host into `ztab owner init` on the review machine, or store the token in a password manager and sign in to the web UI | `ssh <host> cat <ZTAB_DB_PATH>/owner-setup-code \| ztab owner init --setup-code-file - --owner-token-file <path>`; then `ztab doctor` shows no `owner.token_isolation` warning | — |
| OA-2 | Decide Testing vs publishing as unverified "In production" (v1 OQ1); observe whether a Testing refresh token dies on day 7 | Google Auth Platform → Audience; `ztab doctor` | `docs/oauth-setup.md` §5 |
| OA-3 | Probe all eleven Gmail operations | `ztab google probe --operation <id> --connection <gmail id> --json` | `docs/scope-matrix.md` (Gmail table) |
| OA-4 | Connect Drive and probe; then, on a throwaway Doc inside a test folder, check that `files.update` with a `text/markdown` media upload replaces the Doc's content | `ztab google connect --label personal-drive --provider drive`; `ztab google probe --operation drive.files.replaceDocContent` | `docs/scope-matrix.md` (Drive table); enables or keeps disabled US-051 |
| OA-5 | Check markdown → Google Doc conversion on create and `text/markdown` export | `ztab drive create … --convert document`; `ztab drive read <id> --export-as text/markdown` | Drive table, "live questions" |
| OA-6 | Check `revisions.update keepForever` and `revisions.get alt=media` on a binary file, and the 200-pin limit message | US-050 flow on a test file | Drive table |
| OA-7 | With Gmail and Drive connected as two connections of the same account, revoke one (`ztab google disconnect`) and see whether the other's refresh survives | `ztab google list` after a `ztab google probe` on the survivor | `docs/oauth-setup.md` §6; adjusts the US-047 warning |
| OA-8 | Check file id stability across rename, move, trash and untrash (*PA §4 Verify 7*) and Gmail id stability across label/archive/trash (v1 OQ3) | US-048 / v1 flows on test items | Drive table; v1 OQ3 note |
| OA-9 | Consent-screen behaviour for the restricted `drive` scope on the unverified app | connect flow | `docs/oauth-setup.md` |
| OA-10 | Review the Phase 8 report's "Pending owner acceptance" items, if any, and sign or reject them | `docs/audits/system-audit-2.md` | that file |
| OA-11 | Decide the retention default (v1 OQ7) | `ZTAB_LEDGER_RETENTION_DAYS` | `.env` |

---

## 12. Open Questions

Carried from v1 §10:

1. **OAuth Testing vs unverified production** (v1 OQ1). Still empirical: OA-2. Doctor now
   makes the cost visible either way.
2. **Gmail id stability** (v1 OQ3). Still empirical: OA-8.
3. **Body-level policy cost** (v1 OQ4). Still deferred; `within` keeps the compiled-validator
   path and adds only a port-resolved membership test.
4. **`historyId` / ETag freshness** (v1 OQ5). Still open; Drive uses `headRevisionId`,
   `md5Checksum`, `version` and `modifiedTime` in pre-state hashes instead.
5. **Exact scope per operation** (v1 OQ6). Still empirical: OA-3, OA-4.
6. **Retention default** (v1 OQ7). Owner decision: OA-11.
7. **`drive.file` semantics for Docs/Sheets** (v1 OQ2). No longer blocking (§0) — §3.18
   takes the broad `drive` scope — but still relevant to Open Question 12.
8. **Unverified R5 prior art** (v1 OQ10). Dropped: the undo model shipped and is now
   specified for Drive; revisit only if Phase 8 finds a compensation gap.

Answered by this addendum: v1 OQ8 (notifications → US-060, outside the trusted path), v1 OQ9
(multiple connections → US-062 in the fake; live confirmation in OA-7).

New:

9. **Revocation coupling between connections of one account** (OA-7). If revoking one
   refresh token kills the other, should `DELETE /api/connections/:id` stop calling Google's
   revoke endpoint and only delete local tokens, leaving full revocation to the account page?
10. **Shared-folder policy.** *Answered in §3.19:* `auto` writes below a shared folder are
    a constraint failure (`shared_destination`) unless the grant sets `allowShared`;
    `riskClass` stays input-independent. Kept here for numbering stability.
11. **Ancestor memo window.** Is 30 s the right `ZTAB_CONTAINMENT_MEMO_SECONDS`, or should
    the executor re-walk every ancestor per item and accept ~2× the outbound calls?
12. **`drive.file` "bridge-owned workspace" mode.** A connection with only `drive.file`
    could serve agents that create and revise documents inside a folder the bridge itself
    created. Worth a second scope profile once OA-4/OA-5 are in?
13. **Unix-socket owner listener.** Deferred in §3.16; revisit if same-host owner CLI use
    without a token file becomes a real need.
14. **Native Docs recovery aid.** Should `replaceDocContent` optionally copy the Doc into a
    configured snapshot folder before overwriting, as a manual recovery aid that is
    explicitly *not* an undo?
15. **Revision pin cleanup.** Pinned revisions accumulate (200 per file). Should the
    retention sweep unpin revisions whose undo window has passed, and how does that stay
    provider-neutral?
16. **MCP transport.** If added after v2, which subset of the CLI surface, and does SR-19's
    per-session isolation need a new capability?
17. **Step-up factor for the most dangerous owner actions.** SR-23 leaves an agent that can
    read the owner token file owner-equivalent. Should approve, credential issue (at least
    `auto` with `allowHighRiskAuto` or `wholeDrive`) and key rotation additionally require a
    TOTP code or a WebAuthn assertion from a web session, so a stolen token file alone is
    not enough? Cost: a second secret to bootstrap and recover, and the CLI loses
    unattended owner use for those actions.

---

## 13. Review log

Phase 7 manifest example synced to the implemented `ztab-backup/2` schema, including nullable fields and MAC coverage.

Review of the first draft (verdict: revise before implementation). One line per issue;
story ids are the final ones.

| # | Severity | Issue | Disposition |
|---|---|---|---|
| R1 | blocker | A-1 fix overstated: an agent running as the owner CLI's uid can read the owner token file | **applied**: SR-23 and §3.16 restate the residual (data dir *or* token file), deployment rule, no default token-file path, doctor `owner.token_isolation`, A-1 recorded as fixed only for agents under a separate uid (US-041), step-up factor as OQ 17 |
| R2 | major | `execute` receives no pre-state, so pin-captured-head and remove-captured-parents cannot be built | **applied, option (a)**: `execute(ctx, input, pre)` as exception E8 (§3.27, US-048); pin failure aborts before upload |
| R3 | major | Drive smoke grant (now US-053) fails the closed-world evaluator; no fake-control channel across processes | **applied**: complete grant listed verbatim, closed-world rule stated in §3.19/§3.20, `ZTAB_FAKE_DRIVE_STATE_FILE` + `scripts/fake-drive-state.ts` with one-shot triggers (US-042, §9) |
| R4 | major | raw `q` plus post-filtering is a whole-Drive oracle | **applied**: no raw `q`; bridge-authored parent-scoped query from typed, escaped fields (§3.20, US-046, FR-61, SR-31) |
| R5 | major | denylist misses publish, watch, comment, access-proposal and legacy shared-drive paths; grep test is evadable | **applied**: extended `DENIED_OPERATION_PATTERNS`, body allowlists asserted by the fake, `pinRevision` body fixed, client allowlist via dependency-cruiser + ESLint, AST call-set test, extended param check (§3.20, US-043, SR-28) |
| R6 | major | agent failed-auth floods lock the owner out | **applied with a different mechanism**: owner secrets hashed with sha-256 (cheap), separate `failed_auth_owner_peer` consulted only after verification so a valid owner credential always passes; flood matrix test (US-038); global-limiter owner bucket (US-058) |
| R7 | major | an unconstrained Drive grant is open over all of My Drive | **applied**: `containment.required` / `containmentRequired`, audited `wholeDrive` waiver (§3.19, US-044, FR-58) |
| R8 | major | `any` commands fall back to the owner token implicitly | **applied**: `--as-owner` only, `actor` in every envelope, test (§3.16, US-038, FR-50) |
| R9 | major | draft US-036, US-042, US-043 and US-053 are two sessions each | **applied** as separate stories, renumbered sequentially (US-036/037, US-042/043, US-044/045, US-056/057) instead of letter suffixes, so ids keep the `US-0NN` format |
| R10 | major | ordering: `owner:manage` used before defined; connections story before the Drive provider exists; vacuous CLI-local smoke assertions | **applied**: `owner:manage` in US-036 (`ops:manage` in US-054); connections story moved after Drive reads (now US-047); smoke assertions are raw HTTP from `scripts/smoke.ts` (US-036, US-040, G8) |
| R11 | major | shared destinations disclose content under `auto` with no preview | **applied**: `sharedHop` from the resolver, `shared_destination` refusal for `auto` writes unless `allowShared`; OQ 10 answered; SR-30 and the catalog state undo cannot un-disclose |
| R12 | minor | TOCTOU wording, check-to-call window, preview content fetched before the containment check | **applied**: G9/M12 reworded, SR-29 lists both windows, target leaf seeded from `captureState`, preview runs containment before handlers (§3.19, E3) |
| R13 | minor | untrash undo ignores parents; implicit trash; 30-day trash horizon | **applied**: untrash undo restores parents, implicit-trash untrash refused, generator covers it, horizon in catalog and preview |
| R14 | minor | `updateContent` mimeType drift and unbounded undo download | **applied**: upload with captured `mimeType` and assert, size cap at preview and execution (`content_too_large`) |
| R15 | minor | setup-code file `wx` vs leftovers, unchecked parent, peer guard on init/login, in-memory hash vs multi-process, host-local reset lock | **applied**: unlink + `O_EXCL | O_NOFOLLOW`, parent `0700`/owner check, peer guard first, hash in the database, `owner:reset` refuses under postgres without `--force` |
| R16 | minor | root aliases never match; no context for owner-side resolve calls; agent quota blocks owner preview | **applied**: canonical root ids stored, aliases refused, `ownerProviderCtx` unmetered and audited; E2/E6 updated |
| R17 | minor | `withProviderClient` does not check `connection.providers`; granular consent can drop scopes | **applied**: `provider_not_in_connection` refusal and `scopes_not_granted` at completion (§3.17, US-047) |
| R18 | minor | §0/§12 OQ2 inconsistency; FR-56 count; malformed header + cookie; unreachable `db_path.mode` fail | **applied**: §0 row split, FR-56 "ten plus one when enabled", any `Authorization` header disables cookie auth, doctor check replaced by `paths.mode` warn |

Declined parts:

- R6, "key owner lockout mainly by owner-token id": declined. The token id is not secret, so a
  per-id lockout would still let an agent that learns the id lock the owner out; a cheap
  hash plus a post-verification bucket removes lockout entirely.
- R6, "exempt kill-switch engage from peer throttling": deferred to an owner
  decision because Phase 5 has no owner kill-switch engage route. The US-038
  matrix proves the available valid-owner approve path after failed-auth floods;
  US-058 owns the later global owner bucket and can add a real kill-switch route
  or remove that matrix cell.
- R10, "move the connections story directly after the Drive port story": moved after the Drive read operations instead,
  so a `drive`-only connect has real descriptors to cover and the "vice versa" test is real
  without a fixture provider.
