# PRD: zero-trust-ai-bridge — a scoped-access proxy between AI agents and a personal Google account

Status: draft for implementation. Binary name: `ztab`. Foundation: agentproofarch v1.4.0.
Research basis: [`docs/research/prior-art.md`](../docs/research/prior-art.md) (cited below as *PA §n*).

---

## 1. Introduction / Overview

Google OAuth scopes are too coarse for delegating work to an AI agent. Marking a Gmail
thread as read, archiving it, or adding a label all require `gmail.modify` — the same
scope that permits trashing mail and (with `gmail.send`/`compose` alongside) sending it.
Drive write access beyond `drive.file` is all-or-nothing. Granular consent on Google is
**per-scope only**; Google does not accept RFC 9396 `authorization_details`, and no
sub-scope constraint mechanism exists or is announced (*PA §1*, *PA §3(iv)*). Personal
`@gmail.com` accounts have no escape hatch either: service-account domain-wide delegation
is a Workspace-administrator mechanism and no verified source shows it working against a
consumer account (*PA §3(iv)*).

The practical consequence for the owner today: AI tools are given read access or nothing.
Bulk mail organisation — "label these 400 newsletters, mark them read, archive the ones
older than a year" — is done by hand or not at all.

**zero-trust-ai-bridge (`ztab`) is a self-hosted mediator that holds the broad Google grant and
issues narrower credentials to agents.** An agent never sees a Google token. It
authenticates to the bridge with a bridge credential, opens a **project** (a batch of
operations), lists operations into it, and submits it. Depending on the credential's
execution mode the bridge executes immediately or queues the project for the owner's
approval. Reads go through the same path and are audited identically. Every operation is a
durable record with its full request payload, the pre-operation state of everything it
touched, and its full result — which is what makes undo possible.

Prior art says this has to be built: across 187 candidates and 29 deep verifications, no
project combines even three of the four hard parts — personal-Google OAuth custody with
narrower per-agent credentials, a durable lifecycle ledger with full payloads *and*
results, batch human approval, and pre-state capture with undo (*PA §1*, *PA §7.3*). The
verdict is **BUILD, borrowing aggressively**: the constraint vocabulary from the OAuth
attenuating-agent-tokens draft, the two-phase decide/report contract and the
no-compensation-no-autonomy invariant from AADP, the approval binding fields from
Microsoft's Action-Bound Approval Protocol, the bulk items array from AuthZEN AARP, and
the Gmail/Drive undo mechanics from AgentRein's MIT connectors (*PA §4*, *PA §7.3*).

**Scope of this PRD:** the Gmail proof of concept. Drive is a later provider and the
design must accept it without touching the ledger, approval or undo subsystems. MCP is
explicitly out of the PoC; the architecture must not depend on it (*PA §4 Avoid 4*).

---

## 2. Goals

Each goal is measurable and has an owning acceptance test.

- **G1 — No unapproved write reaches Google.** 100% of executed write operations are
  covered by exactly one of (a) an `auto`-mode credential that explicitly allows that
  operation id with all constraints satisfied, (b) an owner approval bound to the exact
  payload hash, or (c) for `kind: 'undo'` records, an `undo.requested` audit event whose
  actor is the owner. Measured by: a ledger invariant query in the smoke gate that returns
  zero rows for "executed write without a satisfied authorisation record".
- **G2 — Complete audit, reads included.** 100% of outbound Google HTTP calls made by the
  bridge produce a `google.call` audit event carrying the full request and the full
  response, and 100% of agent-requested operations and owner-initiated undos produce
  exactly one `OperationRecord` each. Measured by: an integration test that counts outbound
  HTTP calls in the Google adapter fake and asserts equality with the count of `google.call`
  audit events (not with ledger rows — one operation makes several calls: capture, execute,
  preview, undo, token refresh, probe).
- **G3 — Exact undo for label/read-state operations.** For any executed batch of
  `gmail.messages.modify` / `gmail.threads.modify` operations, `ztab project undo` restores
  the exact `labelIds` set captured before execution for 100% of affected message ids —
  restoration by explicit set, never by inverse delta (*PA §4 Borrow 7*, *PA §4 Avoid 6*).
  Measured by: a property test over generated label sets against the Gmail fake.
- **G4 — Provider modularity.** Adding an operation touches at most 3 files (metadata,
  handlers, registry index). Adding a provider touches zero files in the ledger, approval,
  constraint or undo subsystems. Measured by: a structural test asserting no
  `core/server/usecases/**` file names a provider, an assertion that `PreviewBlock` contains
  no provider-specific kind, and a documented file-count check in the Drive spike story log.
- **G5 — Agent-complete via CLI.** The full flow (create project → 50 proposed operations
  → submit → approve → execute → undo) is completable with `ztab` alone, `--json` on every
  command, with taxonomy exit codes. Measured by: the end-to-end smoke phase (US-030).
- **G6 — No daemon, no Docker.** `pnpm install && pnpm run check && pnpm run smoke` is
  green on a clean machine with Node ≥24 and nothing else installed (PGlite embedded).
  Measured by: CI job on a bare runner.
- **G7 — Fail closed.** Every ambiguous authorisation outcome denies. Measured by: a
  fail-closed test suite covering unknown operation id, unconstrained argument, expired
  approval, consumed approval, revoked credential, stale target, registry entry with no
  undo in `auto` mode, and the executor's pre-execution re-evaluation (§3.5) for both modes:
  kill switch on, credential revoked after proposal, credential expired after proposal,
  grant changed after proposal, connection scope lost after proposal, project TTL elapsed.

---

## 3. Architecture (normative)

The bridge is a single-package agentproofarch application: strict layers, `Result<T,
AppError>` from every use-case, zod parsing at every boundary, no `any`, no `as` (except
`as const`), boundaries enforced by ESLint + dependency-cruiser.

### 3.1 Directory layout

```
core/domain/      entities, state machine table, constraint vocabulary + evaluator,
                  operation metadata (per provider, pure), canonical JSON, errors
core/contract/    HTTP routes, request/response schemas, error envelope, exit codes
core/server/      use-cases + ports (repositories, registry, google, crypto, clock)
core/client/      typed HTTP client + action definitions
adapters/db/      Drizzle (pg dialect), PGlite + node-postgres drivers, repositories
adapters/google/  OAuth client, token store, Gmail API client, operation handlers
adapters/crypto/  AES-256-GCM encryptor, scrypt secret hasher, sha-256 hasher
apps/server/      Hono app, bearer middleware, loopback guard, composition root
apps/cli/         commander CLI (`ztab`)
apps/web/         React approval UI (phase 4)
tasks/            this PRD and agent task files
```

### 3.2 Domain model

Every entity below lives in `core/domain` as a zod schema plus its inferred type. Ids are
UUID v4, minted by the injected `IdGenerator`. Timestamps are ISO-8601 strings in the
domain and `timestamptz` in the database.

**GoogleConnection** — the broad grant the bridge holds.

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `label` | string (1..64) | owner-chosen, e.g. `personal` |
| `accountEmail` | string | read back from Google userinfo at connect time |
| `grantedScopes` | string[] | exactly what Google returned, not what we asked for |
| `refreshTokenCipher` | EncryptedBlob | AES-256-GCM, never leaves the adapter in plaintext |
| `accessTokenCipher` | EncryptedBlob \| null | cached; refreshed on demand |
| `accessTokenExpiresAt` | iso \| null | |
| `status` | `active` \| `needs_reconnect` \| `revoked` | `needs_reconnect` on `invalid_grant` |
| `createdAt`, `lastRefreshedAt`, `lastUsedAt` | iso | |

**Credential** — the narrow thing an agent holds.

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | embedded in the token so lookup needs no table scan |
| `name` | string (1..64) | e.g. `inbox-triage-agent` |
| `connectionId` | uuid | exactly one connection |
| `secretHash` | string | scrypt(N=2^15) of the secret; the secret is shown once |
| `executionMode` | `auto` \| `approval` | see §3.5 |
| `grants` | `Grant[]` | see below |
| `expiresAt` | iso \| null | |
| `rateLimit` | `{ requestsPerMinute: number; googleCallsPerMinute: number; googleCallsPerDay: number }` | defaults 600 / 1200 / 20000 — see §3.5 |
| `allowHighRiskAuto` | boolean | must be `true` to issue an `auto` credential granting any `riskClass: 'high'` operation |
| `revokedAt` | iso \| null | |
| `createdAt`, `lastUsedAt` | iso | |

**Credentials are immutable except for `revokedAt`.** There is no edit route and no edit
use-case: changing a grant, a constraint, the mode, the expiry or a rate limit means
revoking the credential and issuing a new one. `boundConstraintsHash` (§3.8) therefore
exists as defense in depth against out-of-band row mutation, not as a normal code path.

**Grant** — `{ operationId: string; constraints: Record<ArgPath, Constraint> }`. An empty
`constraints` object means "no constraints declared" and permits any input the operation's
zod schema accepts. A non-empty one activates closed-world semantics (§3.6). `ArgPath` is a
**top-level key of the operation's input object** in the PoC — no dotted paths, no array
indices, no nested selectors; a nested selector is a `validation` error at credential
creation.

**Project** — the unit of approval.

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `name` | string (1..120) | agent-chosen |
| `credentialId`, `connectionId` | uuid | frozen at creation |
| `status` | see §3.4 | |
| `note` | string \| null | agent's rationale, shown to the approver as untrusted text |
| `createdAt`, `submittedAt`, `decidedAt`, `startedAt`, `finishedAt` | iso \| null | |
| `expiresAt` | iso \| null | `null` while `draft`; set at submit to submission + `ZTAB_PROJECT_TTL_HOURS` (default 72) |
| `projectHash` | string \| null | frozen at submit: `sha256Hex(canonicalize([{ operationRecordId, inputHash, status }…]))` over write operations in `sequence` order |
| `previewedAt` | iso \| null | last successful `previewProject` run |
| `boundExecutionMode`, `boundAllowHighRiskAuto` | `auto` \| `approval` \| null, boolean \| null | `null` while `draft`; frozen at submit from the credential's `executionMode` and `allowHighRiskAuto` (owner decision NO-4). The executor refuses any item whose live credential disagrees with them |

**OperationRecord** — one proposed or executed call.

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `projectId` | uuid \| null | `null` only for standalone reads |
| `sequence` | integer \| null | execution order within the project, dense from 1, assigned at submit; **always `null` for `kind: 'read'`** |
| `operationId` | string | registry id, e.g. `gmail.messages.modify` |
| `kind` | `read` \| `write` \| `undo` | derived from the descriptor; `undo` for compensations |
| `clientRef` | string (1..64) \| null | agent-supplied idempotency key, unique per project (§3.12) |
| `input` | EncryptedBlob (json) | the **full** payload, never redacted |
| `inputHash` | string | sha-256 over canonical JSON (§3.7) |
| `status` | see §3.4 | |
| `preState` | EncryptedBlob (json) \| null | captured before execution, write ops only |
| `preStateHash` | string \| null | used for the staleness check |
| `preStatePurgedAt` | iso \| null | set by the retention sweep; undo on a purged record returns `not_reversible` |
| `preview` | EncryptedBlob (json) \| null | the `PreviewBlock` stored by `previewProject`, with the anchor hash it computed |
| `previewedAt` | iso \| null | when that preview was taken |
| `result` | EncryptedBlob (json) \| null | the **full** Google response body |
| `error` | `{ code, message, providerStatus?, details? }` \| null | |
| `attempts` | integer | executor attempts on this record (distinct from adapter-level HTTP retries) |
| `undoesOperationId` | uuid \| null | set on `kind: 'undo'` records |
| `undoneByOperationId` | uuid \| null | back-reference |
| `proposedAt`, `decidedAt`, `startedAt`, `finishedAt` | iso \| null | |

**Operation records are immutable after proposal.** `input`, `inputHash`, `operationId`
and `projectId` never change; there is no edit route and no edit use-case, ever. Correcting
a payload means cancelling the project (or rejecting the item) and proposing again. The
approval binding of §3.8 is therefore defense in depth against out-of-band row mutation,
not a guard against a supported edit path.

**Approval** — the binding record (shape adopted from Microsoft's Action-Bound Approval
Protocol, *PA §7.3*).

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `projectId`, `operationRecordId` | uuid | one approval row per operation |
| `decision` | `approve` \| `reject` | |
| `boundCredentialId` | uuid | principal |
| `boundOperationId` | string | tool |
| `boundInputHash` | string | parameters |
| `boundResourceIds` | string[] | targets, extracted by the descriptor's `resourceSelector` |
| `boundConstraintsHash` | string | policy context: hash of the grant in force |
| `boundRegistryVersion` | string | schema version of the descriptor |
| `boundPreStateHash` | string \| null | freshness anchor (§3.9) |
| `nonce` | string | single use |
| `expiresAt` | iso | decision + `ZTAB_APPROVAL_TTL_MINUTES` (default 60) |
| `consumedAt` | iso \| null | set by the executor inside the execution transaction |
| `decidedAt` | iso | |

**AuditEvent** — append-only, hash-chained.

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `seq` | bigserial | strictly increasing |
| `at` | iso | |
| `actor` | `{ kind: 'agent', credentialId } \| { kind: 'owner' } \| { kind: 'system' }` | |
| `action` | closed union | `credential.issued`, `project.submitted`, `operation.proposed`, `operation.executed`, `approval.granted`, `undo.requested`, `google.call`, … |
| `subject` | `{ projectId?, operationRecordId?, credentialId?, connectionId? }` | |
| `callKind` | `execute` \| `capture` \| `preview` \| `undo` \| `refresh` \| `probe` \| null | non-null exactly on `google.call` |
| `payload` | EncryptedBlob (json) | full detail, never truncated (*PA §4 Avoid 1*) |
| `payloadHash` | string | `sha256Hex(canonicalize(plaintextPayload))`, stored **in the clear** |
| `prevHash`, `hash` | string | see the chain rule below |

**Chain rule.** `hash = sha256Hex(prevHash ‖ canonicalize(event minus `hash`, minus the
`payload` ciphertext, including `payloadHash`))`. The chain therefore covers the *plaintext*
payload through `payloadHash` but not the ciphertext bytes, so key rotation (US-032,
re-encrypting every blob under a new `kid`) and the retention sweep (nulling `payload`)
both leave the chain verifiable. `verifyChain()` always re-checks the link hashes and,
when a payload is still present, additionally decrypts it and re-checks `payloadHash`;
a mismatch names the row. Every outbound Google HTTP call emits one `google.call` event
carrying request and response with the appropriate `callKind` and, where the call belongs
to an operation, `subject.operationRecordId` (G2).

**EncryptedBlob** — `{ v: 1; kid: string; iv: base64; ct: base64; tag: base64 }`. `kid` is
present from the first migration (US-011) so rotation needs no schema change. See §6, §8.4.

### 3.3 Provider modularity rule

`core/server/usecases/**` and `core/domain/{ledger,approval,constraints,state-machine}.ts`
must not contain the strings `gmail`, `drive` or `google`. Provider knowledge lives in
`core/domain/operations/<provider>/` (metadata only) and
`adapters/google/operations/<provider>/` (handlers). A dependency-cruiser rule and a
config-regression test enforce this (G4).

### 3.4 Operation state machine

Declared once in `core/domain/state-machine.ts` as a plain transition table (data, not
code), the pattern agentproofarch already uses for guarded transitions. Both the executor
and any UI derive from that one table; a drift test sweeps every enumerated pair.

States: `proposed`, `approved`, `rejected`, `executing`, `executed`, `failed`, `undoing`,
`undone`, `undo_failed`, `cancelled`, `expired`.

| From | Event | To | Guard |
|---|---|---|---|
| `proposed` | `autoAuthorized` | `approved` | credential mode `auto`, constraints satisfied, descriptor `reversible` or `readOnly` |
| `proposed` | `ownerApproved` | `approved` | approval record valid and bound (§3.8) |
| `proposed` | `ownerInitiated` | `approved` | actor is the owner **and** `kind === 'undo'`; the authorising record is the `undo.requested` audit event |
| `proposed` | `ownerRejected` | `rejected` | — |
| `proposed` | `projectCancelled` | `cancelled` | — |
| `proposed` | `ttlElapsed` | `expired` | `now > project.expiresAt` |
| `approved` | `executionStarted` | `executing` | re-evaluation of steps 0–8 (§3.5) passes; in `approval` mode additionally: approval bound to this record, `now < approval.expiresAt`, `attempts < ZTAB_MAX_ATTEMPTS`; in `auto` mode additionally: `now < project.expiresAt` |
| `approved` | `projectCancelled` | `cancelled` | the project was cancelled before this item started |
| `approved` | `ttlElapsed` | `expired` | `now > approval.expiresAt` (approval mode) or `now > project.expiresAt` (auto mode) |
| `executing` | `providerSucceeded` | `executed` | result persisted |
| `executing` | `providerFailed` | `failed` | error persisted |
| `executing` | `interrupted` | `failed` | applied **at boot** to every record found in `executing`; `error.code = 'interrupted'` |
| `executed` | `undoStarted` | `undoing` | `kind === 'write'`, descriptor `reversible`, `preState` present and not purged |
| `undoing` | `interrupted` | `undo_failed` | the process died mid-compensation; recovered at boot |
| `undoing` | `undoSucceeded` | `undone` | compensating record persisted and `executed` |
| `undoing` | `undoFailed` | `undo_failed` | — |
| `undo_failed` | `undoStarted` | `undoing` | owner-initiated retry; restore-by-set is idempotent, so a repeated compensation is safe |
| `failed` | `retryRequested` | `executing` | descriptor `idempotent: true` (§3.10) or owner-initiated; `attempts < ZTAB_MAX_ATTEMPTS` (default 3); in `approval` mode the approval bound to this record is still unexpired |

Every other pair is illegal. Illegal transitions **throw** (fail loud); there is no
permissive default. Read operations skip nothing: they take the same
`proposed → approved → executing → executed` path, but `autoAuthorized` fires inline and
they are **never queued for approval** when the credential allows them (§3.5).

**Two records, two lifecycles.** An undo produces a *new* `OperationRecord` with
`kind: 'undo'`, and that record follows `proposed → approved (ownerInitiated) → executing
→ executed | failed`. The *original* record simultaneously follows
`executed → undoing → undone | undo_failed`. `undo_failed` therefore always names the
original; the compensation's own failure is `failed` on the undo record, with its error
copied into the original's `error.details`. Both are audited. The compensation record is
persisted **directly in `executing`** (the owner's undo request is its own approval), while
its lifecycle is still audited in full: `undo.requested`, `operation.proposed` and
`operation.executing` are appended inside the same transaction that starts the undo, and
`operation.undone`/`operation.failed` inside the transaction that finishes it.
A crash mid-undo leaves the original in `undoing`; at boot the `interrupted` transition
moves it to `undo_failed` and its compensation record to `failed`, so the owner can undo
it again.

**Interrupted records are never auto-re-run.** A crash leaves a record in `executing` with
its `preState` persisted; at boot the `interrupted` transition moves it to `failed` with
`error.code = 'interrupted'`, and only the owner may re-run it (`ztab op retry <id>`, which
inspects the mailbox first for non-idempotent operations, §3.10).

**Execution model.** `submit` (auto mode) and `approve` (approval mode) **enqueue an
in-process executor job and return immediately**; the response carries the project in
`executing` with the per-item statuses at that instant, never a synchronous batch result.
Callers poll `GET /api/projects/:id`; `ztab project approve X --wait` and
`ztab project submit X --wait` poll until the project reaches a terminal derived status or
`--wait-timeout` (default 600s) elapses, and exit with the worst per-item code.
A **per-project advisory lock** (`pg_advisory_xact_lock` over the project uuid, available
on PGlite and node-postgres alike) makes exactly one executor run a project: a second
concurrent `submit`/`approve` returns `conflict`.
The executor **continues past a failed or stale item** — each item is authorised,
executed and recorded independently, which is what makes `partially_failed` reachable —
and stops early only when the project is cancelled or the kill switch is observed.
Cancelling an `executing` project lets the in-flight item finish and moves every remaining
`approved`/`proposed` item to `cancelled` via `projectCancelled`.

Project status is derived, not independently stored-and-drifted. The derivation receives
the project submission marker because `draft` means the project was never submitted. The
**13** project statuses are `draft` (never submitted), `submitted`, `approved`, `partially_approved`
(≥1 rejected, ≥1 approved), `rejected`, `executing`, `executed`, `partially_failed`,
`failed`, `undone`, `partially_undone`, `cancelled`, `expired`. The derivation is a pure
function of the project's **write and undo** operation statuses — reads attached to a
project are association-only and are excluded (§3.12) — and is unit-tested exhaustively
against this precedence list, first match wins:

1. any item `undoing` → `undoing` is reported as `executing`
2. any item `executing` → `executing`
3. any item `approved` while ≥1 item left the approval stage (`executed`, `failed`,
   `undone`, `undo_failed`, `cancelled`, `expired`) and every remaining item is
   `approved` or `rejected` → `executing`
4. all items `undone` → `undone`; some `undone`/`undo_failed` → `partially_undone`
5. all items `failed` → `failed`; some `failed` with ≥1 `executed` → `partially_failed`
6. all items `executed` → `executed`
7. all items `expired` → `expired`; otherwise every item `executed`/`failed`/
   `cancelled`/`expired` → `cancelled`
8. all items `rejected` → `rejected`; ≥1 `approved` and ≥1 `rejected` → `partially_approved`
9. all items `approved` → `approved`
10. project submitted → `submitted` (items still `proposed`, or no write/undo items)
11. project never submitted → `draft`

Rules 4-7 are evaluated **over the non-rejected items** once ≥1 item has left the approval
stage, so a project that used per-item rejection still reaches a terminal status:
`{executed, rejected}` → `executed`, `{failed, rejected}` → `failed`,
`{executed, failed, rejected}` → `partially_failed`, `{cancelled, rejected}` → `cancelled`,
`{expired, rejected}` → `expired`. Rule 8 keeps the all-rejected and approved-plus-rejected
cases. Rules 4-10 are evaluated over the **write** records only; an undo record contributes
to the derivation solely through rules 1-2, because a successful compensation leaves its own
record `executed` and would otherwise make `undone` unreachable.

### 3.5 Credential and execution-mode model

Effective authority is the intersection of three layers (model borrowed from Vault's
agentic IAM, *PA §3(ii)*): the owner's standing Google grant (ceiling) ∩ the credential's
`grants` (policy) ∩ the concrete request payload (claims).

Authorisation of one proposed operation, in order — the first failure denies:

0. `ZTAB_KILL_SWITCH` is not engaged for this path (§3.9, SR-12) → else `forbidden`.
1. Credential exists, not revoked, not expired → else `unauthorized` / `credential_expired`.
2. The credential's `requestsPerMinute` bucket is not exhausted → else `rate_limited`.
3. `operationId` exists in the registry → else `not_found`.
4. `operationId` appears in `credential.grants` → else `forbidden`.
5. Input parses against the descriptor's zod schema → else `validation`.
6. Constraints satisfied under closed-world semantics (§3.6) → else `constraint_violation`.
7. Connection's `grantedScopes` ⊇ descriptor's `scopes` → else `scope_missing`.
8. Mode routing:
   - descriptor `readOnly: true` → execute immediately, record in the ledger, **never queue**.
   - credential `auto` and descriptor `reversible: true` → execute when the project is
     submitted, no owner interaction.
   - credential `auto` and descriptor `reversible: false` → **`approval_required`**. This
     is the AADP invariant, adopted literally: an operation with no registered compensating
     command may never run in auto mode (*PA §4 Borrow 2*).
   - credential `auto` and descriptor `riskClass: 'high'` without `allowHighRiskAuto`
     → **`forbidden`**.
   - credential `approval` → queue for owner approval.

**Re-evaluation at the durability boundary (SR-11).** Steps 0–8 are evaluated at proposal
time *and again by the executor immediately before `executionStarted`, for every item, in
both execution modes* — a credential revoked, expired or re-granted between propose and
execute, a connection that lost a scope, and an engaged kill switch all deny at that point
and the item lands in `failed` with the denying code. The executor also compares the live
credential's `executionMode` and `allowHighRiskAuto` with the values bound onto the project
at submit; any difference (or a project without a binding) fails the item with
`approval_invalid`, `reason: 'execution_binding_changed'`, so an edit of the credential row
alone cannot change what an already submitted project may do; a writer who also rewrites the
project's bound columns is owner-equivalent, as stated in threat model §5 (owner decision NO-4). Auto-mode items have no Approval row
and no approval freshness rules apply to them; their guard is "re-evaluation passes and
`now < project.expiresAt`". Approval-mode items additionally satisfy §3.8. The G7 suite
covers every branch of this re-evaluation.

**Two rate-limit buckets, counted in different places.** `requestsPerMinute` counts
**inbound HTTP requests** from that credential — a `--batch` proposal of 400 operations is
*one* request — and is checked in the authorisation chain (step 2). `googleCallsPerMinute`
and `googleCallsPerDay` count **outbound Google calls**, one per `google.call` audit event,
and are checked by the executor and by `POST /api/read` immediately before each call, not
at proposal. Exceeding the outbound bucket in the executor fails that item with
`rate_limited` and leaves the rest of the batch to the next window. Batch size is bounded
by `ZTAB_MAX_BATCH_ITEMS` (SR-15), never by the rate limiter. Defaults (600 / 1200 / 20000)
are chosen so the 400-item flagship scenario of §1 passes untouched.

**Boot-time invariant (fail to start, as onedoor does):** the composition root calls
`validateRegistry(descriptors, knownProviders)` (implemented in `core/server/registry.ts`)
over every descriptor, where `knownProviders` comes from `core/domain/operations/`. The
rules follow the `OperationMeta` union of §3.10: a `readOnly: true` entry must have neither
`captureState` nor `undo` and a `riskClass` of `low` or `medium`; a `readOnly: false,
reversible: true` entry must have both `captureState` and `undo`; a `readOnly: false,
reversible: false` entry must have `riskClass: 'irreversible'` and neither handler. Also
checked: duplicate id, constrainable path absent from the input schema, constrainable path
that is not a top-level key, and `provider` not matching a folder present under
`core/domain/operations/`. A violation throws before the server listens.

**Credential-creation invariants:** issuing an `auto` credential that grants any
non-reversible operation is rejected with `not_reversible` at creation time, not at
execution time. Issuing an `auto` credential that grants any `riskClass: 'high'` operation
(e.g. `gmail.messages.trash`, which is reversible but destructive-looking to the owner)
requires the explicit `allowHighRiskAuto: true` acknowledgement
(`ztab cred create --allow-high-risk-auto`); without it the request is refused with
`validation`, and with it the acknowledgement and the list of high-risk operation ids are
recorded in the `credential.issued` audit payload.

### 3.6 Constraint model (closed-world)

Vocabulary borrowed from `draft-niyikiza-oauth-attenuating-agent-tokens-01` (*PA §3(ii)*),
reduced to four kinds for the PoC:

| Kind | Shape | Applies to | Example |
|---|---|---|---|
| `exact` | `{ kind: 'exact', value: JsonScalar }` | scalar | `{ kind: 'exact', value: 'metadata' }` on `format` |
| `one_of` | `{ kind: 'one_of', values: JsonScalar[] }` | scalar or every element of an array | `addLabelIds ⊆ { Label_9, Label_12 }` |
| `pattern` | `{ kind: 'pattern', regex: string, flags?: string }`; RE2 syntax, `i` flag only | string | recipient `.*@(example\.org\|example\.com)` |
| `range` | `{ kind: 'range', min?: number, max?: number }` | number | `maxResults ≤ 100` |

Every constraint additionally carries `required?: boolean` (default `false`), which decides
what an *absent* argument means (see below).

Rules:

- **Closed world.** If `grant.constraints` is non-empty, then every argument path the
  descriptor declares as `constrainable` that is *present in the input* must have a
  constraint entry. An unconstrained present argument is `constraint_violation`, not a
  pass. This turns "I forgot to constrain `removeLabelIds`" into a denial (*PA §4 Borrow 3*).
- **Absence.** A constrained argument that is *absent* from the input passes, unless that
  constraint sets `required: true`, in which case absence is `constraint_violation` with
  `reason: 'required_absent'`. Uniform absence-denial would be wrong (`removeLabelIds`
  omitted is strictly narrower than any allowed value), but for some arguments absence
  *widens* scope instead: the descriptor marks those `absenceWidens: true` (in the MVP:
  `q`, `labelIds`, `format`, `includeSpamTrash`). Constraining an `absenceWidens` argument
  without `required: true` is accepted but **warns loudly** at credential creation and in
  `ztab cred create` output, naming the widening (e.g. "`q` constrained but not required —
  an input omitting `q` lists the whole mailbox").
- **Non-constrainable arguments are always allowed** when they parse against the input
  schema. Closed world scopes the *constrainable* surface the descriptor declares; it does
  not forbid `body`, `pageToken` or any other argument that carries no authority. An
  argument that should carry authority must be declared constrainable, not left implicit.
- **Array semantics.** A constraint on a path whose value is an array applies to **every
  element**; an empty array satisfies it vacuously.
- **Pattern syntax.** `pattern` constraints use RE2 syntax through the linear-time
  `re2js` engine. Backreferences, lookaround and `\u` escapes are rejected; the only
  accepted flag is `i`; the pattern is applied whole-string without owner-supplied
  `^`/`$` anchors.
- **Unknown path.** A constraint naming a path the descriptor does not declare constrainable
  — or naming a nested/dotted path, which the PoC's `ArgPath` does not support — is rejected
  at credential-creation time with `validation`.
- **Query-string constraints are advisory, not a scope boundary.** A `pattern` on
  `gmail.messages.list.q` cannot bound the read surface: Gmail's query language has `OR`,
  negation, `{}` and parentheses, so `^category:promotions` is satisfied by
  `category:promotions OR in:anywhere`. The credential UI and `ztab cred create` label `q`
  constraints **advisory** and the catalog documents that the enforceable way to scope
  reads is `labelIds` (`one_of`, `required: true`) plus `includeSpamTrash`
  (`exact: false`, `required: true`). SR-6's exfiltration surface is bounded by those two,
  never by `q`.
- **No constraint language at runtime.** Constraints are data compiled into typed
  validators at registry load; there is no Rego/CEL evaluation on the request path
  (cost question deferred to §10).
- The evaluator is a pure function in `core/domain/constraints.ts`:
  `evaluate(grant, descriptorMeta, input) → Result<void, ConstraintViolation>` with the
  violated path and kind in the error.

**Worked example.** Grant on `gmail.messages.modify`, whose constrainable paths are
`id`, `addLabelIds`, `removeLabelIds`:

```jsonc
{ "operationId": "gmail.messages.modify",
  "constraints": {
    "addLabelIds":    { "kind": "one_of", "values": ["Label_9"] },
    "removeLabelIds": { "kind": "one_of", "values": ["INBOX", "UNREAD"] } } }
```

| # | Input | Outcome |
|---|---|---|
| 1 | `{ id: "18f", addLabelIds: ["Label_9"], removeLabelIds: ["INBOX"] }` | **pass** |
| 2 | `{ id: "18f", addLabelIds: ["Label_9", "Label_12"] }` | **deny** `constraint_violation` — `path: "addLabelIds"`, `kind: "one_of"`, offending value `Label_12` |
| 3 | `{ id: "18f", removeLabelIds: [] }` | **pass** — empty array is vacuous |
| 4 | `{ id: "18f", addLabelIds: ["Label_9"] }` | **pass** — `removeLabelIds` absent, constraint not `required` |
| 5 | `{ id: "18f", addLabelIds: ["Label_9"], labelIds: ["X"] }` | **deny** `validation` — `labelIds` is not in the operation's input schema |

`id` carries no constraint entry, so any *present* `id` is `constraint_violation`
(`reason: 'unconstrained_present'`) — case 1–4 above are written as if the grant also
carried `"id": { "kind": "pattern", "regex": "^[0-9a-f]+$" }`; without it every one of them
denies. That is the closed world doing its job.

### 3.7 Canonical JSON and hashing

`canonicalize(value: JsonValue): string` in `core/domain/canonical-json.ts`: object keys
sorted by UTF-16 code unit, no insignificant whitespace, arrays order-preserving, numbers
serialised per `JSON.stringify` with `NaN`/`Infinity`/`undefined` rejected (throws). The
hash itself needs `node:crypto`, which `core/domain` may not import, so hashing is a port:
`HasherPort.sha256Hex(input: string): string`, implemented in `adapters/crypto`. Every
hash in this document is `sha256Hex(canonicalize(x))`.

### 3.8 Approval binding

An approval is valid at execution time only if **all** of the following still hold; any
mismatch fails closed with `approval_invalid` (adopted from the Action-Bound Approval
Protocol, *PA §7.3*, replacing the report's earlier hand-rolled hash sketch):

1. `boundInputHash` equals the current `inputHash` of the operation record.
2. `boundOperationId`, `boundCredentialId`, `boundResourceIds` unchanged.
3. `boundConstraintsHash` equals the hash of the credential's grant for this operation
   *now* — revoking a credential after approval invalidates its approvals (credentials are
   otherwise immutable, §3.2, so this is defense in depth).
4. `boundRegistryVersion` equals the descriptor's current version.
5. The approval is **bound to this operation record** (`operationRecordId` matches),
   `now < expiresAt`, and the approval has not been spent on a *different* record.

**Single-use means bound-to-one-record, not one-attempt.** Consumption (`consumedAt`) is
written in the **same database transaction** as the `approved → executing` transition, so a
crash cannot double-spend an approval across records. A *retry of the same record* — after
a provider failure, or an owner-initiated retry of an `interrupted` item — re-uses the same
approval row while `attempts < ZTAB_MAX_ATTEMPTS` and `now < approval.expiresAt`; the
executor re-runs the §3.5 re-evaluation and the §3.9 staleness check each time. Anything
else (a different record, an expired approval, attempts exhausted) requires a fresh owner
approval and returns `approval_invalid`.

Approval is **per project with per-item override**: the owner approves the project as a
whole, optionally passing `--reject-item <operationRecordId>` (repeatable). Each item gets
its own approval row with its own binding — the batch shape is AuthZEN AARP's items array
with per-item status (*PA §4 Borrow 5*), not a single project-level token.

**The approve request itself is bound to what the owner saw.** `approveProject` takes
`{ expectedProjectHash, rejectItemIds?, allowStale? }`:

- `expectedProjectHash` is mandatory and must equal the project's current `projectHash`
  (§3.2). A mismatch is `approval_invalid` ("project changed since preview").
- **A stored preview is mandatory.** Approving an item whose record has no `preview` /
  `previewedAt`, or whose preview is older than `ZTAB_PREVIEW_TTL_MINUTES` (default 15),
  fails closed with `approval_invalid` ("preview required"). `ztab project approve` runs
  `previewProject` first unless the owner already did; there is no path where the anchor is
  silently null because nobody previewed.
- **`allowStale` is an owner flag, never an agent flag.** It appears only on the approve
  request (`ztab project approve X --allow-stale`) and only the owner surface accepts it.
  The submit request has no such field: an agent cannot switch off the owner's TOCTOU
  protection.

**What the approver sees is rendered by trusted code, not by the agent.** The preview for
each operation is produced by the descriptor's `preview(input)` handler, which **re-fetches
the affected resources from Google** and renders from the normalised payload. The agent's
`note` and any agent-supplied strings are displayed in a visually distinct "untrusted"
block. This is a hard requirement, motivated by "Phishing for Gemini" and "What You Approve
Is What Executes" (*PA §7.2.2*, *PA §3(v)*).

### 3.9 Undo model

- Each write descriptor declares `captureState(ctx, input)` and `undo(ctx, preState,
  result)`. Capture runs **immediately before** the Google call, inside the `executing`
  transition, and its output is persisted before the call is made (two-phase decide/report,
  *PA §4 Borrow 1*) — so a crash between capture and call is distinguishable from a no-op.
- **Restore by explicit set, never by inverse delta.** For `gmail.messages.modify` the
  pre-state is the complete `labelIds` array of each affected message; undo issues a
  `modify` computed as `addLabelIds = captured \ current`, `removeLabelIds = current \
  captured`, derived from the captured absolute set. Delta replay is the trap mailbox-mcp is
  honest about (*PA §4 Avoid 6*, *PA §4 Borrow 7*).
- **Undo is itself an audited operation.** It creates a new `OperationRecord` with
  `kind: 'undo'`, its own input, pre-state, result and ledger row, linked by
  `undoesOperationId`. It is authorised by the owner directly: the use-case writes an
  `undo.requested` audit event (actor `owner`) and the record takes the
  `proposed → ownerInitiated → approved` transition — there is no Approval row and none is
  required, and G1 accepts that audit event as the authorisation record for `kind: 'undo'`
  writes.
- **Undo of an undo is permitted only when the compensation is itself reversible.** Each
  descriptor declares `undoReversible` alongside `reversible`, and the undo record inherits
  it: `true` for `messages.modify`, `threads.modify`, `trash` and `untrash` (their
  compensations are further label/trash changes with their own capture); `false` for
  `labels.create` and `drafts.create`, whose compensations are `labels.delete` /
  `drafts.delete` and are performed permanently by Google. `ztab op undo` on an undo record
  with `undoReversible: false` returns `not_reversible`.
- **Batch undo is LIFO and targets only original writes**: `ztab project undo X` selects
  the project's `kind: 'write'` records in status `executed`, in descending `sequence`, and
  skips everything else. Records that are already `undone`/`undoing`, `kind: 'undo'`
  records, reads, failed items and records whose `preState` was purged by retention are
  reported in a `skipped` array with a reason — so running `ztab project undo X` twice is a
  no-op, never a redo. A single item can be undone with `ztab op undo <id>`.
- **Non-reversible operations are flagged** (`reversible: false`, `riskClass:
  'irreversible'`), are approval-only (§3.5), and `undo` on them returns `not_reversible`.
  So does undo on a record whose `preStatePurgedAt` is set, with a message naming
  `ZTAB_LEDGER_RETENTION_DAYS`.
- **A failed compensation is retryable.** The undo record goes to `failed`; the original
  goes to `undo_failed` with the compensation's error in `error.details` and is **never**
  marked `undone`. The owner retries with `ztab op undo <id>` again, which takes
  `undo_failed → undoStarted → undoing` and creates a fresh undo record. Retry is safe
  because restoration is by explicit set: re-applying the captured `labelIds` is idempotent.
- **Staleness check (time-of-check/time-of-use).** The anchor is
  `boundPreStateHash = sha256Hex(canonicalize(captureState(ctx, input)))`, computed
  **server-side inside `previewProject`** (which calls both `captureState` and `preview`,
  storing the block on the record) and copied onto the Approval row by `approveProject`.
  The executor re-runs the *same* `captureState` handler immediately before the call and
  compares hashes — one handler, one payload shape, on both sides; `preview()`'s
  `PreviewBlock` is for human rendering and is never hashed. A mismatch fails the item with
  `stale_target` unless the owner approved with `allowStale: true` (§3.8). Operations
  without a `captureState` handler have `boundPreStateHash: null` and skip the check
  entirely. **Auto-mode items run no staleness check**: they have no approval, no owner
  time-of-check, and capture once at execution. Motivation: "Temporary Authority, Permanent
  Effects" (*PA §7.2.2*).
- **The kill switch does not block undo.** `ZTAB_KILL_SWITCH=agent-writes` (the value
  `true` is accepted as an alias) refuses every *agent-initiated* write path before policy
  lookup while leaving reads and **owner-initiated undo** available — undo is what an owner
  most needs during the incident that made them engage the switch.
  `ZTAB_KILL_SWITCH=all` additionally refuses undo, for the case where the bridge itself is
  suspect (SR-12).
- Gmail's own trash window is treated as a **second** layer of safety, never the primary
  one (*PA §4 Borrow 7*).

### 3.10 Operation registry descriptor

A descriptor is assembled at composition time from two halves: **metadata** (pure, in
`core/domain/operations/<provider>/`) and **handlers** (in
`adapters/google/operations/<provider>/`). The split is what lets the constraint engine,
the CLI catalog and the web UI reason about operations without importing adapters.

`OperationMeta` is a **discriminated union**, so the type itself forbids the combinations
the boot validator would otherwise have to reject (a read operation has no `reversible`
question to answer; an irreversible operation cannot claim a low risk class):

```ts
type ConstrainableArg = { path: string; absenceWidens?: boolean };

type OperationMetaBase = {
  id: string;
  provider: string;            // validated at registry load against the folders present
  version: string;
  title: string;
  scopes: readonly string[];
  input: z.ZodType<JsonObject>;
  constrainable: readonly ConstrainableArg[];
  idempotent: boolean;         // safe to re-issue after an uncertain outcome
};

export type OperationMeta =
  | (OperationMetaBase & { readOnly: true;  riskClass: 'low' | 'medium' })
  | (OperationMetaBase & { readOnly: false; reversible: true;  undoReversible: boolean;
                           riskClass: 'low' | 'medium' | 'high' })
  | (OperationMetaBase & { readOnly: false; reversible: false; riskClass: 'irreversible' });
```

```ts
export type ProviderCtx = {
  connection: GoogleConnection;          // metadata only; no token material
  tokenSupplier: TokenSupplierPort;      // hands an authorised client, never a raw token
  audit: AuditSink;                      // emits `google.call` events with a callKind
};

export type OperationHandlers = {
  resourceSelector: (input: JsonObject) => readonly string[];
  execute: (ctx: ProviderCtx, input: JsonObject) => Promise<Result<JsonValue, AppError>>;
  captureState?: (ctx: ProviderCtx, input: JsonObject) => Promise<Result<JsonValue, AppError>>;
  undo?: (ctx: ProviderCtx, pre: JsonValue, result: JsonValue) => Promise<Result<JsonValue, AppError>>;
  preview: (ctx: ProviderCtx, input: JsonObject) => Promise<Result<PreviewBlock, AppError>>;
};
```

`ProviderCtx` lives in `core/server/ports.ts` and is provider-neutral. Each provider
declares **its own** API port and obtains it through `ctx.tokenSupplier` — `GmailApiPort`
today, `DriveApiPort` when Drive lands — so a new provider adds a port and a handler folder
without touching the executor, the ledger or the approval path.

`PreviewBlock` is a closed union of **provider-neutral** trusted render primitives, so the
approval UI and every use-case that consumes a preview stay free of Gmail vocabulary (G4)
and the approval subsystem needs no edit when Drive arrives:

```ts
type PreviewBlock =
  | { kind: 'resource'; provider: string; id: string; title: string;
      subtitle?: string; meta: Record<string, string> }
  | { kind: 'diff'; label: string; adding: readonly string[]; removing: readonly string[] }
  | { kind: 'count'; label: string; value: number }
  | { kind: 'text'; label: string; value: string }        // full body of a send, verbatim
  | { kind: 'unavailable'; reason: string }
  | { kind: 'group'; blocks: readonly PreviewBlock[] };
```

A Gmail message renders as `resource` with `meta: { from, date, labels }`; a label change
renders as `diff`; a draft renders as a `group` of `resource` + `text`. No handler may
return HTML or markdown — enforced by the type and by a test. A structural test asserts the
union contains no provider-specific kind name.

`version` is bumped whenever `input`, `constrainable` or the semantics of `execute` change;
bumping invalidates outstanding approvals (§3.8).

### 3.11 MVP Gmail operation catalog

Scopes marked **(verify)** must be confirmed against a real personal account from live
403s, not from documentation — Google's own configure page and tool reference contradict
each other (*PA §3(iv)*, *PA §4 Verify 4*). What *is* verified: `label_message` /
`unlabel_message` require `gmail.modify` or `https://mail.google.com/`, and
`gmail.modify.restricted` is a Workspace/DWD-only scope unusable on a personal account.
`https://mail.google.com/` (permanent delete) is **never requested**.

| Operation id | Scope(s) | Read-only | Reversible | Undo reversible | Idempotent | Risk | Constrainable args | Pre-state | Undo |
|---|---|---|---|---|---|---|---|---|---|
| `gmail.labels.list` | `gmail.readonly` | yes | n/a | n/a | yes | low | — | — | — |
| `gmail.messages.list` | `gmail.readonly` | yes | n/a | n/a | yes | low | `q` *(advisory)*, `labelIds` °, `maxResults`, `includeSpamTrash` ° | — | — |
| `gmail.messages.get` | `gmail.readonly` | yes | n/a | n/a | yes | low | `id`, `format` ° | — | — |
| `gmail.threads.get` | `gmail.readonly` | yes | n/a | n/a | yes | low | `id`, `format` ° | — | — |
| `gmail.messages.modify` | `gmail.modify` | no | yes | yes | yes | medium | `id`, `addLabelIds`, `removeLabelIds`; adding `TRASH` or `SPAM` is refused, use `gmail.messages.trash` for the high-risk path | `labelIds` of the message + `historyId` | `modify` restoring the captured set |
| `gmail.threads.modify` | `gmail.modify` | no | yes | yes | yes | medium | `id`, `addLabelIds`, `removeLabelIds`; adding `TRASH` or `SPAM` is refused, use `gmail.messages.trash` for the high-risk path | `labelIds` per message in the thread | per-message `modify` restoring each captured set |
| `gmail.labels.create` | `gmail.modify` | no | yes | **no** | **no** | low | `name`, `labelListVisibility`, `messageListVisibility` | snapshot of existing label names + ids | `labels.delete` of the created id, guarded (see notes) |
| `gmail.drafts.create` | `gmail.modify` | no | yes | **no** | **no** | medium | `to`, `cc`, `bcc`, `subject`, `threadId` | `{}` (no prior state); the created draft id and its `historyId`/snippet land in `result` | `drafts.delete` of the created id, guarded (see notes) |
| `gmail.messages.send` | `gmail.send` **(verify)** | no | **no** | n/a | **no** | irreversible | `to`, `cc`, `bcc`, `subject` | — | — (approval-only) |
| `gmail.messages.trash` | `gmail.modify` | no | yes | yes | yes | high | `id` | `labelIds` + `trashed` | `messages.untrash`, then `modify` to the captured `labelIds` |
| `gmail.messages.untrash` | `gmail.modify` | no | yes | yes | yes | medium | `id` | `labelIds` + `trashed` | `messages.trash` |

° = `absenceWidens: true` (§3.6): omitting the argument widens scope, so constraining it
without `required: true` raises a credential-creation warning.

**Requested scopes are a minimal covering set, not the union of the table.** `gmail.modify`
already authorises every label, thread, draft and trash call in this catalog, and
`gmail.compose` itself permits sending — requesting `readonly`, `modify`, `labels`,
`compose` *and* `send` would inflate the consent screen without buying any least privilege.
`ztab google connect` computes the **minimal covering set** over the registry (expected:
`gmail.modify` plus `gmail.send`, with `gmail.labels` added only if `ztab google probe`
shows `labels.create` genuinely needs it) and requests that. Per-descriptor `scopes` stay in
the catalog because they drive the `scope_missing` check against `grantedScopes`, not
because they are requested individually. **The owner-level ceiling is therefore
`gmail.modify` + `gmail.send`: everything except permanent delete.** The whole point of the
bridge is that agents never reach that ceiling — it is narrowed by credentials,
constraints, approval and the ledger, not by the Google grant.

Notes:
- Mark read/unread = `messages.modify` with `removeLabelIds: ['UNREAD']` / `addLabelIds`.
  Archive = `removeLabelIds: ['INBOX']`. Star = `addLabelIds: ['STARRED']`. No separate
  operation ids; constraints on `addLabelIds`/`removeLabelIds` are what narrows them.
- Adding `TRASH` or `SPAM` through `messages.modify` or `threads.modify` is refused; agents
  must use `gmail.messages.trash`, the high-risk operation whose auto-mode use requires
  `allowHighRiskAuto`.
- `gmail.messages.send` is approval-only **by construction** (`reversible: false` → §3.5),
  not by policy, and its `to`/`cc`/`bcc` are expected to carry a `pattern` constraint
  restricting the recipient domain.
- `gmail.messages.trash` is reversible but `riskClass: 'high'`; granting it to an `auto`
  credential requires the explicit `allowHighRiskAuto` acknowledgement (§3.5).
- **Guarded compensations for create operations.** `labels.delete` and `drafts.delete` are
  permanent at Google, so both compensations refuse to run on anything the bridge did not
  create inside this project and refuse to run on something that has since been used:
  `labels.create` undo requires the label id to still exist, its `name` to be unchanged and
  Google to report `messagesTotal === 0` (nothing has been filed under it), otherwise
  `undo_failed` with a message naming the reason; `drafts.create` undo requires the draft to
  be unchanged since creation (stored `historyId`/snippet still match), otherwise
  `undo_failed`. Deleting a label or a draft **the bridge itself created in the same
  project** is the sanctioned compensation and is the only deletion the registry performs
  (§7). Neither compensation is itself reversible (`undoReversible: false`).
- Permanent delete of **messages and threads** (`messages.delete`, `threads.delete`) is
  excluded **forever** and is not a registry entry — see §7.
- Read scoping that actually holds is `labelIds` + `includeSpamTrash: exact false`, both
  `required: true`; a `pattern` on `q` is advisory only (§3.6).

### 3.12 HTTP API

Base path `/api`. Envelope `{ ok: true, data } | { ok: false, error: { code, message,
details? } }` (agentproofarch §3.3). Agent routes require
`Authorization: Bearer ztab_<credentialId>_<secret>`. Owner routes carry no authentication
in the PoC and are refused unless the connection arrives on the loopback interface or
`ZTAB_OWNER_ALLOW_REMOTE=true` is set (Tailscale case) — see SR-2 and the trust-boundary
statement in SR-21.

**Authorisation is type-forced, not prose.** `core/domain/actor.ts` declares

```ts
type Actor =
  | { kind: 'agent'; credential: Credential }
  | { kind: 'owner' }
  | { kind: 'system' };

type Capability =
  | 'project:create' | 'project:propose' | 'project:submit' | 'project:read'
  | 'project:cancel' | 'project:approve' | 'project:reject' | 'project:preview'
  | 'project:undo' | 'read:execute' | 'registry:read'
  | 'credential:issue' | 'credential:revoke' | 'credential:read'
  | 'connection:manage' | 'connection:read' | 'audit:read' | 'keys:manage';

const CAPABILITY_MATRIX: Readonly<Record<Capability, readonly Actor['kind'][]>> = { … };
```

Every use-case opens with `authorize(ctx, capability)` — default deny, exhaustive over the
`Capability` union so a new capability without a matrix row fails typecheck — and the route
table below names capabilities rather than describing callers in prose. A config-regression
probe (the foundation's pattern) snapshots the matrix so a widening is a visible diff.
**A request carrying a bearer token is always an agent, even from loopback**: the owner
surface is the *absence* of a bearer plus a loopback peer, so an agent cannot reach an
owner capability by presenting its own credential. Agent-visible rows additionally scope by
`credential.id` (an agent sees only its own projects; others' ids return `not_found`).

| Method + path | Capability | Purpose | Notable errors |
|---|---|---|---|
| `GET /api/health` | — (public) | liveness + version | — |
| `GET /api/health/live` | — (public) | process liveness | — |
| `GET /api/health/ready` | — (public) | db ping | `internal` |
| `GET /api/registry/operations` | `registry:read` | operation catalog with metadata | — |
| `POST /api/projects` | `project:create` | create a project `{ name, note? }` | `unauthorized`, `rate_limited` |
| `GET /api/projects` | `project:read` | list (agent scoped to its own credential) | — |
| `GET /api/projects/:id` | `project:read` | project + operations + derived status (poll target) | `not_found` |
| `GET /api/projects/:id/preview` | `project:preview` | Google-refetched previews per item; stores `preview`, `previewedAt` and the staleness anchor on each record | `provider_error` |
| `POST /api/projects/:id/operations` | `project:propose` | propose `{ operationId, input, clientRef? }` or `{ items: [...] }`; **refused with `conflict` unless the project is `draft`**; a `readOnly` descriptor is refused with `validation` ("use /api/read") | `constraint_violation`, `forbidden`, `validation`, `conflict` |
| `POST /api/projects/:id/submit` | `project:submit` | freeze the project (assign `sequence`, `expiresAt`, `projectHash`); auto mode **enqueues** the executor and returns immediately | `approval_required` (informational, in data), `conflict` |
| `POST /api/projects/:id/approve` | `project:approve` | `{ expectedProjectHash, rejectItemIds?, allowStale? }` → mints approvals and **enqueues** the executor; returns the project in `executing` | `approval_invalid`, `conflict` |
| `POST /api/projects/:id/reject` | `project:reject` | reject the whole project | `conflict` |
| `POST /api/projects/:id/cancel` | `project:cancel` | cancel: `draft`/`submitted` cancels outright; `executing` lets the in-flight item finish and cancels the rest | `conflict` |
| `POST /api/projects/:id/undo` | `project:undo` | LIFO undo of `kind: 'write'` items in `executed`; returns `{ undone[], skipped[] }` | `not_reversible` |
| `POST /api/operations/:id/undo` | `project:undo` | undo one item, or retry an `undo_failed` one | `not_reversible`, `undo_failed` |
| `POST /api/operations/:id/retry` | `project:approve` | owner-initiated retry of a `failed`/`interrupted` item; refuses for `idempotent: false` unless `{ confirmedOutcome: true }` | `conflict`, `approval_invalid` |
| `GET /api/operations/:id` | `project:read` | one record incl. result | `not_found` |
| `POST /api/read` | `read:execute` | `{ operationId, input, projectId? }`, executes immediately | `forbidden`, `constraint_violation`, `rate_limited` |
| `GET /api/credentials` | `credential:read` | list (never returns secrets) | — |
| `POST /api/credentials` | `credential:issue` | issue; returns the secret **once** | `not_reversible`, `validation` |
| `POST /api/credentials/:id/revoke` | `credential:revoke` | revoke (there is no edit route — §3.2) | `not_found` |
| `GET /api/connections` | `connection:read` | list Google connections | — |
| `POST /api/connections/start` | `connection:manage` | `{ label }` → `{ pendingId, authUrl, port }` | `conflict` |
| `POST /api/connections/:pendingId/complete` | `connection:manage` | `{ code, state }` → server exchanges the code, stores tokens, returns the connection | `validation`, `provider_error` |
| `POST /api/connections/:id/reconnect` | `connection:manage` | begin re-consent, keep the id; completed by the same `complete` route | `not_found` |
| `DELETE /api/connections/:id` | `connection:manage` | revoke at Google and delete tokens | `provider_error` |
| `POST /api/connections/probe` | `connection:manage` | run an operation's harmless scope probe against a connection | `scope_missing`, `provider_error` |
| `GET /api/audit` | `audit:read` | paginated audit events | — |
| `POST /api/audit/verify` | `audit:read` | verify the hash chain, return the head `{ seq, hash }` | `internal` |

**OAuth topology (why there are two routes).** The CLI never sees a token, a code verifier
or the client secret (SR-1). `start` makes the server mint the PKCE verifier and `state`,
build the auth URL with `redirect_uri=http://127.0.0.1:<port>/callback`, and return
`{ pendingId, authUrl, port }`. The **CLI** opens a loopback listener on that port on the
machine where the owner's browser runs, receives `code` + `state`, and posts them to
`POST /api/connections/:pendingId/complete`. The **server** exchanges the code with the
verifier it kept, reads `userinfo.email`, stores `grantedScopes` as returned and both
tokens encrypted. This is what makes the flow work when the server is headless and the
browser is on another machine across Tailscale, where a redirect to the *server's*
loopback would never arrive. `reconnect` uses the identical shape against an existing
connection id.

**Idempotent proposals.** `clientRef` is an optional agent-supplied key, unique per
project. Re-proposing an existing `(projectId, clientRef)` pair returns the existing record
with `created: false` instead of a duplicate — so a network retry of a 400-line JSONL batch
does not send twice and does not corrupt item counts. Without `clientRef` the proposal is
not idempotent and duplicates are the agent's problem.

### 3.13 CLI (`ztab`)

Every command supports `--json` (exactly one JSON envelope on stdout) and exits with the
code mapped from `ErrorCode`. Agent commands read `ZTAB_TOKEN` (or `--token`); owner
commands need none. `--server` defaults to `http://127.0.0.1:47310`.

| Command | Caller | Maps to |
|---|---|---|
| `ztab health` | any | `GET /api/health` |
| `ztab google connect --label <l>` | owner | `POST /api/connections/start`, run the loopback listener, then `POST /api/connections/:pendingId/complete` |
| `ztab google list` / `ztab google reconnect <id>` / `ztab google disconnect <id>` / `ztab google probe --operation <id>` | owner | connection routes |
| `ztab cred create --name N --connection C --mode auto\|approval --allow <opId> --constrain '<expr>' [--allow-high-risk-auto] [--expires …] [--requests-per-minute …] [--google-calls-per-minute …]` | owner | `POST /api/credentials` |
| `ztab cred list` / `ztab cred revoke <id>` | owner | credential routes |
| `ztab ops catalog [--provider gmail]` | any | `GET /api/registry/operations` |
| `ztab project create --name X [--note …]` | agent | `POST /api/projects` |
| `ztab op propose <opId> --project X --input '<json>' [--client-ref R]` | agent | `POST /api/projects/:id/operations` |
| `ztab project submit X [--wait] [--wait-timeout <s>]` | agent | `POST /api/projects/:id/submit`, then poll `GET /api/projects/:id` |
| `ztab project list [--status …]` / `ztab project show X [--preview] [--all]` | agent, owner | project routes |
| `ztab project approve X [--reject-item <id>]… [--allow-stale] [--expect-hash H] [--wait]` | owner | `GET …/preview` (unless already previewed), then `POST /api/projects/:id/approve` |
| `ztab project reject X` / `ztab project cancel X` | owner, agent | project routes |
| `ztab project undo X` / `ztab op undo <id>` / `ztab op retry <id>` | owner | undo and retry routes |
| `ztab gmail labels list` | agent | `POST /api/read` |
| `ztab gmail labels create --name N --project X` | agent | propose into project X |
| `ztab gmail messages list --query '<q>' [--max 100]` | agent | `POST /api/read` |
| `ztab gmail messages get <id> [--format metadata]` | agent | `POST /api/read` |
| `ztab gmail threads get <id>` | agent | `POST /api/read` |
| `ztab audit list [--since …]` / `ztab audit verify` | owner | audit routes |

`--constrain` expression grammar. Operation ids contain dots, so the operation id and the
argument path are separated by a **colon**, and the whole expression is one quoted token:

```
--constrain '<opId>:<path><op><expr>'
   <op> = '='   exact, or one_of when <expr> contains '|'
        = '~='  pattern (RE2 regex, applied whole-string; a leading '^' or trailing
                 '$' is rejected at issuance, because the anchors are already implied)
        = ':in' range, <expr> = '<min>..<max>' with either side optional
   suffix '!'   on <path> marks the constraint required (denies absence, §3.6)
```

Values are **typed by the zod schema of that path**, never guessed from the text: `=50` on
a numeric argument is the number 50, on a string argument the string `"50"`, and
`=a..b` on a string argument is the literal string `a..b` because ranges use the explicit
`:in` operator. Examples:

```
--constrain 'gmail.messages.modify:addLabelIds=Label_9|Label_12'
--constrain 'gmail.messages.modify:removeLabelIds=INBOX|UNREAD'
--constrain 'gmail.messages.list:labelIds!=Label_9'          # required
--constrain 'gmail.messages.list:maxResults:in=1..100'
--constrain 'gmail.messages.send:to~=.*@(example\.org|example\.com)'
```

### 3.14 End-to-end agent flow

```
ztab project create --name "newsletter triage" --json            → { projectId }
ztab gmail messages list --query "category:promotions older_than:1y" --json
ztab op propose gmail.messages.modify --project P \
    --input '{"id":"18f…","addLabelIds":["Label_9"],"removeLabelIds":["INBOX","UNREAD"]}'
…                                                                (repeat per message)
ztab project submit P --json
  → auto credential:     { status: "executing" } immediately; --wait polls to a terminal status
  → approval credential: { status: "submitted", awaiting: "owner" }, exit 0
ztab project show P --preview --json        (owner; previews re-fetched from Google,
                                            stored with the staleness anchor)
ztab project approve P --reject-item op-17 --expect-hash <projectHash> --wait --json
  → approvals minted and bound, executor job enqueued, { status: "executing" };
    --wait polls GET /api/projects/P until terminal, exit = worst per-item code
ztab project undo P --json                  (owner; LIFO over executed writes,
                                            { undone[], skipped[] }, each undo a new record)
```

The HTTP equivalents are the routes of §3.12 in the same order. Nothing in the flow
requires a browser except the one-time `ztab google connect` consent screen.

### 3.15 Error taxonomy additions

agentproofarch's `ErrorCode` union is inherited minus `tenant_not_found` (no tenancy here),
and extended. Exit codes are added exhaustively to `core/contract/http-status.ts`.

| Code | HTTP | Exit | Meaning |
|---|---|---|---|
| `validation` | 400 | 2 | inherited |
| `unauthorized` | 401 | 3 | inherited — missing/unknown bearer |
| `forbidden` | 403 | 4 | inherited — operation not granted to this credential |
| `not_found` | 404 | 5 | inherited |
| `conflict` | 409 | 6 | inherited — illegal state transition |
| `internal` | 500 | 10 | inherited |
| `constraint_violation` | 403 | 20 | an argument failed or was unconstrained under closed world |
| `approval_required` | 409 | 21 | write needs owner approval and none exists |
| `approval_invalid` | 409 | 22 | binding mismatch, expired, or already consumed |
| `credential_expired` | 401 | 23 | expired or revoked credential |
| `rate_limited` | 429 | 24 | credential rate limit exceeded |
| `provider_error` | 502 | 25 | Google returned an error (status echoed in `details`) |
| `not_reversible` | 409 | 26 | undo requested on a non-reversible operation, or `auto` + non-reversible |
| `reauth_required` | 409 | 27 | connection is `needs_reconnect` (refresh token dead) |
| `undo_failed` | 500 | 28 | compensation itself failed; the **original** record is left in `undo_failed`, the undo record in `failed` |
| `stale_target` | 409 | 29 | target changed between approval and execution |
| `scope_missing` | 403 | 30 | connection lacks a scope the descriptor requires |
| `interrupted` | 500 | 31 | the process died mid-execution; applied at boot to records found in `executing`, never auto-re-run |
| `uncertain_outcome` | 500 | 32 | a non-idempotent call (send / drafts.create / labels.create) failed with a timeout or 5xx and may already have taken effect; owner must inspect before retry |

---

## 4. User Stories

Each story is one focused implementation session. "Check and smoke pass" means
`pnpm run check` (typecheck + ESLint boundaries + dependency-cruiser + knip + vitest) and
`pnpm run smoke` are both green. Owner code rule for every story: **zero code comments
except a non-obvious why**.

`smoke` is a *moving* gate: it always drives the runtime that exists at that story, never a
runtime that does not exist yet. Every story that changes the runtime path therefore states
its **smoke content at this story**, and a story may only *grow* the gate — never leave it
red, never delete coverage a previous story added.

### Phase 0 — Bootstrap from agentproofarch

### US-001: Harvest the foundation skeleton
**Description:** As a developer, I want the agentproofarch v1.4.0 skeleton in this repo with everything the bridge does not need removed, so later work starts from green gates and no dead tenancy code.

**Acceptance Criteria:**
- [ ] `core/{domain,contract,server,client}`, `adapters/db`, `apps/{server,cli}` present with agentproofarch's tsconfig strictness (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`) and path aliases
- [ ] ESLint boundaries + dependency-cruiser configs carried over and passing, with layer names adjusted to §3.1 (no `domain-provisioning`, no `auth`)
- [ ] Removed: tenancy (`tenants`, `tenant_admins`, `tenant_domains`), todos, boards, members, Better Auth, Vercel/Caddy adapters, `apps/web`
- [ ] `package.json` is single-package, pnpm, `engines.node >= 24`; `pnpm run check` script aggregates typecheck + lint + depcruise + knip + vitest
- [ ] A proof test: a fixture importing `core/server` from `apps/cli` makes `check` fail (demonstrated in the story log, fixture removed)
- [ ] **Smoke content at this story:** the inherited todos/sign-in smoke is *replaced*, not carried, in the same commit that deletes those features — reduced to "boot `entry.node.ts` on an ephemeral 47xxx port against the inherited Postgres (`db:up`) → `GET /api/health` → `ztab health` → assert the envelope and exit code 0, then a dead-server run asserting exit 10"
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-002: PGlite-backed persistence with a Postgres escape hatch
**Description:** As a developer, I want Drizzle on the Postgres dialect with PGlite as the default driver, so the PoC needs no daemon and no Docker.

**Acceptance Criteria:**
- [ ] `adapters/db` uses `drizzle-orm/pglite` and `drizzle-orm/node-postgres` behind one driver factory selected by `ZTAB_DB_DRIVER` (`pglite` default, `postgres` optional)
- [ ] `drizzle-kit` configured for the `postgresql` dialect; `db:generate` / `db:migrate` scripts run migrations on PGlite
- [ ] PGlite data directory from `ZTAB_DB_PATH` (default `./.ztab/db`), gitignored
- [ ] `HealthPort` ping implemented for both drivers; `GET /api/health/ready` returns an envelope
- [ ] Integration test asserting the same repository test suite passes on PGlite
- [ ] **Smoke content at this story:** the minimal US-001 smoke is switched from `db:up` Postgres to an isolated PGlite database in a temp dir (created, migrated and removed by the gate); `db:up` and the Postgres assumption leave the gate entirely in this story
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-003: Error taxonomy and exit codes for the bridge
**Description:** As an agent, I want every failure to carry a stable code and exit code, so I can branch on outcomes without parsing prose.

**Acceptance Criteria:**
- [ ] `ErrorCode` closed union in `core/domain/errors.ts` exactly matching §3.15 (`tenant_not_found` removed)
- [ ] Exhaustive `ErrorCode → HTTP status` and `ErrorCode → exit code` maps in `core/contract/http-status.ts`, with a test proving exhaustiveness (adding a code without a mapping fails typecheck)
- [ ] `Result<T, AppError>` helpers plus constructors for each new code, unit-tested
- [ ] The Hono `onError` edge maps unknown throws to `internal` with no stack trace in the response
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-004: `ztab` CLI skeleton with the agent envelope
**Description:** As an agent, I want a `ztab` binary that prints exactly one JSON document and exits with taxonomy codes, so the CLI is machine-usable from day one.

**Acceptance Criteria:**
- [ ] `apps/cli` on commander, binary name `ztab`, `--json`, `--server` (default `http://127.0.0.1:47310`), `--token`/`ZTAB_TOKEN`
- [ ] `ztab health` works end to end through `core/client`
- [ ] With `--json`, stdout carries exactly one envelope and nothing else; human mode renders a table; errors go to stderr
- [ ] Exit codes come from the taxonomy map; `ztab health` against a dead server exits 10
- [ ] Unit tests for the envelope printer and exit-code mapper
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-005: Runtime gate (`pnpm run smoke`) for the bridge
**Description:** As a developer, I want the runtime gate to boot the real server on an isolated database and drive the CLI, so static-green is never mistaken for working.

**Acceptance Criteria:**
- [ ] `smoke` verifies the installed tree matches `pnpm-lock.yaml`, creates an isolated PGlite database in a temp dir, migrates it, boots `entry.node.ts` on an ephemeral 47xxx port
- [ ] **Smoke content at this story:** grown from US-002's minimal gate to `ztab health` → `ztab ops catalog` (empty is fine at this stage) → an intentional `unauthorized` call, asserting envelopes and exit codes (0, 3, 10)
- [ ] The smoke database is never the dev database; the temp dir is removed afterwards
- [ ] Runs in under 30s warm on the dev box
- [ ] `pnpm run check` and `pnpm run smoke` pass

### Phase 1 — Core domain, ledger and constraint engine

### US-006: Domain entities and schemas
**Description:** As a developer, I want every entity of §3.2 expressed once as zod schemas in `core/domain`, so contract, persistence and clients share one vocabulary.

**Acceptance Criteria:**
- [ ] Schemas + inferred types for `GoogleConnection`, `Credential`, `Grant`, `Project`, `OperationRecord`, `Approval`, `AuditEvent`, `EncryptedBlob` with the exact fields of §3.2 — including `EncryptedBlob.kid` from day one, `Project.expiresAt: iso | null`, `OperationRecord.sequence: integer | null`, `clientRef`, `preStatePurgedAt`, `preview`/`previewedAt`, and `AuditEvent.payloadHash`/`callKind`
- [ ] `Actor` and the closed `Capability` union of §3.12 in `core/domain/actor.ts`, with `CAPABILITY_MATRIX` exhaustive over `Capability` (a missing row fails typecheck) and a config-regression snapshot test over the matrix
- [ ] `core/domain` imports zod only (lint-enforced); no `node:crypto`, no drivers
- [ ] Secrets are unrepresentable in a serialisable entity: `Credential` has `secretHash`, never `secret`; a test asserts no schema field is named `secret`, `token` or `refreshToken` in plaintext form
- [ ] Round-trip parse tests per schema, including rejection of unknown keys (`.strict()`)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-007: Operation state machine as a transition table
**Description:** As a developer, I want the lifecycle of §3.4 as plain data with derived guards, so the executor and any UI cannot disagree about legality.

**Acceptance Criteria:**
- [ ] `core/domain/state-machine.ts` exports the transition table as a `Readonly<Record<OperationStatus, Readonly<Record<TransitionEvent, …>>>>`; adding a status without deciding its transitions fails typecheck
- [ ] `applyTransition(status, event, guardCtx) → Result<OperationStatus, AppError>`; an illegal pair returns `conflict`, a missing guard verdict **throws** (fail loud, never permissive)
- [ ] Pure `deriveProjectStatus(operations[], { submitted }) → ProjectStatus` covering all **13** project statuses of §3.4, following its precedence list exactly, ignoring `kind: 'read'` records
- [ ] The §3.4 table includes `ownerInitiated`, `interrupted`, `projectCancelled` from `approved`, and `undo_failed → undoStarted`; each has its own guard test
- [ ] Exhaustive tests: every legal pair transitions, a sampled sweep of illegal pairs returns `conflict`, and a planted mutant (one guard deleted) fails the suite
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-008: Canonical JSON, hashing and injected primitives
**Description:** As a developer, I want deterministic payload hashing behind a port, so approval binding is stable and `core/domain` stays pure.

**Acceptance Criteria:**
- [ ] `canonicalize` per §3.7 with tests: key order irrelevant, whitespace irrelevant, array order significant, `NaN`/`Infinity`/`undefined` throw
- [ ] `HasherPort` in `core/server/ports.ts`, `adapters/crypto/hasher.ts` implementing sha-256 hex; `IdGenerator` and `Clock` ports as in agentproofarch
- [ ] Property test: two structurally equal payloads produce equal hashes across 500 generated objects; one differing byte produces a different hash
- [ ] No use-case reads `Date.now()` or `crypto.randomUUID()` directly (lint rule + test)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-009: Constraint vocabulary and closed-world evaluator
**Description:** As an owner, I want per-argument constraints that deny anything I did not explicitly allow, so a forgotten argument is a denial rather than a hole.

**Acceptance Criteria:**
- [ ] `Constraint` union (`exact`, `one_of`, `pattern`, `range`), each with `required?: boolean`, as zod schemas in `core/domain/constraints.ts`; `ArgPath` is a top-level key and a dotted/nested path is `validation`
- [ ] `evaluate(grant, meta, input)` implementing §3.6: closed-world denial of unconstrained present arguments, absence passes unless `required: true` (`reason: 'required_absent'`), non-constrainable arguments always allowed, per-element array semantics, error carrying `path`, `kind` and `reason`
- [ ] Credential creation warns (not denies) when an `absenceWidens` argument is constrained without `required: true`, naming the widening; the warning is returned in the envelope and printed by `ztab cred create`
- [ ] `pattern` regexes are compiled once at credential load with a length cap and a linear-time pattern engine; a catastrophic-backtracking fixture must not hang the evaluator (test with a timeout)
- [ ] Credential-creation validation rejects a constraint naming a non-constrainable path (`validation`)
- [ ] Table-driven tests: ≥20 cases including the five worked cases of §3.6, `addLabelIds` subset pass, superset deny, empty array pass, unconstrained `removeLabelIds` deny, absent-and-constrained pass, absent-and-required deny, `maxResults` out of range deny
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-010: Operation registry with boot-time invariants
**Description:** As a developer, I want a declarative registry whose invalid entries stop the server from booting, so an operation without a compensation can never be auto-executed.

**Acceptance Criteria:**
- [ ] `OperationMeta` (the discriminated union of §3.10, with `idempotent`, `undoReversible`, `provider: string` and `constrainable: ConstrainableArg[]`) / `OperationHandlers` / `ProviderCtx` types per §3.10; `OperationRegistryPort` exposing `get(id)`, `list()`, `listMeta()`
- [ ] `validateRegistry(descriptors, knownProviders)` lives in **`core/server/registry.ts`** (pure, unit-testable); the composition root only calls it. It throws on: a `readOnly` entry carrying `captureState`/`undo`; `reversible: true` without both handlers; `reversible: false` without `riskClass: 'irreversible'`; duplicate id; constrainable path absent from the input schema; nested constrainable path; unknown `provider`
- [ ] `PreviewBlock` union contains no provider-specific kind; a structural test asserts it
- [ ] Registry assembled from metadata (`core/domain/operations/**`) + handlers (`adapters/google/operations/**`); a dependency-cruiser rule forbids `core/server` from importing either
- [ ] Two fixture descriptors (one reversible, one not) prove the validator in unit tests, including the boot-refusal case
- [ ] `GET /api/registry/operations` and `ztab ops catalog` render metadata only
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-011: Ledger persistence with encrypted payload columns
**Description:** As an owner, I want every operation record stored with its full payload, pre-state and result, encrypted at rest, so the ledger is complete without being a second plaintext mailbox.

**Acceptance Criteria:**
- [ ] Drizzle schema + migration for `google_connections`, `credentials`, `projects`, `operation_records`, `approvals`, `audit_events` (uuid PKs, `timestamptz`, jsonb for ciphertext envelopes)
- [ ] `EncryptorPort` + `adapters/crypto/encryptor.ts`: AES-256-GCM, 96-bit random IV per record, key from `ZTAB_MASTER_KEY` (32 bytes base64), envelope `{ v, kid, iv, ct, tag }` with `kid` present from this first migration so US-032's rotation needs no schema change; boot fails on a missing/short key
- [ ] Boot refuses to start unless `ZTAB_DB_PATH` is mode `0700` (checked with `fs.stat`), because at-rest encryption does not defend against a second process on the same host
- [ ] Repositories for every aggregate, each with a round-trip integration test on PGlite proving ciphertext in the column and plaintext through the repository
- [ ] `operation_records.input` is never written in plaintext; a test asserts the raw column contains no substring of the payload
- [ ] Indices: `operation_records(project_id, sequence)`, `projects(status)`, `audit_events(seq)`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-012: Append-only audit log with hash chain
**Description:** As an owner, I want a tamper-evident audit trail covering reads, writes, approvals and undo, so I can prove after the fact what an agent did.

**Acceptance Criteria:**
- [ ] `AuditPort.append(event)` storing `payloadHash = sha256Hex(canonicalize(plaintextPayload))` in the clear and computing `hash` per the §3.2 chain rule — over the event **minus `hash`, minus the payload ciphertext, including `payloadHash`** — so key rotation and the retention sweep leave the chain verifiable; the repository refuses `UPDATE`/`DELETE` (no update methods exist; a DB trigger or a test asserting absence of mutating methods)
- [ ] Closed `AuditAction` union covering at minimum: `credential.issued`, `credential.revoked`, `connection.created`, `connection.reconnected`, `project.created`, `operation.proposed`, `project.submitted`, `approval.granted`, `approval.rejected`, `operation.executing`, `operation.executed`, `operation.failed`, `operation.interrupted`, `undo.requested`, `operation.undone`, `google.call` (with `callKind`), `read.served`
- [ ] `verifyChain()` walking the log and reporting the first broken link, re-checking `payloadHash` by decryption wherever a payload is still present, and returning the head `{ seq, hash }`; `POST /api/audit/verify` and `ztab audit verify` expose it, print the head and optionally append it to `ZTAB_AUDIT_ANCHOR_FILE`; the head is also printed at every boot
- [ ] Test: tampering with one row's payload makes `verifyChain` report that row; a second test re-encrypts every payload under a new `kid` and asserts the chain still verifies
- [ ] Payloads are **not** truncated, hashed-in-place or redacted (*PA §4 Avoid 1*); a test asserts a 100 KB payload survives round trip
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-013: Credential issuance, authentication and rate limits
**Description:** As an owner, I want to mint named credentials with an allowlist, constraints, mode, expiry and rate limits, so each agent holds only what it needs.

**Acceptance Criteria:**
- [ ] `issueCredential` use-case: validates grants against the registry, rejects `auto` + any non-reversible operation with `not_reversible`, rejects `auto` + any `riskClass: 'high'` operation without `allowHighRiskAuto` (`validation`) and records the acknowledgement in `credential.issued`, rejects unknown/nested constrainable paths, warns on `absenceWidens` constraints without `required`, returns the secret exactly once
- [ ] Credential issue responses include `warnings`; `ztab cred create` prints them in human mode and includes them in `--json`, with a route/CLI test for a grant constraining `q`/`labelIds`/`format`/`includeSpamTrash` without `required: true`
- [ ] Credentials are **immutable except `revokedAt`**: no update use-case, no edit route, a test asserting the repository exposes no mutating method other than `revoke`
- [ ] Token format `ztab_<credentialId>_<43-char base64url secret>`; storage is scrypt (N=2^15, per-credential salt); verification is constant-time
- [ ] Bearer middleware resolves the credential, rejects revoked/expired with `credential_expired`, unknown with `unauthorized`, and never logs the secret
- [ ] Two separate buckets per §3.5 in a use-case-level port with a PGlite-backed counter: `requestsPerMinute` counted on **inbound HTTP requests** (a 400-item batch proposal is one request) and checked in the authorisation chain; `googleCallsPerMinute`/`googleCallsPerDay` counted per `google.call` and checked by the executor and `/api/read` immediately before each outbound call. Exceeding either returns `rate_limited` (429, exit 24); a test proposes 400 items in one batch under the defaults and passes
- [ ] `revokeCredential` invalidates outstanding approvals bound to it (§3.8 rule 3), proven by a test
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-014: Project lifecycle and operation proposal
**Description:** As an agent, I want to open a project, list operations into it and submit it, so my batch is authorised and reviewed as one unit.

**Acceptance Criteria:**
- [ ] Use-cases `createProject`, `proposeOperation`, `submitProject`, `cancelProject`, `listProjects`, `getProject`
- [ ] Every use-case opens with `authorize(ctx, capability)` over the §3.12 matrix; a test proves a bearer-carrying caller from loopback is treated as an agent and denied every owner capability
- [ ] `proposeOperation` runs the §3.5 authorisation chain (steps 0–8) in order and records the operation as `proposed` with `inputHash`; denial writes an audit event and no operation record. It returns `conflict` when the project is not `draft`, `validation` when the descriptor is `readOnly` ("use /api/read"), and honours `clientRef` idempotently (existing record, `created: false`)
- [ ] Operation records are immutable after proposal: no update path for `input`/`operationId` exists in the repository, asserted by a test
- [ ] An agent can only see and mutate projects created by its own credential (`not_found`, never `forbidden`, for others' ids — no enumeration oracle)
- [ ] `submitProject` freezes the project: dense `sequence` over write operations only (reads keep `sequence: null`), `expiresAt`, `projectHash`; then routes: all-auto → enqueue the executor job and return `executing` immediately; any approval-required item → `submitted`, awaiting owner. A per-project advisory lock makes a concurrent second submit return `conflict`
- [ ] Project and operation TTL expiry is **lazy by default**: the pure guard is evaluated on every read, approve and execute of the project, so an expired project can never be approved or executed even with nothing scheduled. An optional in-process `setInterval` sweep, enabled by `ZTAB_SWEEP_INTERVAL_SECONDS` (default off), only materialises what the guard already implies; there is no external scheduler
- [ ] Tests cover mixed projects (auto-eligible + approval-required items in one project)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-015: Approval binding, per-item override and invalidation
**Description:** As an owner, I want approvals bound to the exact payload I saw, single-use and expiring, so an agent cannot swap the contents after I approve.

**Acceptance Criteria:**
- [ ] `approveProject(projectId, { expectedProjectHash, rejectItemIds?, allowStale? })` mints one `Approval` row per non-rejected operation with every binding field of §3.2/§3.8; `expectedProjectHash` mismatch and a missing/stale stored preview both fail closed with `approval_invalid`; `allowStale` is accepted **only** here and never on submit
- [ ] `boundPreStateHash` is copied from the anchor `previewProject` stored on the record (`sha256Hex(canonicalize(captureState(input)))`), `null` for descriptors without `captureState`
- [ ] `validateApproval` checks all five conditions of §3.8 and returns `approval_invalid` on any mismatch; tests cover each condition independently
- [ ] Consumption binds the approval to **one operation record** inside the same transaction as `approved → executing` (`OperationRepository.consumeApprovalAndStartExecution`, §8.2); a concurrency test proves it cannot be spent on a second record, and a retry test proves the *same* record may re-use it while `attempts < ZTAB_MAX_ATTEMPTS` and the approval is unexpired
- [ ] Out-of-band mutation of an operation's input invalidates its approval (defense in depth — there is no supported edit path); bumping a descriptor `version` invalidates it; revoking the credential invalidates it
- [ ] `rejectProject` marks every `proposed` item `rejected` and is idempotent
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-016: Executor and undo engine
**Description:** As an owner, I want execution to capture pre-state before calling Google and undo to restore captured state exactly, so any batch is reversible.

**Acceptance Criteria:**
- [ ] `executeProject` runs as an **enqueued in-process job** under a per-project advisory lock (exactly one executor per project; a second caller gets `conflict`) and iterates by `sequence`: re-evaluate §3.5 steps 0–8 → validate approval (approval mode) or project TTL (auto mode) → capture pre-state and persist it → staleness check against `boundPreStateHash` in approval mode only (`stale_target` unless the owner approved with `allowStale`; skipped entirely when the anchor is `null`) → check the outbound Google-call bucket → call the handler → persist the full result → transition
- [ ] The executor **continues past a failed, denied or stale item** (which is what makes `partially_failed` reachable) and stops early only on project cancellation or an engaged kill switch; `POST /api/projects/:id/cancel` on an `executing` project lets the in-flight item finish and moves the rest to `cancelled`
- [ ] A crash between capture and call leaves the record in `executing` with a persisted `preState`; **at boot** every such record takes `executing → interrupted → failed` with `error.code = 'interrupted'` and is never auto-re-run. `POST /api/operations/:id/retry` is the only way back, and it refuses `idempotent: false` descriptors unless the owner passes `confirmedOutcome: true`. A resume test covers boot recovery, the refusal, and the confirmed retry
- [ ] `undoOperation` creates a new record with `kind: 'undo'` authorised by an `undo.requested` owner audit event and the `ownerInitiated` transition (no Approval row), runs the descriptor's `undo(preState, result)`, links both directions and audits it. The **undo record** ends `executed | failed`; the **original** ends `undone | undo_failed`. `undoProject` runs LIFO by `sequence` over `kind: 'write'` records in `executed` only, returning `{ undone[], skipped[] }` with a reason per skipped item (already undone, `kind: 'undo'`, read, failed, `preStatePurgedAt` set)
- [ ] `undo` returns `not_reversible` for a non-reversible descriptor, for a purged pre-state (message naming `ZTAB_LEDGER_RETENTION_DAYS`), and for an undo record whose `undoReversible` is `false`; a failed compensation never marks the original `undone` and is retryable via `undo_failed → undoStarted → undoing` (restore-by-set is idempotent)
- [ ] Owner-initiated undo remains available while `ZTAB_KILL_SWITCH=agent-writes`; only `ZTAB_KILL_SWITCH=all` blocks it (test for both)
- [ ] Executor is provider-agnostic: a structural test asserts no provider string appears in the executor or undo use-cases (G4)
- [ ] Fake-registry tests cover success, provider failure, retry within `ZTAB_MAX_ATTEMPTS`, continue-past-failure in a mixed batch, stale target, boot interruption, undo retry after `undo_failed`, and undo-of-undo for both `undoReversible` values
- [ ] `pnpm run check` and `pnpm run smoke` pass

### Phase 2 — Gmail provider

### US-017: Google OAuth connect over the loopback flow
**Description:** As an owner, I want `ztab google connect` to obtain and store a personal-account grant, so the bridge holds the broad credential and agents never do.

**Acceptance Criteria:**
- [ ] `GoogleAuthPort` + `adapters/google/oauth.ts` using the `googleapis` / `google-auth-library` desktop/loopback flow with PKCE and a `state` nonce, both **minted and held by the server**
- [ ] Two-route topology per §3.12: `POST /api/connections/start { label }` returns `{ pendingId, authUrl, port }` (redirect `http://127.0.0.1:<port>/callback`, ephemeral 47xxx); `ztab google connect --label personal` prints the URL, listens on that loopback port **on the machine running the browser**, receives `code` + `state` and posts them to `POST /api/connections/:pendingId/complete`; the server exchanges the code with the verifier it kept, reads `userinfo.email` and stores `grantedScopes` as returned plus both tokens encrypted (US-011 encryptor)
- [ ] The CLI never holds a token, a refresh token, a code verifier or the client secret; a test asserts the `complete` response schema and the CLI's own state contain no token-shaped field (SR-1). The split is what makes the headless-server-plus-Tailscale-browser case work at all
- [ ] Requested scopes are the **minimal covering set** computed from the registry (§3.11), not the union of per-descriptor scopes; the computation is unit-tested (expected today: `gmail.modify` + `gmail.send`) and `https://mail.google.com/` is rejected by a hard-coded denylist with a test
- [ ] `invalid_grant` on refresh flips the connection to `needs_reconnect` and every operation on it returns `reauth_required` (exit 27); `ztab google reconnect <id>` restores it through the same start/complete pair without changing the id
- [ ] `docs/oauth-setup.md` documents the Google Cloud project, Desktop client, External audience, test user, and the **7-day refresh-token expiry in Testing status** with the publish-as-unverified-production remedy (*PA §3(iv)*)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-018: Google API client adapter, error mapping and the live scope matrix
**Description:** As a developer, I want one Google client seam with deterministic error mapping and a way to learn the real scope requirements, so descriptors are not built on contradictory docs.

**Acceptance Criteria:**
- [ ] `adapters/google/client.ts` constructing an authorised Gmail client per connection, refreshing access tokens transparently and re-encrypting the refreshed token
- [ ] Error mapping: 401/403 insufficient scope → `scope_missing`; 403 rate/quota and 429 → `rate_limited`; 404 → `not_found`; 5xx/network → `provider_error` with the status in `details`
- [ ] **Two retry layers, two knobs, and idempotency decides.** The adapter retries with exponential backoff and jitter **only** calls whose descriptor declares `idempotent: true`, and only on 429/503, up to `ZTAB_GOOGLE_RETRY_ATTEMPTS` (default 3). A timeout or 5xx on a non-idempotent call (`messages.send`, `drafts.create`, `labels.create`) is **never** retried automatically: the record lands in `failed` with `error.code = 'uncertain_outcome'` and only an owner retry with `confirmedOutcome: true` may re-run it. `ZTAB_MAX_ATTEMPTS` remains the *state-machine* knob (executor attempts per record) and is unrelated to HTTP retries; tests prove a double-send is impossible on a simulated timeout
- [ ] A `GmailApiPort` fake used by every other Gmail story's tests, with recorded fixtures for each operation; the port is obtained through `ProviderCtx.tokenSupplier` so a future `DriveApiPort` slots in beside it
- [ ] `ztab google probe --operation <id>` (owner) executes the minimal harmless call for an operation against the live account and reports the observed scope outcome; results recorded in `docs/scope-matrix.md` built from live 403s, not docs (*PA §4 Verify 4*). Probe calls emit `google.call` with `callKind: 'probe'` and no `OperationRecord`
- [ ] Every outbound Google call emits exactly one `google.call` audit event with request, response and a `callKind` (`execute`, `capture`, `preview`, `undo`, `refresh`, `probe`) plus `subject.operationRecordId` where one applies; the G2 test asserts fake-call count == `google.call` event count, **not** == ledger rows (one 400-item modify batch is ≥800 calls and 400 records)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-019: Gmail read operations
**Description:** As an agent, I want to list labels, search messages and fetch messages and threads through the bridge, so my reads are audited and constrained like everything else.

**Acceptance Criteria:**
- [ ] Descriptors for `gmail.labels.list`, `gmail.messages.list`, `gmail.messages.get`, `gmail.threads.get` per §3.11 (`readOnly: true`, no `captureState`/`undo`)
- [ ] `POST /api/read` executes them immediately when the credential allows, records a ledger row and an audit event, and **never** queues them for approval even on an `approval`-mode credential
- [ ] A read may carry `projectId`, but the association is **bookkeeping only**: `sequence: null`, excluded from `deriveProjectStatus`, from `projectHash`, from approval and from undo. Proposing a read-only descriptor through `POST /api/projects/:id/operations` returns `validation` ("use /api/read"); a test covers both paths
- [ ] Constraints work on reads: a credential constrained to `format: one_of ['metadata','minimal']` denies `format: 'full'` with `constraint_violation`; `labelIds` and `includeSpamTrash` with `required: true` are the scoping mechanism, and a test documents that a `q` pattern is bypassable by `OR` (advisory only, §3.6)
- [ ] `messages.list` paginates through `pageToken` up to a `maxResults` cap; the full response body of each page is stored
- [ ] CLI: `ztab gmail labels list`, `ztab gmail messages list --query`, `ztab gmail messages get`, `ztab gmail threads get`, all `--json`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-020: `gmail.messages.modify` with capture and undo
**Description:** As an owner, I want label and read-state changes on single messages to be exactly reversible, so a mislabelled batch of 400 messages is one command away from being restored.

**Acceptance Criteria:**
- [ ] Descriptor with `constrainable: ['id','addLabelIds','removeLabelIds']`, `reversible: true`, `riskClass: 'medium'`
- [ ] `captureState` fetches the message with `format: 'metadata'` and stores the complete `labelIds` array plus `historyId`
- [ ] `undo` computes `addLabelIds = captured \ current` and `removeLabelIds = current \ captured` from the **captured absolute set**, never from the requested delta; a test with an interleaved third-party change proves restoration lands on the captured set
- [ ] Property test over 200 generated label sets: capture → modify → undo restores the exact set (G3)
- [ ] Mark-read, mark-unread, archive and star are all expressed through this operation and covered by CLI-level tests
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-021: `gmail.threads.modify` with per-message capture
**Description:** As an agent, I want to label or archive a whole thread, with undo that restores each message's own labels.

**Acceptance Criteria:**
- [ ] `captureState` fetches the thread and stores `labelIds` **per message id**, not a thread-level summary
- [ ] `undo` issues one `messages.modify` per captured message, restoring each captured set; partial failure ends the **undo record** in `failed` and the **original** in `undo_failed`, with the per-message outcome in `error.details`, and is retryable (restore-by-set is idempotent)
- [ ] A thread that gained a message between capture and undo leaves the new message untouched (test)
- [ ] Preview renders `{ kind: 'count' }` of affected messages plus a `{ kind: 'diff' }`, re-fetched from Google
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-022: `gmail.labels.create` and `gmail.drafts.create`
**Description:** As an agent, I want to create labels and drafts, so I can prepare work the owner reviews without sending anything.

**Acceptance Criteria:**
- [ ] `gmail.labels.create`: `reversible: true`, `undoReversible: false`, `idempotent: false`; `captureState` snapshots the existing label names and ids (so the approver and the compensation can both tell a collision from a creation); `undo` deletes the created label only if its id still exists, its name still matches **and** Google reports `messagesTotal === 0`, otherwise `undo_failed` with a clear message naming which guard failed
- [ ] `gmail.drafts.create`: `reversible: true`, `undoReversible: false`, `idempotent: false`; `captureState` is a declared no-op returning `{}` (there is no prior state) so the descriptor satisfies the reversible arm of `OperationMeta`; the created draft id plus its `historyId`/snippet are recorded in `result`; input accepts `to`, `cc`, `bcc`, `subject`, `body`, `threadId`; the RFC 822 message is assembled by the adapter from structured fields, never from an agent-supplied raw blob
- [ ] Draft `undo` is `drafts.delete` of the created id, **only** if the draft is unchanged since creation (stored `historyId`/snippet still match), otherwise `undo_failed` — the bridge deletes only what it created and only while nobody has touched it (§7)
- [ ] Recipient fields are constrainable; a `pattern` constraint on `to` denies an out-of-domain recipient at proposal time
- [ ] Preview for a draft renders a `{ kind: 'group' }` of `{ kind: 'resource' }` + `{ kind: 'text' }` with the body fetched back from Google after creation, and the pre-execution preview renders the normalised input
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-023: `gmail.messages.send` (approval-only by construction)
**Description:** As an owner, I want sending to be impossible without my explicit per-payload approval, because it cannot be undone.

**Acceptance Criteria:**
- [ ] Descriptor `readOnly: false`, `reversible: false`, `riskClass: 'irreversible'`, no `captureState`, no `undo`
- [ ] An `auto` credential granting it is rejected at creation (`not_reversible`); if one exists in the database, submission returns `approval_required` and never executes (both paths tested)
- [ ] Recipient-domain constraint via `pattern` on `to`/`cc`/`bcc`; a test proves a send to a non-matching domain is denied at proposal time
- [ ] Preview renders full recipients and subject as `{ kind: 'resource' }` and the **complete body verbatim** as `{ kind: 'text' }` (never an excerpt — the approver signs off on what will actually be sent), produced by trusted code from the normalised input (§3.8)
- [ ] `undo` on an executed send returns `not_reversible` (exit 26); a send whose call times out lands in `failed` with `uncertain_outcome` and is never retried automatically (US-018)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-024: `gmail.messages.trash` and `untrash`
**Description:** As an owner, I want trashing to be a reversible, high-risk operation, and permanent deletion to be impossible.

**Acceptance Criteria:**
- [ ] Both descriptors implemented; `trash` captures `labelIds` + `trashed` and undoes via **`untrash` followed by a `modify` to the captured `labelIds`** (untrash alone does not restore archive/label state); `untrash` captures the same and undoes via `trash`
- [ ] `trash` is `riskClass: 'high'`, so an `auto` credential granting it requires `--allow-high-risk-auto` (§3.5); a test proves issuance without the acknowledgement is refused
- [ ] `riskClass: 'high'` on `trash`; a default-deny test asserts no registry entry exists for `messages.delete` or `threads.delete`, and a denylist test asserts the strings are absent from the registry (§7)
- [ ] After undo the message's labels are restored to the captured set, not merely untrashed (test with a message that was also archived)
- [ ] Documentation states Gmail's own 30-day trash window is a **second** safety layer, not the primary one
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-025: Approval previews re-fetched from Google
**Description:** As an owner, I want the approval screen rendered from data the bridge fetched itself, so a prompt-injected agent cannot describe an operation as something it is not.

**Acceptance Criteria:**
- [ ] `previewProject(projectId)` calls, per item, **both** `captureState` (to compute and store the staleness anchor `sha256Hex(canonicalize(preState))`) and `preview` (to render), storing `preview`, `previewedAt` and the anchor on the operation record; both emit `google.call` events with `callKind: 'capture'` / `'preview'`
- [ ] `PreviewBlock` is the closed, **provider-neutral** union of §3.10 (`resource`, `diff`, `count`, `text`, `unavailable`, `group`); no handler may return free-form HTML or markdown, enforced by the type and a test, and no kind names a provider (G4)
- [ ] Agent-supplied text (`project.note`, any input string echoed back) is returned in a separate `untrusted` field, and `ztab project show --preview` renders it under an explicit `UNTRUSTED AGENT TEXT` heading
- [ ] Preview failures (deleted message, provider error) render `{ kind: 'unavailable', reason }` and the item cannot be approved while unavailable (fail closed)
- [ ] `boundPreStateHash` is the anchor stored by `previewProject` — `sha256Hex(canonicalize(captureState(input)))`, the output of the **same handler the executor re-runs**, never a hash of the rendered `PreviewBlock`. Descriptors without `captureState` store `null` and skip the check; a test approves and executes such an operation and asserts no staleness comparison happens
- [ ] `approveProject` refuses with `approval_invalid` ("preview required") when an item has no stored preview or it is older than `ZTAB_PREVIEW_TTL_MINUTES`; there is no code path in which the anchor is silently null for a capture-capable descriptor
- [ ] `pnpm run check` and `pnpm run smoke` pass

### Phase 3 — CLI and HTTP surfaces

### US-026: Agent HTTP surface
**Description:** As an agent author, I want a plain HTTP API for the whole agent flow, so `ztab` is a convenience and not a requirement.

**Acceptance Criteria:**
- [ ] Routes of §3.12 whose capability admits `kind: 'agent'` implemented in `apps/server`, wired from `core/contract` definitions, each parsing request and response with zod and opening with `authorize(ctx, capability)`
- [ ] Bearer middleware applied to the agent group only; a missing or malformed header returns `unauthorized` (401) with no detail about credential existence
- [ ] Integration tests hitting every agent route including the denial paths (`constraint_violation`, `forbidden`, `rate_limited`, `approval_required`)
- [ ] Two distinct artefacts, not conflated: `GET /api/registry/operations` returns the **operation catalog** (descriptor metadata), while the **HTTP route list** is generated from `core/contract` into `docs/http-api.md` by a script in `pnpm run check` (no hand-maintained duplicate, no route list on the registry route)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-027: Owner HTTP surface with the loopback guard
**Description:** As an owner, I want approval, credential and connection management over HTTP, reachable only from this machine or my Tailnet.

**Acceptance Criteria:**
- [ ] Routes of §3.12 whose capability admits `kind: 'owner'` implemented; the server binds `127.0.0.1` by default (`ZTAB_HOST`, `ZTAB_PORT` default 47310)
- [ ] Owner routes are refused with `forbidden` unless the remote address is loopback or `ZTAB_OWNER_ALLOW_REMOTE=true`; the check reads the socket, never a header (no `X-Forwarded-For` trust), with a test for the spoofed-header case
- [ ] **A request carrying a bearer is always an agent**, even from loopback: a test presents a valid agent token to `POST /api/projects/:id/approve` and `POST /api/credentials` from 127.0.0.1 and asserts `forbidden`
- [ ] The story log and `docs/threat-model.md` state SR-21 plainly: the trust boundary is the host, so any local process that can open a socket without a bearer is the owner
- [ ] A boot-time warning (and a `WARNING` field in `/api/health`) whenever `ZTAB_OWNER_ALLOW_REMOTE` is on
- [ ] Integration tests over approve / reject / per-item reject / undo / credential issue / revoke / connection list
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-028: Agent CLI commands
**Description:** As an agent, I want the full propose-and-submit flow as CLI commands with `--json`, so I can work without writing an HTTP client.

**Acceptance Criteria:**
- [ ] `ztab project create|list|show|submit|cancel`, `ztab op propose`, `ztab gmail …` read commands, `ztab ops catalog` — all per §3.13
- [ ] `ztab op propose` accepts `--input` as inline JSON or `--input-file` (including `-` for stdin), so 400 operations can be piped in
- [ ] `ztab op propose --batch <file.jsonl>` proposes many operations in **one HTTP request** (one `requestsPerMinute` unit, bounded by `ZTAB_MAX_BATCH_ITEMS`, never by the rate limiter), reporting per-item results in an items array with per-item status (*PA §4 Borrow 5*); a 400-item batch under the default limits is a test case
- [ ] Each batch line may carry `clientRef`; re-running the same file is idempotent (`created: false` per existing item) so a network retry neither double-proposes nor breaks item counts
- [ ] `ztab project submit X --wait` polls `GET /api/projects/:id` to a terminal derived status instead of expecting a synchronous batch result
- [ ] Exit code of a batch is the worst per-item outcome; `--json` carries every item's individual code
- [ ] CLI integration tests against a booted server with the Gmail fake
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-029: Owner CLI commands
**Description:** As an owner, I want to review, approve, reject and undo from the terminal, so the PoC is fully usable before any UI exists.

**Acceptance Criteria:**
- [ ] `ztab project show X --preview` renders grouped previews (by operation type) with counts, the trusted diff per item, and untrusted agent text clearly separated
- [ ] `ztab project approve X [--reject-item id]… [--allow-stale] [--wait]`, `ztab project reject X`, `ztab project undo X`, `ztab op undo <id>`, `ztab op retry <id>`, `ztab cred …`, `ztab google …`, `ztab audit list|verify`
- [ ] `approve` sends `expectedProjectHash` (the `projectHash` of the previewed project) in the request body, and the server refuses with `approval_invalid` on a mismatch or on a missing/stale stored preview; the CLI previews first when the owner has not
- [ ] `--allow-stale` exists **only** on the owner's `approve`, never on the agent's `submit`; a test asserts the submit schema rejects the field
- [ ] `approve --wait` polls the project to a terminal status and exits with the worst per-item code; without `--wait` it returns as soon as the executor job is enqueued
- [ ] Human-mode output for a 400-item project is summarised (grouped, with `--all` to expand); `--json` is always complete
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-030: End-to-end smoke of the full flow
**Description:** As a developer, I want the runtime gate to drive the entire lifecycle against a Gmail fake, so a regression in any subsystem turns the gate red.

**Acceptance Criteria:**
- [ ] **Smoke content at this story:** the full lifecycle — issue an `approval` credential → create project → 3 reads through `/api/read` and 5 proposed modifies → submit → assert `approval_required` routing → preview → approve with one `--reject-item` and `--expect-hash` and `--wait` → assert 4 executed, 1 rejected → undo → assert all label sets restored, `skipped` empty
- [ ] A second phase with an `auto` credential proves immediate (enqueued, then polled) execution and that a non-reversible grant is refused at issuance
- [ ] A third phase asserts the async contract: `approve` without `--wait` returns while the project is `executing`, a concurrent second `approve` returns `conflict`, and a killed-and-restarted server moves an `executing` record to `failed`/`interrupted` rather than re-running it
- [ ] Ledger invariant query in smoke: zero executed writes without a satisfied authorisation record — an auto grant, a bound approval, or an `undo.requested` owner event (G1); `google.call` audit-event count equals fake-call count (G2, M2)
- [ ] Taxonomy exit codes asserted for at least `unauthorized` (3), `constraint_violation` (20), `approval_required` (21), `not_reversible` (26), `stale_target` (29)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### Phase 4 — Security audit and approval UI

### US-031: Security hardening pass
**Description:** As an owner, I want the standard hardening baseline plus the bridge-specific rules in place before any UI is exposed.

**Acceptance Criteria:**
- [ ] `secureHeaders` (CSP `script-src 'self'`, `nosniff`, `frame-ancestors 'none'`, `Referrer-Policy`), body limit (`ZTAB_MAX_BODY_BYTES`, default 1 MB), and **no CORS anywhere** — which is possible because the UI is same-origin in both modes: in development the Vite server on 47380 proxies `/api` to 47310, in production the Hono app serves the built SPA itself
- [ ] Structured logging with a redaction layer: bearer tokens, Google tokens, `ZTAB_MASTER_KEY` and `EncryptedBlob` contents never reach stdout; a test greps captured log output for planted secrets
- [ ] Timing-safe credential comparison; no error message distinguishes "unknown credential" from "wrong secret"
- [ ] Global request rate limit in addition to per-credential limits; `ZTAB_KILL_SWITCH=agent-writes` (alias `true`) refuses every **agent** write path with `forbidden` before policy lookup while leaving reads and owner-initiated undo working, `ZTAB_KILL_SWITCH=all` refuses undo too (AADP kill switch, *PA §3(ii)*); both values tested
- [ ] `docs/threat-model.md` opening with SR-21 — **a co-located agent process can drop its bearer and be the owner**, so agents belong under a different OS user or on a different host — and then covering prompt injection through read content, confused-deputy credential issuance, ledger exfiltration and TOCTOU
- [ ] One honest paragraph in the threat model on at-rest encryption: with `ZTAB_MASTER_KEY` in a LaunchAgent plist on the same host, encryption protects backups, copied data directories and stolen disks, not a process running as the same user; `ZTAB_DB_PATH` is `0700`-checked at boot and the audit head is anchored outside the database (`ZTAB_AUDIT_ANCHOR_FILE`) because a chain whose head lives only in the rows it protects is rewritable with them
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-032: Key management, retention and export
**Description:** As an owner, I want to rotate the master key and to control how long full payloads live, because the ledger is as sensitive as the mailbox.

**Acceptance Criteria:**
- [ ] `ztab keys rotate --new-key-file <path>`: re-encrypts every `EncryptedBlob` under a new key in a transaction, with a dry-run mode reporting row counts first
- [ ] Envelope carries a key id (`v` plus `kid`, present since US-011 so rotation needs no migration); decryption accepts the previous key during rotation and refuses unknown `kid`; a test asserts `verifyChain` still passes after a full rotation, because the chain covers `payloadHash`, not ciphertext
- [ ] `ZTAB_LEDGER_RETENTION_DAYS` (default `0` = keep forever): a sweep use-case nulls `input`/`preState`/`result` of records older than the window while keeping the record, its hashes and its audit chain intact, and **sets `preStatePurgedAt`**
- [ ] Undo on a record with `preStatePurgedAt` returns `not_reversible` with a message naming retention; `ztab project undo` lists such items under `skipped` rather than failing the batch; a test covers both (purging silently breaking undo while the descriptor still says reversible is the failure mode this prevents)
- [ ] `ztab audit export --since … --out <file>` writes the decrypted ledger as JSONL for offline review, printing a warning that the file is plaintext
- [ ] Tests for rotation round trip, retention sweep preserving chain verification, and refusal to boot on a malformed key
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-033: Independent security audit and remediation
**Description:** As an owner, I want an external review of the credential, approval and undo paths before I trust the bridge with a real mailbox.

**Acceptance Criteria:**
- [ ] Audit scope document listing the attack surfaces of `docs/threat-model.md` plus the PoC's own gaps, **first among them the co-located-agent case of SR-21**: with no owner authentication, an agent process on the same host that omits its bearer satisfies the owner check, so the approval gate is exactly as strong as OS-level process isolation. The scope names the mitigations in force (separate OS user, separate host over Tailscale) and owner auth as the named trigger for lifting the limitation
- [ ] Review performed by an independent reviewer (not the implementing agent) against the checklist; findings recorded in `docs/security-audit-<date>.md` with severity
- [ ] Every high and critical finding fixed or explicitly accepted by the owner in writing in the same document
- [ ] A regression test added for each fixed finding
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-034: Minimal approval web UI
**Description:** As an owner, I want to review and approve projects in a browser, because a 400-item batch is painful in a terminal.

**Acceptance Criteria:**
- [ ] `apps/web` (React SPA, Vite, dev port 47380 proxying `/api` to 47310 so the app is always same-origin and no CORS is ever needed; production serves the built SPA from the Hono app) with two routes: project list (filterable by status) and project detail
- [ ] Project detail renders grouped previews from the provider-neutral `PreviewBlock` primitives, per-item reject checkboxes, and untrusted agent text in a visually distinct block that cannot render markup
- [ ] Approve / reject / undo actions through `core/client`; no direct `fetch` in `apps/web` (lint); approve sends `expectedProjectHash`
- [ ] When the server refuses owner routes (remote without `ZTAB_OWNER_ALLOW_REMOTE`) the app renders an explicit "owner surface unreachable from this host" screen with the remedy — **not** a read-only mode, because listing and previewing projects are owner capabilities too and nothing would render
- [ ] Loading, empty, error and stale states render inside the page skeleton
- [ ] Verified in browser
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-035: Credentials and connections in the web UI
**Description:** As an owner, I want to see and revoke credentials and connections in the UI, so day-to-day administration does not need the CLI.

**Acceptance Criteria:**
- [ ] Credential list with name, mode, granted operations, constraints, expiry, last use, and a revoke action with a confirm step
- [ ] Credential creation form building `grants` from the registry catalog, with constraint editors per constrainable path (including the `required` toggle), an inline warning when an `absenceWidens` argument is constrained without `required`, an "advisory only" marker on `q` constraints, an explicit acknowledgement checkbox when `auto` + a `riskClass: 'high'` operation is selected, and a blocking error when `auto` + a non-reversible operation is selected (with the reason)
- [ ] Credentials are immutable: the UI offers revoke-and-reissue, never an edit form
- [ ] Connection list with account email, granted scopes, status, and a `needs_reconnect` banner linking to the `ztab google reconnect` instructions
- [ ] The secret is shown exactly once after creation, with a copy affordance and an explicit "will not be shown again" notice
- [ ] Verified in browser
- [ ] `pnpm run check` and `pnpm run smoke` pass

---

## 5. Functional Requirements

**Architecture and enforcement**
- FR-1: Single-package repository on agentproofarch v1.4.0 with the layout of §3.1; layer rules enforced by ESLint boundaries and dependency-cruiser; any violation fails `pnpm run check`.
- FR-2: All external input (HTTP bodies, CLI arguments, env, Google responses) is zod-parsed at the boundary; `any` and non-`const` `as` are lint errors.
- FR-3: Use-cases return `Result<T, AppError>`; infrastructure rejections are normalised once at the composition edge; no stack trace ever reaches a response.
- FR-4: `core/server` and the ledger/approval/constraint/undo modules contain no provider-specific identifier (§3.3), enforced by a dependency-cruiser rule plus a config-regression test.
- FR-5: Done for every story = `pnpm run check` green **and** `pnpm run smoke` green.

**Connections**
- FR-6: The bridge obtains Google access by ordinary three-legged OAuth for a personal account through a desktop/loopback flow initiated by `ztab google connect`.
- FR-7: The scope `https://mail.google.com/` is never requested; a denylist rejects it at build and at connect time.
- FR-8: Requested scopes are the **minimal covering set** computed from the scopes declared by registry operations (expected: `gmail.modify` + `gmail.send`), not their union — a broader scope that already subsumes a narrower one is requested alone. `grantedScopes` is stored as Google returned it and checked against each descriptor before execution (`scope_missing`).
- FR-9: A dead refresh token flips the connection to `needs_reconnect`; every operation on it returns `reauth_required`; `ztab google reconnect` restores it without changing the connection id or any ledger reference.
- FR-10: The Testing-status 7-day refresh-token expiry is documented as an operational concern with the publish-as-unverified-production remedy (*PA §3(iv)*).

**Credentials and constraints**
- FR-11: A credential is a named bearer secret bound to exactly one connection, carrying allowed operation ids, per-operation constraints, an execution mode, optional expiry, rate limits and a revocation flag.
- FR-12: Secrets are stored only as scrypt hashes and displayed exactly once at issuance.
- FR-13: Constraint kinds are `exact`, `one_of`, `pattern`, `range`, each optionally `required`; a constraint on an array applies to every element; `ArgPath` is a top-level input key. A `pattern` on a free-text query argument (`gmail.messages.list.q`) is **advisory only and must be labelled as such** — Gmail's `OR`/negation/grouping makes it bypassable — and enforceable read scoping is `labelIds` + `includeSpamTrash` with `required: true`.
- FR-14: Closed-world semantics: if a grant declares any constraint for an operation, every constrainable argument present in the input must be covered, otherwise the request is denied with `constraint_violation`. An absent constrained argument passes unless the constraint is `required`; arguments the descriptor does not declare constrainable are always allowed once they parse.
- FR-15: Execution mode `auto` may not grant any operation whose descriptor declares `reversible: false`; the violation is refused at credential creation and again at submission. Granting a `riskClass: 'high'` operation to an `auto` credential requires the explicit `allowHighRiskAuto` acknowledgement, recorded in the audit log.
- FR-16: Two per-credential buckets: `requestsPerMinute` over inbound HTTP requests (a batch is one request), checked in the authorisation chain; `googleCallsPerMinute`/`googleCallsPerDay` over outbound Google calls, checked by the executor and `/api/read` before each call. Exceeding either returns `rate_limited`. Batch size is bounded by `ZTAB_MAX_BATCH_ITEMS`, not by the rate limiter.
- FR-17: Credentials are immutable except for revocation; there is no edit route. Revoking a credential invalidates every outstanding approval bound to it, and `boundConstraintsHash` catches out-of-band mutation as defense in depth.

**Operations and the ledger**
- FR-18: Every outbound Google HTTP call — execute, capture, preview, undo, token refresh or probe — emits exactly one `google.call` `AuditEvent` carrying the full request and full response, with `callKind` and `subject.operationRecordId` where one applies; and every agent-requested operation and every owner-initiated undo produces exactly one `OperationRecord`. There is no unaudited path to Google (*PA §4 Borrow 8*). One `OperationRecord` normally spans several `google.call` events.
- FR-19: Records store the complete request payload, the complete pre-state (writes) and the complete response body; no truncation, hashing-in-place or redaction (*PA §4 Avoid 1*), except that the retention sweep may null payloads wholesale and mark `preStatePurgedAt`.
- FR-20: The lifecycle is `proposed → approved | rejected → executing → executed | failed → undoing → undone | undo_failed`, plus `cancelled`, `expired` and the boot-applied `interrupted` path out of `executing`; illegal transitions throw and return `conflict`. Execution is asynchronous: `submit` and `approve` enqueue an executor job under a per-project lock and callers poll.
- FR-21: Intent (input and `inputHash`) is persisted **before** the Google call; the result is persisted after (two-phase decide/report, *PA §4 Borrow 1*).
- FR-22: The audit log is append-only and hash-chained; `ztab audit verify` reports the first broken link.

**Approval**
- FR-23: Approval is per project, with per-item rejection; each approved item gets its own approval record with its own binding.
- FR-24: An approval binds principal, operation id, input hash, resource ids, constraints hash, registry version and pre-state hash; any mismatch at execution fails closed with `approval_invalid`.
- FR-25: Approvals are single-use in the sense of being **bound to one operation record** (consumed inside the execution transaction) and expire after `ZTAB_APPROVAL_TTL_MINUTES`; a retry of the same record re-uses the same approval while attempts and TTL remain, anything else needs a fresh approval. Approving requires a stored, fresh preview and a matching `expectedProjectHash`.
- FR-26: Read operations are never queued for approval when the credential allows them.
- FR-27: The approval preview is rendered by trusted code from data re-fetched from Google at preview time; agent-supplied text is displayed separately and marked untrusted.
- FR-28: Before executing an approved operation the executor re-runs the descriptor's `captureState` and compares its hash with `boundPreStateHash` (the anchor the server computed at preview time from the same handler), failing with `stale_target` unless the **owner** approved with `allowStale`. `allowStale` is never accepted from an agent. Descriptors without `captureState` carry a `null` anchor and skip the check; auto-mode items have no anchor and no check.
- FR-28a: The executor re-evaluates the full authorisation chain (kill switch, credential, rate limit, registry, grant, schema, constraints, scopes) immediately before every execution, in both modes; a denial at that point fails the item, never the batch.

**Undo**
- FR-29: Each write descriptor declares `captureState` and `undo`; the registry refuses to load otherwise (or must declare itself irreversible).
- FR-30: Label and read-state restoration is by explicit captured set, never by inverse delta.
- FR-31: Undo creates a new audited operation record linked to the original in both directions, authorised by an `undo.requested` owner audit event rather than an Approval row; batch undo runs LIFO over `kind: 'write'` records in `executed` only and reports everything else as `skipped`.
- FR-32: Undo returns `not_reversible` for a non-reversible descriptor, for a purged pre-state, and for an undo record whose own compensation is irreversible (`undoReversible: false` — the `labels.delete` / `drafts.delete` compensations). A failed compensation leaves the **original** in `undo_failed` (never `undone`) and the **undo record** in `failed`, and is retryable because restoration is by explicit set.

**Registry**
- FR-33: Operations are declarative descriptors: metadata is the discriminated union of §3.10 (id, provider, version, scopes, input schema, constrainable args with `absenceWidens`, `idempotent`, plus the read-only / reversible / irreversible arm with its risk class and `undoReversible`), handlers are `execute`, `captureState`, `undo`, `preview`, `resourceSelector`, and previews are provider-neutral primitives.
- FR-34: Registry validity is checked at boot; an invalid descriptor prevents the server from listening.
- FR-35: The MVP registry contains exactly the eleven Gmail operations of §3.11; `messages.delete` and `threads.delete` are permanently absent.
- FR-36: Adding a provider requires no change to the ledger, approval, constraint or undo subsystems (G4): `PreviewBlock` carries no provider-specific kind, `provider` is a validated `string` rather than a literal union, and each provider declares its own API port obtained through the neutral `ProviderCtx`.

**Interfaces**
- FR-37: Every API capability has a CLI command; every CLI command supports `--json` with exactly one envelope on stdout and a taxonomy exit code.
- FR-38: Agents authenticate with `Authorization: Bearer ztab_<credentialId>_<secret>`; owner routes carry no authentication in the PoC. Every use-case authorises against the closed `Capability` matrix of §3.12 (default deny), and a request carrying a bearer is always an agent, even from loopback.
- FR-39: The server binds `127.0.0.1:47310` by default; owner routes are refused for non-loopback peers unless `ZTAB_OWNER_ALLOW_REMOTE=true`, decided from the socket and never from a header.
- FR-40: An agent sees only the projects created by its own credential; other ids return `not_found`.
- FR-41: Batch proposal accepts a JSONL file and returns an items array with per-item status.
- FR-42: MCP is not implemented and no interface depends on it (*PA §4 Avoid 4*).

**Persistence and operations**
- FR-43: Drizzle with the Postgres dialect; PGlite is the default driver and a Postgres driver is selectable by env; no Docker, no daemon required.
- FR-44: All ports are in the 47xxx range (API 47310, web dev 47380, OAuth loopback ephemeral 47xxx); never 3000/8080/5432.
- FR-45: TypeScript only, pnpm, Node ≥24.

---

## 6. Security Requirements

- SR-1: **Google credentials never leave the bridge.** No API, CLI command or log path returns an access token, refresh token or authorization code to any caller, including the owner. A test greps every response schema for token-shaped fields.
- SR-2: **Owner surface is not network-exposed by default.** Bind `127.0.0.1`; owner routes refused for non-loopback peers unless `ZTAB_OWNER_ALLOW_REMOTE=true`, which also raises a boot warning and a `/api/health` flag. Remote access is expected to be Tailscale-only; no port forwarding.
- SR-3: **Agent secrets are stored hashed** (scrypt, per-credential salt) and compared in constant time; no error distinguishes an unknown credential from a wrong secret.
- SR-4: **Everything sensitive at rest is encrypted** with AES-256-GCM under `ZTAB_MASTER_KEY`: Google tokens, operation inputs, pre-states, results and audit payloads. The key is never written to the database or to logs; boot fails on a missing or malformed key.
- SR-5: **The ledger is as sensitive as the mailbox.** Retention is configurable (`ZTAB_LEDGER_RETENTION_DAYS`), key rotation is supported, and export is an explicit command that warns about plaintext output.
- SR-6: **Complete audit, reads included.** Read access is the prompt-injection surface; an unaudited read path defeats the purpose (*PA §4 Borrow 8*, EchoLeak/AgentFlayer in *PA §7.2.2*).
- SR-7: **Approval prompts are rendered by trusted code from re-fetched data**, never from the agent's description of its own action ("Phishing for Gemini", "What You Approve Is What Executes", *PA §7.2.2*).
- SR-8: **Prompt-injection posture:** sensitive operations are approval-only by construction (non-reversible ⇒ approval), constraints are closed-world, rate limits are per credential, and agent-authored text is never interpreted as markup in any surface.
- SR-9: **Fail closed everywhere.** Unknown operation, unparseable input, missing guard verdict, unavailable preview, expired or consumed approval, registry mismatch and stale target all deny. There is no permissive default anywhere in the authorisation path.
- SR-10: **Single-use, expiring, payload-bound approvals**; consumption is transactional with the state transition so a crash cannot double-spend.
- SR-11: **Time-of-check/time-of-use is treated as a live risk:** authorisation evidence must be fresh and bound to the exact effect at the durability boundary (*PA §7.2.2*).
- SR-12: **Kill switch.** `ZTAB_KILL_SWITCH=agent-writes` (alias `true`) refuses every *agent-initiated* write path with `forbidden` before policy lookup; reads and **owner-initiated undo** continue, because undo is what the owner most needs during the incident that made them engage the switch. `ZTAB_KILL_SWITCH=all` additionally refuses undo, for when the bridge itself is suspect. Checked first, like AADP's.
- SR-13: **No `https://mail.google.com/` scope, ever**, and no permanent-delete operation in the registry, ever.
- SR-14: **Secrets never reach logs.** A redaction layer strips bearer tokens, Google tokens, the master key and ciphertext envelopes; a test plants secrets and greps captured output.
- SR-15: **Request limits:** body size cap (default 1 MB), global request rate limit, bounded `maxResults`, bounded batch size (`ZTAB_MAX_BATCH_ITEMS`, default 1000).
- SR-16: **No header-derived trust.** `X-Forwarded-For`, `Host` and friends are never used for authorisation decisions.
- SR-17: **Dependency hygiene:** `pnpm install --frozen-lockfile` on every immutable path, `minimumReleaseAge` cooldown retained from the foundation, lifecycle scripts blocked unless explicitly allowlisted.
- SR-18: **Planned security audits.** US-033 is a gate before the bridge is pointed at a real mailbox with any `auto` credential; audits repeat when a new provider or a new interface (e.g. MCP) is added.
- SR-19: **If MCP is ever added**, pin `@modelcontextprotocol/sdk` ≥ 1.26.0 and enforce per-session isolation, because different credentials carry different policies (GHSA-345p-7cg4-v4c7, *PA §7.3*).
- SR-20: **Credential issuance is the confused-deputy surface.** Issuance is owner-only, never reachable from an agent credential, and is audited with the full grant document (FastMCP GHSA-rww4-4w9c-7733, *PA §7.2.2*). A request carrying a bearer is always an agent, so an agent cannot reach issuance by presenting its own token.
- SR-21: **The trust boundary is the host.** With no owner authentication in the PoC (a deliberate scope decision), *any process that can open a TCP connection to the owner surface without a bearer is the owner* — including an agent running on the same machine that simply omits its token. The approval gate, per-item rejection and SR-20 are therefore exactly as strong as OS-level process isolation. Mitigations in force: bind `127.0.0.1`; run agents **under a different OS user** (or on a different host reached over Tailscale) whenever the approval gate must hold against the agent itself; never expose the port. Owner authentication is the named trigger for lifting this limitation, and this scenario is the first entry in `docs/threat-model.md` and in the US-033 audit scope.
- SR-22: **At-rest encryption has a stated blast radius.** `ZTAB_MASTER_KEY` lives on the same host as the data it protects, so encryption defends backups, copied data directories and stolen disks — not a process running as the same user. `ZTAB_DB_PATH` is checked for mode `0700` at boot, and the audit chain head is anchored outside the database (`ZTAB_AUDIT_ANCHOR_FILE`, printed at every boot and by `ztab audit verify`) because a chain whose head lives only among the rows it protects can be rewritten with them.

---

## 7. Non-Goals

- **Permanent deletion of messages and threads, forever.** No `messages.delete`, no `threads.delete`, no `mail.google.com` scope. Not a phase-2 item; not a configuration option. The one sanctioned deletion is the compensation path: deleting a **label or draft the bridge itself created inside the same project**, guarded by the checks in §3.11 (unchanged name and `messagesTotal === 0` for a label, unchanged draft for a draft). No operation ever deletes mail.
- **MCP** in the PoC. It is a possible later transport, never the permission model (*PA §4 Avoid 4*).
- **Owner authentication.** The PoC relies on loopback/Tailscale isolation, with the consequence stated plainly in SR-21: a co-located agent that drops its bearer is indistinguishable from the owner, so agents belong under a separate OS user or on a separate host. Multi-user, roles and tenancy are out; the agentproofarch tenancy layer is deliberately stripped.
- **Drive, Calendar, Docs, Sheets, Contacts** in the PoC. Drive is the first planned follow-up provider and the design must accept it without touching shared subsystems.
- **Workspace / service-account / domain-wide-delegation paths.** Personal accounts only (*PA §3(iv)*).
- **Cryptographic attenuation** (macaroons, Biscuit, UCAN). A database-backed credential with a RAR-shaped constraint document is sufficient until agents must sub-delegate (*PA §4 Avoid 7*).
- **A durable-execution substrate** (Temporal, Restate, Inngest). The executor is a straightforward transactional loop; revisit only if long-running human waits or fan-out demand it.
- **A workflow platform as the core.** They hide a broad grant behind a flow rather than narrowing it (*PA §4 Avoid 2*).
- **Third-party approval services** (gotoHuman, Slack bots). The approval path is the most sensitive path and stays in-process.
- **Hosted/SaaS deployment, multi-user billing, mobile apps.**
- **Body-level policy engines** (OPA/Rego, CEL) on the request path in the PoC; constraints compile to typed validators instead.
- **Delta-based undo.** Capture state; never infer it (*PA §4 Avoid 6*).
- **Adopting Nango, Clawvisor or Sim.ai** as a base: license, language and missing-ledger reasons in *PA §1* and *PA §4 Avoid 3*.

---

## 8. Technical Considerations

### 8.1 Foundation mapping

| Subsystem | Layer / files |
|---|---|
| Entities, schemas, value objects | `core/domain/{connection,credential,project,operation,approval,audit}.ts` |
| `Actor`, `Capability`, `CAPABILITY_MATRIX` | `core/domain/actor.ts` (+ `authorize` in `core/server/authorize.ts`) |
| Registry validation (`validateRegistry`) | `core/server/registry.ts`, invoked by the composition root |
| Operation state machine (transition table + guards) | `core/domain/state-machine.ts` |
| Constraint vocabulary + closed-world evaluator | `core/domain/constraints.ts` |
| Canonical JSON | `core/domain/canonical-json.ts` |
| Error taxonomy | `core/domain/errors.ts` |
| Operation metadata (per provider, pure) | `core/domain/operations/gmail/*.meta.ts` |
| HTTP routes, request/response schemas, envelope, status/exit maps | `core/contract/{routes,schemas,http-status}.ts` |
| Use-cases (project, propose, submit, approve, execute, undo, credential, connection, audit) | `core/server/usecases/*.ts` |
| Ports (`OperationRegistryPort`, `GoogleAuthPort`, `GmailApiPort`, `EncryptorPort`, `HasherPort`, `SecretHasherPort`, `RateLimitPort`, repositories, `Clock`, `IdGenerator`) | `core/server/ports.ts` |
| Typed HTTP client + actions | `core/client/*` |
| Drizzle schema, migrations, driver factory, repositories | `adapters/db/*` |
| OAuth client, token refresh, Gmail client, error mapping | `adapters/google/{oauth,client,errors}.ts` |
| Operation handlers (execute / capture / undo / preview) | `adapters/google/operations/gmail/*.ts` |
| AES-GCM encryptor, scrypt secret hasher, sha-256 hasher | `adapters/crypto/*` |
| Hono app, bearer middleware, loopback guard, composition root, executor job runner | `apps/server/src/{app,middleware,composition,executor-runner}.ts` |
| CLI | `apps/cli/src/commands/*.ts` |
| Approval UI | `apps/web/src/{routes,features}/*` (phase 4) |

Adapters are instantiated **only** in `apps/server/src/composition.ts`, where env selects the database driver and the registry is assembled and validated.

### 8.2 Database

Drizzle with the `postgresql` dialect; `@electric-sql/pglite` is the default driver (`ZTAB_DB_DRIVER=pglite`, data under `ZTAB_DB_PATH`), `node-postgres` the alternative. Every new table uses native `uuid` primary keys and `timestamptz`, per the foundation's data conventions. Large JSON lives in `jsonb` columns holding the `EncryptedBlob` envelope, so the database never indexes plaintext payloads. `audit_events.seq` is a `bigserial` to make chain order independent of clock skew.

**MUST-ATOMIC list** (the foundation's rule: anything that must not be half-done is one
port method backed by a sanctioned transactional idiom, never two calls from a use-case):

| Port method | Covers |
|---|---|
| `OperationRepository.consumeApprovalAndStartExecution(recordId, approvalId, preState)` | approval consumption + `approved → executing` + `preState` persistence, in one transaction |
| `OperationRepository.finishExecution(recordId, outcome)` | result-or-error persistence + the `executed`/`failed` transition + the audit append |
| `OperationRepository.startUndo(originalId, undoRecord)` | `executed → undoing` on the original + creation of the `kind: 'undo'` record + the `undo.requested` audit event |
| `OperationRepository.finishUndo(originalId, undoRecordId, outcome)` | both records' terminal transitions together (`undone`/`undo_failed` and `executed`/`failed`) |
| `ProjectRepository.freezeAndSubmit(projectId, sequences, expiresAt, projectHash)` | sequence assignment + TTL + `projectHash`, so a concurrent proposal cannot slip in |
| `ProjectRepository.approveItems(projectId, approvals, rejectItemIds)` | all approval rows + all item transitions for one owner decision |
| `AuditRepository.appendChained(event)` | `prevHash` read + insert under the chain's serialisation |

Both PGlite and `node-postgres` support `db.transaction` and advisory locks, which is what
these methods use; the `neon-http` driver (no interactive transactions) is out of scope for
this project.

### 8.3 Google client

The npm packages `googleapis` (the generated API surface) and `google-auth-library` (OAuth
and token refresh) — Apache-2.0, official, generated TS types; `google-api-nodejs-client` is
the *repository* name, not an installable package — are the adopted plumbing (*PA §3(ii)*, *PA §7.3*). The Gmail v1 Discovery document is the reference for argument shapes, but input schemas are **hand-written zod** for the eleven MVP operations rather than generated — the generated surface is far wider than the allowlist and generation would import operations we deliberately exclude. Generation from Discovery becomes worthwhile when the catalog passes roughly thirty operations; that is a later decision, not a PoC one.

### 8.4 Encryption

AES-256-GCM, 32-byte key from `ZTAB_MASTER_KEY` (base64), 96-bit random IV per record, envelope `{ v, kid, iv, ct, tag }` — `kid` ships in the **first** migration (US-011), not at rotation time, so rotation needs no schema change. Key material is read once at boot into a module-private buffer in `adapters/crypto`; nothing outside that adapter sees it. Rotation (US-032) re-encrypts under a new `kid` in a transaction and accepts the previous `kid` for the duration; because the audit chain covers `payloadHash` (plaintext) rather than ciphertext (§3.2), rotation and the retention sweep both leave `verifyChain` passing. Secret hashing uses `node:crypto` scrypt (N=2^15, r=8, p=1) so there is no native dependency.

### 8.5 Configuration

Single zod env schema in `core/server/config.ts`, mirrored in `.env.example` (doc-lint enforces the subset relation). Keys: `ZTAB_HOST`, `ZTAB_PORT` (47310), `ZTAB_DB_DRIVER`, `ZTAB_DB_PATH`, `DATABASE_URL`, `ZTAB_MASTER_KEY`, `ZTAB_OWNER_ALLOW_REMOTE`, `ZTAB_KILL_SWITCH`, `ZTAB_APPROVAL_TTL_MINUTES`, `ZTAB_PREVIEW_TTL_MINUTES` (15), `ZTAB_PROJECT_TTL_HOURS`, `ZTAB_MAX_ATTEMPTS` (executor attempts per record), `ZTAB_GOOGLE_RETRY_ATTEMPTS` (HTTP retries for idempotent calls), `ZTAB_SWEEP_INTERVAL_SECONDS` (optional in-process TTL sweep; expiry is lazy by default), `ZTAB_AUDIT_ANCHOR_FILE`, `ZTAB_MAX_BATCH_ITEMS`, `ZTAB_MAX_BODY_BYTES`, `ZTAB_LEDGER_RETENTION_DAYS`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`. `ZTAB_KILL_SWITCH` takes `off` | `agent-writes` | `all` (`true` is an alias for `agent-writes`).

### 8.6 Testing

Core is pure and tested without frameworks. The `GmailApiPort` fake with recorded fixtures backs every provider test; live-account testing is manual and explicitly scoped to `ztab google probe` (US-018). Property tests cover hashing determinism and label-set restoration. Config-regression probes cover the provider-isolation rule, the permanent-delete denylist and the `mail.google.com` denylist.

---

## 9. Success Metrics

| # | Metric | Target | How measured |
|---|---|---|---|
| M1 | Executed writes lacking a satisfied authorisation record (auto grant, bound approval, or `undo.requested` owner event) | 0 | ledger invariant query in `smoke` |
| M2 | Outbound Google calls without a `google.call` audit event | 0 | fake-call count vs `google.call` event count (**not** vs ledger rows — one record spans several calls) |
| M3 | Message label sets exactly restored by `project undo` | 100% | property test, 200 generated sets |
| M4 | Files touched to add an operation | ≤ 3 | story log + structural test |
| M5 | Files touched in ledger/approval/undo to add Drive | 0 | Drive spike story log |
| M6 | Owner time to review and decide a 400-item project (proposed as one batch request, executed asynchronously) | < 3 min | timed walkthrough with the CLI preview, repeated after US-034 |
| M7 | Manual Gmail operations the owner still performs by hand after one month of use | measurably fewer than before; target ≥ 80% of bulk label/archive/read-state work delegated | owner's own tally, recorded in `.claude/state.md` |
| M8 | Clean-machine bootstrap (`install`, `check`, `smoke`) | green, < 5 min | CI on a bare runner |
| M9 | High/critical findings open after the security audit | 0 unfixed and unaccepted | `docs/security-audit-<date>.md` |
| M10 | Audit chain verification over a 10k-event log | passes, < 5 s | benchmark test |

---

## 10. Open Questions

1. **OAuth app status: Testing vs unverified "In production".** An OAuth client in Testing issues refresh tokens that expire after 7 days (*PA §3(iv)*, verified). AgentPort claims a Testing app may stay indefinitely for personal use, which **directly contradicts** that (*PA §7.5*). Which is true in 2026 for a personal account, and what exactly does publishing an unverified app as "In production" cost in consent-screen friction and scope eligibility? Must be resolved empirically before US-017 is considered done, because it determines whether re-connect is a weekly chore or a rare event.
2. **`drive.file` semantics for Docs and Sheets.** Unverified everywhere (*PA §3(iv)*): can the Docs/Sheets APIs operate on a file whose access came only from `drive.file`? The answer decides whether Drive can be a genuinely least-privilege provider or whether the bridge must hold a broad `drive` scope and do all narrowing itself. Blocks the Drive provider design, not the Gmail PoC.
3. **Gmail id stability across label, archive, trash and untrash.** The whole undo model rests on message and thread ids being stable across the operations we undo (*PA §4 Verify 7*). Must be confirmed against a live account; if ids move under any operation, that operation's `captureState` must record an additional stable anchor (e.g. `Message-ID` header) and undo must re-resolve.
4. **Body-level policy cost.** Is a predicate over parsed request bodies (Rego/OPA or plain TS) fast enough to sit on every call, versus compiling constraints into typed validators at registry load (*PA §4 Verify 8*)? The PoC takes the compiled-validator path; the question is whether a future generic policy layer is affordable. Needs a benchmark before any Rego is introduced.
5. **`historyId` / ETag freshness granularity.** §3.9's staleness check compares a pre-state hash. Is a Gmail `historyId` comparison cheaper or more reliable, and does it exist at the granularity we need (*PA §7.5* item 5)?
6. **Exact scope per operation.** Google's configure page and tool reference contradict each other (*PA §3(iv)*). The scope matrix must be built from live 403s (US-018); until then three entries in §3.11 are marked **(verify)**.
7. **Retention default.** Keep full payloads forever (current default) or expire them after N days? The ledger is as sensitive as the mailbox, but truncating it weakens undo and forensics. Owner decision, currently deferred by making it configurable.
8. **Approval notification channel.** The PoC assumes the owner polls `ztab project list --status submitted`. Should submission push a notification (Matrix/Beeper is available on this machine), and if so does that channel become part of the trusted path?
9. **Multiple connections.** The model supports several `GoogleConnection` rows, but the PoC only exercises one. Is a second personal account (or a Workspace account) in scope soon enough to test the multi-connection paths now?
10. **Unverified R5 prior art.** Synartesis, ChronoMCP, Agent Rewind and Agent Authority remain unverified and are the only other claimed TypeScript pre-state/undo implementations (*PA §7.5* item 1). Worth one verification pass before US-016 is written, in case any of them supplies a better compensation model.

---

## 11. Review log

Design review of the first draft, applied in full except where noted. One line per issue.

**Blockers**

1. *Executor semantics undefined* — **applied.** §3.4 gains an "Execution model" block (approve/submit enqueue an in-process job and return immediately, `--wait` polls, per-project advisory lock, continue-on-failure), the transitions `executing → interrupted → failed` (applied at boot, never auto-re-run) and `approved → projectCancelled → cancelled`, and a retry rule binding an approval to a *record* rather than to one attempt. §3.12 adds `POST /api/operations/:id/retry`; US-016 and US-030 test all of it.
2. *G2 / FR-18 uncountable* — **applied.** The invariant is split: one `google.call` audit event per outbound HTTP call (with `callKind` and `subject.operationRecordId`), one `OperationRecord` per agent-requested operation or owner undo. G2, FR-18, M2 and US-018/US-030 restated accordingly.
3. *TOCTOU anchor inconsistent and agent-controllable* — **applied.** `allowStale` moved to the owner's approve request only; the anchor is `hash(captureState(input))` computed server-side by `previewProject` and stored on the record; approve without a fresh stored preview fails closed; `expectedProjectHash` added to the approve schema; null-anchor and auto-mode cases stated explicitly (§3.8, §3.9, §3.12, US-025, US-029).
4. *Audit chain breaks under rotation and retention* — **applied.** `payloadHash` stored in the clear, chain hash computed over the event minus ciphertext including `payloadHash`; `kid` added to `EncryptedBlob` from US-011 (§3.2, §8.4, US-012, US-032).
5. *Undo subsystem unresolved* — **applied.** `ownerInitiated` transition plus `undo.requested` as the G1 authorisation record; two lifecycles stated (undo record `executed|failed`, original `undone|undo_failed`); `undo_failed → undoStarted` retry; `undoReversible` per descriptor; §7 narrowed to messages and threads with guarded create-compensations; project undo restricted to `kind: 'write'` in `executed` with a `skipped` array; trash undo = untrash + modify to captured labels; `labels.create`/`drafts.create` undo guards.

**Majors**

6. *Rate limiter kills the 400-item batch* — **applied.** Two buckets (`requestsPerMinute` inbound, `googleCallsPerMinute/PerDay` outbound), the Google-call check moved to the executor and `/api/read`, defaults raised to 600/1200/20000, batch bounded by `ZTAB_MAX_BATCH_ITEMS` (§3.2, §3.5, FR-16, US-013, US-028).
7. *Closed-world holes* — **applied.** `required?` per constraint, `absenceWidens` in the catalog with a creation-time warning, non-constrainable arguments always allowed, `ArgPath` = top-level key, a five-case worked example, and a colon-separated, schema-typed `--constrain` grammar (§3.2, §3.6, §3.13, US-009).
8. *`q` pattern is not a scope boundary* — **applied, one sub-option declined.** `q` constraints are documented as advisory and enforceable read scoping is `labelIds` + `includeSpamTrash` with `required: true` (§3.6, §3.11, FR-13, US-019). The proposed fifth constraint kind `prefix_and` was **declined**: the fixed decisions fix the constraint vocabulary at `exact`, `one_of`, `pattern`, `range`, and the `labelIds` route closes the same hole without reopening it.
9. *Authorisation chain never re-runs at execution* — **applied.** Step 0 (kill switch) added, and the executor re-evaluates steps 0–8 before every `executionStarted` in both modes; the auto-mode guard is stated; G7 and US-016 cover it.
10. *`OperationMeta` contradicts the catalog* — **applied.** `OperationMeta` is a discriminated union with per-arm handler requirements; `captureState` specified for `labels.create` (label-name snapshot) and `drafts.create` (declared no-op) and shown in the table (§3.10, §3.11, §3.5, US-010, US-022).
11. *Owner = any loopback peer* — **applied** without reopening the decision: SR-21 states that the trust boundary is the host, the rule "a bearer means agent, always" is added, and the scenario leads `docs/threat-model.md` and the US-033 audit scope (§3.12, SR-21, §7, US-027, US-033).
12. *OAuth loopback topology unspecified* — **applied.** `start` → `{ pendingId, authUrl, port }`, CLI listens and posts `code`+`state` to the new `POST /api/connections/:pendingId/complete`, server exchanges with its own verifier; the CLI never sees a token or the client secret (§3.12, §3.13, US-017).
13. *Phase 0 stories cannot leave smoke green* — **applied.** A "smoke is a moving gate" rule opens §4, and US-001 / US-002 / US-005 / US-030 each state their smoke content at that story.
14. *Provider modularity leaks* — **applied.** `PreviewBlock` is now provider-neutral (`resource`, `diff`, `count`, `text`, `unavailable`, `group`), `provider` is a validated `string`, `ProviderCtx` is defined in `core/server/ports.ts` with per-provider API ports, and G4 asserts the union names no provider (§3.10, FR-36, US-010, US-025).
15. *Two retry layers, one knob* — **applied.** `idempotent` added to `OperationMeta`; the adapter retries only idempotent calls on 429/503 under `ZTAB_GOOGLE_RETRY_ATTEMPTS`; non-idempotent failures land in `failed` with the new `uncertain_outcome` code and need an owner retry with `confirmedOutcome` (§3.10, §3.11, §3.15, US-018, US-023).
16. *Project mutability unspecified* — **applied.** Operations are immutable after proposal (no edit route, ever); proposals on a non-`draft` project return `conflict`; submit freezes `projectHash`; cancel now aborts the remainder of an executing project (§3.2, §3.4, §3.12, US-014).
17. *Authorisation reduced to a prose "Caller" column* — **applied.** `Actor`, a closed `Capability` union and an exhaustive `CAPABILITY_MATRIX` in `core/domain/actor.ts`, `authorize(ctx, capability)` opening every use-case, the route table keyed by capability, plus a config-regression snapshot (§3.12, §8.1, FR-38, US-006, US-014, US-026, US-027).
18. *Reads inside projects half-specified* — **applied.** Project-attached reads are association-only (`sequence: null`, excluded from derivation, approval, undo and `projectHash`), proposing a read-only descriptor into a project returns `validation`, and `deriveProjectStatus` gets an explicit precedence list (§3.2, §3.4, §3.12, US-019).

**Minors**

19. *Status count and `Project.expiresAt`* — **applied.** 13 statuses, counted and stated in §3.4 and US-007; `expiresAt` is `iso | null`, null until submit.
20. *"Editing a credential" with no edit route* — **applied.** Credentials are immutable except `revokedAt`; edit = revoke + reissue; `boundConstraintsHash` explicitly defense in depth (§3.2, §3.8, FR-17, US-013, US-035).
21. *Redundant scope union* — **applied.** `ztab google connect` requests the minimal covering set (expected `gmail.modify` + `gmail.send`), per-descriptor scopes stay for `scope_missing`, and the owner-level ceiling is stated honestly (§3.11, FR-8, US-017).
22. *Kill switch blocks undo* — **applied.** `ZTAB_KILL_SWITCH=off|agent-writes|all`; owner undo survives `agent-writes` (SR-12, §3.9, §8.5, US-016, US-031).
23. *High-risk auto operations* — **applied.** `allowHighRiskAuto` on the credential plus `ztab cred create --allow-high-risk-auto`, audited in `credential.issued` (§3.2, §3.5, §3.11, FR-15, US-024, US-035).
24. *Duplicate proposals on retry* — **applied.** Optional `clientRef` per proposed operation, unique per project, idempotent (`created: false`) (§3.2, §3.12, US-014, US-028).
25. *Retention silently kills undo* — **applied.** `preStatePurgedAt` on the record; undo returns `not_reversible` naming retention; project undo reports it as skipped (§3.2, §3.9, US-016, US-032).
26. *Nothing invokes the TTL sweep* — **applied.** Expiry is lazy (evaluated on every read/approve/execute) with an optional in-process `ZTAB_SWEEP_INTERVAL_SECONDS` sweep (§3.4, US-014, §8.5).
27. *Web read-only mode and CORS* — **applied.** The read-only claim is dropped for an explicit unreachable-surface screen; dev uses the Vite proxy and production serves the SPA from Hono, so no CORS anywhere (US-031, US-034).
28. *Nothing anchors the chain head* — **applied.** `ztab audit verify` prints and optionally appends the head to `ZTAB_AUDIT_ANCHOR_FILE`, the head is printed at boot, `ZTAB_DB_PATH` is `0700`-checked, and SR-22 states what at-rest encryption does and does not defend against (SR-22, US-011, US-012, US-031).
29. *Small inaccuracies* — **applied.** The HTTP route list is generated from `core/contract` into `docs/http-api.md` and is no longer conflated with the operation catalog; packages corrected to `googleapis` / `google-auth-library`; `ztab gmail labels create` takes `--project`; `validateRegistry` moved to `core/server/registry.ts` with the composition root only calling it (§8.1, §8.3, §3.13, US-010, US-026).
30. *Preview primitives too thin* — **applied.** `text` (full body, used by the send preview) and `unavailable` are in the §3.10 union (US-023, US-025).
31. *"Same transaction" without a port method* — **applied.** §8.2 gains a MUST-ATOMIC table naming seven port methods, with a note that `neon-http` is out of scope (US-015, US-016).

### Review A fix log

1. *Environment convention drift* — **applied.** Server configuration is `ZTAB_*` only (`ZTAB_HOST`, `ZTAB_PORT`, `ZTAB_DB_DRIVER`, `ZTAB_DB_PATH`) per §8.5; unprefixed names are not read.
2. *Project status context missing* — **applied.** `deriveProjectStatus` receives `{ submitted }`, and §3.4 states how submitted empty/proposed projects and mixed executed/failed/cancelled/expired projects derive.
3. *Credential warning surfacing deferred* — **applied.** US-013 now carries the route and CLI acceptance criteria for `absenceWidens` warnings because Phase 1 has only the pure compiler/evaluator.

### Phase 1 audit fix log

1. *Per-item rejection strands a project* — **applied.** §3.4 rules 4-7 are evaluated over the non-rejected items once ≥1 item left the approval stage, so `{executed, rejected}` terminates; `approveProject` refuses a project with no items awaiting approval (COR-2).
2. *`undone` and `partially_undone` unreachable* — **applied.** §3.4 rules 4-10 are evaluated over write records only, undo records contribute through rules 1-2 alone, and the undo engine refreshes the stored project status after every compensation (COR-3).
3. *Mode routing not re-evaluated at execution* — **applied.** §3.5 step 8 joins the re-evaluated chain, `riskClass: 'high'` without `allowHighRiskAuto` is an explicit `forbidden` arm, and an auto item whose descriptor version moved since proposal is denied (SEC-8).
4. *Interrupted compensation is unrecoverable* — **applied.** §3.4 gains `undoing → interrupted → undo_failed`; boot recovery sweeps `undoing` alongside `executing` (SEC-9).
5. *Compensation record's trail is thinner than a write's* — **applied.** §3.4 states that the compensation record is persisted directly in `executing` while `undo.requested`, `operation.proposed` and `operation.executing` are audited inside the starting transaction (COR-15).
6. *Documented recipient pattern cannot match* — **applied.** The §3.6 and §3.13 examples drop their anchors, and an anchored pattern is rejected at issuance with an explanatory message (COR-5).
7. *Project TTL boundary disagreed across three call sites* — **applied.** One `isProjectExpiredAt` predicate (strict `now > expiresAt`) serves the approve path, the executor and the sweeper (COR-14).
8. *Anchor file provided no tamper evidence* — **applied.** Boot and `ztab audit verify` compare the previous anchor against the live chain before appending; a regressed head aborts the boot and fails the CLI with `internal` (SEC-7).
