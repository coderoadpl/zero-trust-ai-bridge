# PRD v3: zero-trust-ai-bridge secret pools

Status: accepted for implementation on 2026-11-13; the open questions were answered by the
agent under the owner's delegation of that day and stay open to the owner's review (§12).
Addendum to [`tasks/prd-zero-trust-ai-bridge.md`](prd-zero-trust-ai-bridge.md)
(cited below as *v1 §n*) and [`tasks/prd-zero-trust-ai-bridge-v2.md`](prd-zero-trust-ai-bridge-v2.md)
(*v2 §n*), whose stories US-001..US-062 and the owner decisions of 2026-11-08
([`docs/owner-decisions.md`](../docs/owner-decisions.md)) are merged. Binary name: `ztab`.
Basis: the owner question of 2026-11-08 and the design points agreed with the owner in chat
(cited as *Brief*); security basis [`docs/threat-model.md`](../docs/threat-model.md) (*TM §n*);
prior art in §11.

---

## 0. How to read this addendum

v1 and v2 stay normative for everything this document does not change. Numbering continues
v2's: architecture sections start at §3.28, requirements at FR-77 and SR-36, stories at
US-063, metrics at M20, owner actions at OA-12, open questions at 18. Where this addendum and
v1/v2 disagree, **this addendum wins only where the table below says so**; any other
disagreement is a defect in this document. File names, env names, routes and error codes
follow the code on `main` at `1bac35a`.

**Section map.** §1-§7 have v2's meaning. From §8 on the numbers differ: v3 §8 Technical
considerations is v2 §9, v3 §9 Success Metrics is v2 §10, v3 §10 Owner actions is v2 §11,
v3 §11 Prior art is new, v3 §12 Open questions is v2 §12; v3's non-goals are §2.2 (v2 §8) and
v3 has no review log yet (v2 §13). Citations always name the version (*v2 §n*, *v3 §n*).

Sections marked **(not normative)** are design sketches. Items marked **[decided, …]**
were open proposals in the draft; §12 records the answer to each and who gave it.

| v1/v2 text | Status in v3 | Replaced by |
|---|---|---|
| v1 §1 "a scoped-access proxy between AI agents and a personal Google account" | **extended** | the bridge also holds third-party API secrets and performs calls with them (§1, §3.29) |
| v1 §3.2 `Credential.connectionId: uuid` ("exactly one connection") and `Project.connectionId` | **narrowed** | `uuid \| null`; `null` exactly for credentials whose grants are all `secrets`-custody operations (§3.29, E9) |
| v1 §3.5 step 8, FR-15, SR-8 "non-reversible ⇒ approval", "an operation with no registered compensating command may never run in auto mode" | **narrowed by one enumerated exception** | a non-reversible descriptor declaring `resourceAutoPolicy` (only `http.request`) may run in `auto` when the credential carries `allowHighRiskAuto` **and** the secret's approval policy is `auto` (§3.35, §3.45 X2) |
| v1 §3.5 credential-creation invariant "issuing an `auto` credential that grants any non-reversible operation is rejected with `not_reversible`" | **narrowed by the same exception** | admitted for a descriptor declaring `resourceAutoPolicy` when the credential is issued with `allowHighRiskAuto` (§3.35, §3.45 X2) |
| v1 §3.5 `validateRegistry`: a `reversible: false` entry has `riskClass: 'irreversible'` and neither handler (v2 E5 already admits an anchor-only `captureState`) | **extended** | such an entry may also carry the `resourceAutoPolicy` flag, which then requires an `autoAllowed` handler and `custody: 'secrets'` (E14) |
| v1 §3.5 and its rate-limit story: `googleCallsPerMinute` / `googleCallsPerDay` count outbound Google calls, "one per `google.call`" | **extended** | same names, now counted per outbound call of either custody (`google.call` and `http.call`) (§3.35) |
| v1 G2 (every outbound Google call is a `google.call` event) | **extended** | every outbound third-party call is an `http.call` event (G13) |
| v1 §3.10 one `ProviderCtx` / `OperationHandlers` shape | **extended** | descriptors carry `custody: 'google' \| 'secrets'`; `secrets` handlers receive `SecretsProviderCtx` (§3.29, E10) |
| v1 §3.6 / v2 FR-58 constraint vocabulary | **unchanged** (no new kind) | `ConstrainableArg` gains `mustConstrain` (§3.34, E12) |
| v2 FR-56 operation count | **extended** | plus `http.request` (FR-78) |
| v1 SR-1 "Google credentials never leave the bridge" | **extended** | SR-36: secret values never leave the bridge, including to the owner |
| v1 §3.15 / v2 §3.24 error codes | **one code added** | `egress_refused` (§3.42) |
| `ZTAB_SWEEP_INTERVAL_SECONDS` unset when retention is 0 | **changed** | defaults to 3600 whenever unset, whatever the retention setting (§3.43) |

---

## 1. Overview

**Problem.** Agents need third-party API access next to Google: a task manager, a code host, a
weather or search API. Today the only way to give an agent such access is to hand it the API
token, usually through an environment variable or a config file. From then on the agent (and
anything that can steer it through prompt injection) can read the token, copy it, send it to
any host and keep using it after the session ends. Nothing records what it did with it.

**Who.** The owner, who already runs the bridge for Gmail and Drive and wants the same
properties for these tokens: custody stays with the owner, agents get narrower use, every
call is in the ledger, risky calls wait for approval.

**What.** A **secret pool** is a named group of secrets the owner stored in the bridge. An
agent credential may be granted *use* of specific pools or specific secrets. The agent
proposes an outbound HTTP call naming a secret; the bridge checks the call against the
grant and the secret's own binding (host allowlist, placement, approval policy, rate limit),
performs the call, injects the secret where the owner fixed it, scrubs the secret out of the
response and returns only the scrubbed response. The agent never sees the value and never
decides where the value goes (*Brief*).

**Why now.** The Google half is complete and audited (v2 Phase 8). The ledger, approval,
executor and audit subsystems are provider-modular (v1 G4), so an outbound-call provider
reuses them instead of building a second system. The owner raised it on 2026-11-08 and the
design points are agreed; the first secrets are settled in §12 answer 18 (§3.40).

MVP is HTTP injection only. Request signing and a credential-helper socket are a Phase 2
sketch (§3.46).

---

## 2. Goals and non-goals

### 2.1 Goals

v1 G1-G7 and v2 G8-G12 remain in force. Added:

- **G13 — No secret value leaves the bridge.** Zero occurrences of a planted secret value, or
  of any encoding listed in §3.33, in agent and owner HTTP responses, CLI output, decrypted
  ledger columns (`input`, `preview`, `result`, `resultPreview`), decrypted audit payloads
  and captured logs. Every outbound attempt, meaning every `EgressPort.send` including
  attempts refused before a connection (`blocked_address`, `dns_failed`, `tls_failed`),
  produces exactly one `http.call` audit event. Measured by: a planted-secret test that
  drives a scripted sequence (success, 4xx/5xx, timeout, cross-host redirect, oversize body,
  TLS error, blocked address) against the fake egress, which composes the real address
  policy and scrubber over a scripted resolver and transport, with an echo host that reflects
  the value in every listed encoding, then greps every surface; and a count of `send`
  attempts in the fake call log against `http.call` events.
- **G14 — Secrets reach only their allowlisted hosts on public addresses.** Zero outbound
  connections to a host outside the secret's allowlist, to a non-`https` scheme the owner did
  not enable, or to an address in a blocked range (§3.32). Measured by: an egress property
  test with a scripted resolver (rebinding sequences, mixed public/private answers,
  IPv4-mapped and NAT64 IPv6, redirects) asserting the connect target of every call.
- **G15 — Agents choose nothing about placement.** The `http.request` input schema has no
  field that names a header, parameter, cookie or body path for the secret, and every
  agent-supplied header, query parameter or body field that collides with the owner's
  placement is refused. Measured by: a structural schema test and a collision table test.
- **G16 — Batch approval unless two owner decisions say otherwise.** Zero executed
  `http.request` items without an owner approval row unless the credential was issued with
  `allowHighRiskAuto` **and** the secret's approval policy was `auto` at proposal, submit and
  execution. Measured by: a ledger invariant query in smoke over the `approvalPolicy` and
  `executionMode` the executor recorded in `result.secret` (§3.36), joined with approval
  rows. The two-key rule is **[decided, §12 answer 26: both keys]**.
- **G4 (restated)** — adding the outbound-call provider changes no approval-binding logic,
  no undo logic, no state machine, no `PreviewBlock` kind and no containment code, and
  touches other shared files only in the places enumerated in §3.45. Measured by: the story
  log of US-072 checked against §3.45.

### 2.2 Non-goals

- **Agent-chosen placement** (`{{secret}}` placeholders anywhere in a request) and any mode
  that puts a value into the agent's environment, files or argv. Both turn use into read (§11).
- **Reading values back**, by agents or by the owner. No route, command or UI returns a value
  after it was stored; the owner re-reads it from the source system.
- **Revocation at the third party.** `ztab secret revoke` destroys the bridge's copy; the
  token stays valid at the provider until the owner revokes it there (§3.43).
- **Third-party OAuth flows** (refresh tokens of non-Google providers, token exchange). MVP
  secrets are static tokens and keys.
- **Non-HTTP protocols** (SMTP, database wire protocols, SSH), streaming responses (SSE,
  WebSocket), multipart uploads, mTLS client certificates, HTTP proxies.
- **Private-network targets** (the owner's home server, the tailnet). Refused by the egress
  policy with no override in MVP (§12 answer 22).
- **Body-level policy** for RPC-style APIs (GraphQL, JSON-RPC). Path constraints are advisory
  for them (§3.34).
- **Request signing and a credential-helper socket**: Phase 2, sketched in §3.46 only.

---

## 3. Architecture additions (normative)

### 3.28 Threat model delta

**New assets.**

| # | Asset | Where it lives |
|---|---|---|
| A1 | Secret values (third-party tokens and keys) | `secret_versions.value_cipher`, AES-256-GCM under `ZTAB_MASTER_KEY`; plaintext only inside the egress adapter for the duration of one call |
| A2 | Secret bindings: placement, host allowlist, approval policy, rate limit | `secrets` row (plaintext columns, owner-only writes) |
| A3 | The bridge host's network position | the egress adapter can open TCP connections; the host may sit next to a LAN, a tailnet and a cloud metadata endpoint |
| A4 | Third-party accounts behind the secrets | the providers; the bridge only holds the token |

**Attacker goals and mitigations.** The attacker is an agent (honest but injected, or
hostile) holding an agent credential with an `http.request` grant, unless stated otherwise.

| Goal | Path | Mitigation |
|---|---|---|
| Read a value | ask for it; export; list | no route returns values; agents see pool, name, placement and hosts only (§3.38) |
| Read a value | make the host reflect it (echo endpoints, error pages that print headers, debug or "request inspector" APIs, stored-and-returned bodies) | response scrubbing of body, headers and errors in every listed encoding (§3.33); response header allowlist |
| Read a value | redirect the call to a host the attacker controls (open redirect, crafted path such as `//evil.example`) | exact host allowlist checked at proposal and at execution; URL built by the bridge and re-parsed; cross-host redirects never followed (§3.32) |
| Read a value | override placement with its own `Authorization`, `Cookie` or a colliding parameter or body field so the host sees two values or echoes the agent's | closed agent-header allowlist and collision refusal (§3.31) |
| Read a value | change the wire format so no reflected copy matches a scrubbed form: `Range` slices, `Accept-Charset` asking for UTF-16, an encoding the bridge does not decode | those headers are outside the allowlist; the bridge sets `Accept-Encoding` itself; other content encodings and non-UTF-8 charsets are omitted, not delivered (§3.32, §3.33) |
| Mutate beyond the granted method | method-override headers (`X-HTTP-Method-Override`) on hosts that honour them | outside the allowlist, and never admissible as an owner extension (§3.31) |
| Pivot into private networks (SSRF) | an allowlisted name that resolves to a private address; DNS rebinding between check and connect; IPv4-mapped IPv6 | resolve once, refuse unless every answer is public, connect to the validated address only (§3.32) |
| Use the secret without approval | auto credentials; policy changes after submit | batch approval by default; auto needs `allowHighRiskAuto` and secret policy `auto`, re-checked at execution (§3.35, **[decided, §12 answer 26: both keys]**) |
| Use the secret beyond intent on the allowed host | other paths and methods of the same API | grant constraints on `method`, `host`, `path` (closed world); the token's own scopes stay the inner limit |
| Exhaust or get banned from the third-party account | call floods | per-secret rate buckets shared by all credentials (**[decided, §12 answer 27: shared]**), plus the credential's outbound bucket (§3.35) |
| Mislead the owner through the approval surface | agent-authored path, query, headers, body | rendered in the untrusted lane only (§3.37) |
| Read values from storage | copied data directory or backup | ciphertext only; the value plaintext is bound to its row id and version (§3.30); master key never in backups (v2 SR-33) |

**Residual risks** (stated in `docs/threat-model.md` by US-072):

1. **The agent can still use the secret for anything the host allows.** The bridge narrows
   by host, method and path; the token's own scopes at the provider are the real inner
   limit. Where an API tunnels every operation through one path (GraphQL `/graphql`,
   JSON-RPC), path constraints are advisory and the token scope is the only limit. The owner
   mints tokens with the narrowest scope the provider offers.
2. **Credential minting through the allowed host.** Many APIs let a token create or obtain
   other credentials: token self-rotation, login or session endpoints that answer a
   basic-auth secret with a bearer token in the JSON body, token exchange, deploy-key and
   SSH-key creation, webhook creation (which sends future events, sometimes with a signing
   secret, to a host the agent names). The minted credential is not the stored value, so
   scrubbing never touches it, and the agent can then call the provider directly, outside the
   ledger, approval and buckets. This is a stronger form of residual 1. `set-cookie` is
   always dropped (§3.33) because a session cookie is exactly such a minted credential. The
   owner keeps credential, key and hook endpoints out of the grant's `path` and `method`
   constraints (Example 2), keeps such secrets on `batch`, and prefers tokens whose provider
   scope cannot mint credentials.
3. **Scrubbing defends against accidental reflection by a benign host, not against a
   hostile host.** A host in the allowlist already receives the value in plaintext. A host
   that transforms the value (reverses it, splits it across fields, hashes it, embeds it in
   compressed or encrypted payloads, nests encodings deeper than §3.33 lists) defeats
   scrubbing. Only hosts the owner trusts with the token belong in its allowlist.
4. **API-level slicing.** An API that returns parts of a stored or reflected value
   (substring or truncation parameters, pagination over a stored string, a search that
   confirms prefixes) yields slices none of which equals a scrubbed form. Header-level
   slicing (`Range`) is closed by the header allowlist (§3.31); API-level slicing is not, and
   only the token scope and batch approval bound it.
5. **Partial disclosure is not scrubbed.** Hosts that echo a masked form (`ghp_…abcd`) reveal
   those characters; with a minimum length of 16 (§3.30) this does not make guessing
   practical.
6. **Data exfiltration through the allowed host.** An agent can write owner data to the
   third party (a task title, an issue body). That is use, not a secret leak, and it is what
   batch approval exists for.
7. **Owner-equivalent attackers** (v2 SR-23: the bridge uid, the owner-token uid, a live
   database writer) can widen an allowlist to their own host, or point a credential at it,
   and receive the value at the next call. No control in this addendum changes that; a
   step-up factor for allowlist widening joins v2 Open Question 17 and is not built in this
   phase (§12 answer 25).
8. **Resolver trust.** The bridge trusts the host's resolver for public answers; a poisoned
   answer to a public attacker address is stopped by TLS certificate and hostname
   verification against Node's bundled CA list, enforced whatever `NODE_TLS_REJECT_UNAUTHORIZED`
   and `NODE_EXTRA_CA_CERTS` say (§3.32 step 3), which is why `http` (no TLS) needs an
   explicit owner opt-in per host rule and warns.
9. **Third-party response content is untrusted input** to the agent (prompt injection), as
   Gmail and Drive content already is (*TM §3*).

### 3.29 Custody model: how secret pools fit the existing model

A secret-pool call is an ordinary operation in the existing registry: proposal into a
project, constraints, approval policy, ledger row, audit events, executor, previews. The
differences are where the authority comes from and how the handler reaches the outside.

**Custody.** `OperationMetaBase` gains `custody: 'google' | 'secrets'`, set once per provider
folder (`core/domain/operations/<provider>/index.ts`), never per descriptor. Gmail and Drive
are `google`; the new provider folder `http` is `secrets`.

- `google` descriptors keep today's `ProviderCtx` (v1 §3.10) unchanged; no Gmail or Drive
  handler file changes.
- `secrets` descriptors receive

```ts
export interface SecretsProviderCtx {
  secrets: SecretMetadataPort;   // pools, bindings, versions; never a value
  egress: EgressPort;            // performs one call, injects, scrubs; returns scrubbed data only
  audit: AuditSink;              // emits `http.call`
  quota: ProviderQuota;          // credential outbound bucket + per-secret buckets
}
```

  `OperationDescriptor` becomes a union discriminated by `meta.custody`, and the context is
  built in one function, `providerContextFor(descriptor, …)` in
  `core/server/provider-context.ts`, called by `proposeOperation` (for `autoAllowed`), the
  executor and `previewProject`; the owner probe goes through `SecretProbePort` (§3.38). Custody
  checks in use cases compare `meta.custody === 'secrets'` or test for a `connectionId`, never
  the provider literal, so the provider-name structural test keeps passing (§3.45). Handlers
  never hold a plaintext value: `EgressPort.send(prepared, { secretId })`
  fetches and decrypts the current version inside the adapter, injects it, sends, scrubs and
  returns the scrubbed result, as `tokenSupplier` hands Google handlers an authorised client
  and never a raw token (v1 §3.10).

**Connection-less credentials.** `Credential.connectionId` and `Project.connectionId` become
`uuid | null`. Issuance rules:

| Grants of the credential | `connectionId` | Outcome |
|---|---|---|
| only `google`-custody operations | required (as today) | unchanged |
| only `secrets`-custody operations | must be absent | issued with `connectionId: null` |
| both | — | `validation`, `reason: 'mixed_custody'` |

MVP does not mix custody in one credential: a project binds one connection (v1 §3.2), an
approval batch mixing mailbox changes and outbound calls is harder to review, and two
credentials keep a leaked token's reach to one domain. Mixing stays refused until the
owner asks for it (§12 answer 21).

**Pools and secrets are owner objects, not connections.** A pool is a named container; a
secret belongs to exactly one pool; a credential is granted use through constraints on the
`pool` and `secret` arguments of `http.request` (§3.34). Membership is **live**: a secret
created in, or moved into, a pool becomes usable at once by every credential whose grant
admits that pool and name. Create and move responses therefore list the credentials that
gain the secret (warning `credential_gains_secret`), and the audit records the list. Adding a
host rule widens every grant whose `host` constraint admits the new host (`host~=.+` admits
any): the update response lists those credentials (warning `credential_gains_host`) and the
audit records them.

### 3.30 Data model

Migrations start at `drizzle/0017_…`. All timestamps `timestamptz`; ids UUID v4 from the
injected `IdGenerator`; names are slugs `^[a-z0-9][a-z0-9-]{0,62}$`, immutable after create.

**`secret_pools`**

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `name` | slug | unique |
| `description` | string (0..500) | owner text |
| `createdAt`, `updatedAt` | iso | |

A pool can be deleted only when empty (`conflict`, `reason: 'pool_not_empty'`).

**`secrets`**

| Field | Type | Notes |
|---|---|---|
| `id` | uuid | |
| `poolId` | uuid | exactly one pool; `(poolId, name)` unique |
| `name` | slug | agents reference a secret as `<pool>/<name>` |
| `description` | string (0..500) | owner text; never shown to agents |
| `placement` | `SecretPlacement` (jsonb, zod-parsed) | §3.31 |
| `hosts` | `SecretHostRule[]` (jsonb), 1..16 | §3.32 |
| `extraRequestHeaders` | string[] (jsonb), 0..8 | agent request header names the owner admits beyond the fixed allowlist (§3.31) |
| `approvalPolicy` | `batch` \| `auto` | default `batch` (§3.35) |
| `rateLimit` | `{ callsPerMinute, callsPerDay }` | defaults from `ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE` / `_PER_DAY` |
| `graceSeconds` | integer 0..`ZTAB_SECRET_MAX_GRACE_HOURS`×3600 | default 0 |
| `configVersion` | integer ≥ 1 | bumped by every change to `placement`, `hosts`, `extraRequestHeaders`, `approvalPolicy`, `rateLimit` or `poolId` |
| `currentVersion` | integer ≥ 1 | the newest version; the one new calls use (§3.30 rotation) |
| `createdAt`, `updatedAt`, `lastUsedAt` | iso | |
| `revokedAt` | iso \| null | terminal; the row stays for the ledger and audit, so `(poolId, name)` is not freed and a create with that name is `conflict` |

**`secret_versions`**

| Field | Type | Notes |
|---|---|---|
| `secretId`, `version` | uuid, integer | primary key; versions dense from 1 |
| `valueCipher` | EncryptedBlob \| null | `null` once destroyed |
| `valueLength` | integer | bytes; shown to the owner as the only hint of the value |
| `createdAt` | iso | |
| `supersededAt` | iso \| null | set when a newer version becomes current |
| `usableUntil` | iso \| null | `supersededAt + graceSeconds`; rollback is possible only before it |
| `destroyedAt` | iso \| null | cipher nulled |

**Encryption at rest reuses the existing envelope, unchanged.** The value is stored through
`EncryptorPort.encryptJson` (`adapters/crypto/encryptor.ts`, AES-256-GCM, random 96-bit IV,
`kid` in the envelope), exactly as `google_connections.refresh_token_cipher` and the ledger
blobs are written by `adapters/db/repositories.ts`. The plaintext JSON is

```ts
{ v: 1, secretId: string, version: number, kind: 'token', value: string }
| { v: 1, secretId: string, version: number, kind: 'basic', username: string, password: string }
```

`secretId` and `version` inside the plaintext bind the ciphertext to its row without
changing the envelope: on decrypt the adapter refuses (`internal`, nothing sent) a blob whose
embedded id or version differs from the row it was read from, so a database writer who
swaps ciphers between secrets cannot route one secret to another secret's hosts without the
master key. Key rotation (`maintenance.rotateEncryptedBlobs`, `countEncryptedBlobs`) covers
`secret_versions.value_cipher` in the same transaction as every other blob, with a new
`secretValues` count; the doctor `master_key` check includes them. The ledger retention sweep
never touches `secret_versions`.

**Value rules at create and rotate.** `token` values are 16..8192 bytes of printable ASCII
without whitespace; `basic` passwords the same, usernames 1..256 printable characters. A value
that cannot be carried by the secret's placement (for example a `;` in a cookie value) is
`validation`, `reason: 'value_not_encodable'`; shorter than 16 is `secret_too_short`. The
minimum exists because a short value makes scrubbing collide with ordinary response text and
makes guessing practical **[decided, §12 answer 24: 16 bytes]**.

**Rotation and grace.** `rotate` inserts version `n+1`, makes it current, and sets
`supersededAt`/`usableUntil` on version `n` in one transaction. As the *Brief* fixes, the
previous version stays **usable** until `usableUntil`, with this meaning: an item approved
before the rotation (an `auto` item: submitted before it) executes with the version that was
current at that moment, if that version is still undestroyed when the executor runs. Items
approved or submitted after the rotation, owner probes and retries (§3.34) use the current
version. The executor picks the newest version whose `createdAt` is not later than the
item's approval (or submit) time and whose cipher is not destroyed, otherwise the current
version, so no new column is needed; `result.secret.version` records the version used. A
queued batch therefore runs with the token in place when the owner approved it, while the
old token stays valid at the provider during the window (rotation runbook, §3.43). There is
**no automatic fallback** to another version on a 401, because that fallback would be a
second outbound call that a non-idempotent request may not tolerate (§12 answer 19). In addition to
the *Brief*, the owner may `rollback` within the grace window, which inserts version `n+2`
carrying a re-encryption of version `n`'s value and supersedes `n+1`. When `usableUntil` passes, the
sweeper nulls the cipher and sets `destroyedAt` (audited `secret.version_destroyed`). With
the default grace of 0 the previous cipher is destroyed inside the rotate transaction.
During the window the scrubber covers the current and every undestroyed previous value of the
injected secret. Revoke destroys every version at once.

### 3.31 Placement catalog

Placement is fixed by the owner per secret (*Brief*). The agent's input carries no placement
field (G15).

```ts
export type SecretPlacement =
  | { kind: 'header'; name: string; scheme: 'bearer' | 'token' | 'raw' }
  | { kind: 'header'; name: string; scheme: 'prefix'; prefix: string }   // printable ASCII, 1..32
  | { kind: 'query'; name: string }
  | { kind: 'basic' }                                                    // value kind 'basic'
  | { kind: 'json_body'; path: readonly string[] }                       // 1..4 object keys
  | { kind: 'cookie'; name: string };
```

| Kind | Wire form | Agent input refused when | Notes |
|---|---|---|---|
| `header` | `<name>: Bearer <v>` (`bearer`), `token <v>` (`token`), `<v>` (`raw`), `<prefix><v>` | an agent header has the same name, case-insensitively (`placement_collision`) | `name` is an RFC 9110 token and none of `host`, `cookie`, `proxy-authorization`, the hop-by-hop, framing, routing and method-override names, `range`, `if-range`, `accept-charset` or `accept-encoding` (lists below) |
| `query` | `<name>=<percent-encoded v>` appended after the agent's pairs | the agent query has a pair named `name` | issuance-time warning `query_placement`: the value lands in the provider's URL logs |
| `basic` | `Authorization: Basic base64(username:password)` | — (`Authorization` is always forbidden) | scrubbed forms include every base64 variant of `username:password` and the password alone; the username is not scrubbed |
| `json_body` | the bridge sets the field at `path`, creating intermediate objects | body is not `{ kind: 'json' }` with an object value, the method is `GET`/`HEAD`, or the path already exists (`body_not_allowed` / `placement_collision`) | |
| `cookie` | `Cookie: <name>=<v>` | — (`Cookie` is always forbidden) | `name` is a cookie-name token |

**Agent headers are closed-world** (names compared case-insensitively). An agent may set
only `accept`, `accept-language`, `content-type` (only with a body, and only a value that
matches the body kind: `application/json` or `application/*+json` for `json`,
`application/x-www-form-urlencoded` for `form`, equal to `body.contentType` for `text`),
`if-match`, `if-none-match`, `user-agent`, and the names the owner lists in the secret's
`extraRequestHeaders` (for example `X-GitHub-Api-Version`). Any other name is `validation`,
`reason: 'forbidden_header'`. The owner extension may never admit `authorization`,
`proxy-authorization`, `cookie`, `host`, the hop-by-hop and framing names (`connection`,
`keep-alive`, `proxy-connection`, `te`, `trailer`, `transfer-encoding`, `upgrade`,
`content-length`, `content-encoding`, `expect`), the routing names (`forwarded`, `via`,
`x-forwarded-*`, `x-real-ip`), the method-override names (`x-http-method-override`,
`x-http-method`, `x-method-override`), `range`, `if-range`, `accept-charset`,
`accept-encoding`, or the placement header name; listing one is `validation`. A denylist is
not enough: method overrides turn a `method=GET|HEAD` grant into a `DELETE` on hosts that
honour them, `range` lets an agent fetch a reflected value in slices that never equal a
scrubbed form, and `accept-charset` can make a benign host answer in UTF-16, whose
NUL-interleaved bytes survive a lossy UTF-8 decode and defeat the scrubber. Header values may
not contain CR, LF or NUL; at most 32 agent headers and 8 KiB in total; two names equal
case-insensitively are `duplicate_header`.

### 3.32 Egress policy

**Host rules** are owner-assigned per secret:

```ts
export type SecretHostRule = {
  host: string;              // lowercase DNS name in IDNA A-label form; no IP literal, no wildcard
  port?: number;             // default 443, or 80 when scheme is 'http'
  scheme: 'https' | 'http';  // 'http' only with an explicit owner opt-in, warns `insecure_transport`
};
```

Exact hosts only (*Brief*); wildcards and IP literals are `validation` in MVP. The agent's
`host` (and optional `port`) must equal one rule; otherwise the proposal fails with
`constraint_violation`, `reason: 'host_not_allowed'`, and the same check runs again at
execution.

**URL construction.** The bridge builds `scheme://host[:port]` from the matched rule, appends
the agent's `path` and query pairs, then re-parses the result with the WHATWG URL parser and
refuses (`validation`, `path_invalid`) unless scheme, host and port equal the rule and the
serialised path equals the agent's `path` byte for byte. `path` must start with a single `/`
and consist only of RFC 3986 `pchar` characters and `/` (unreserved characters, percent-encoded
octets, `!$&'()*+,=:@`), with `;` excluded, so `?`, `#`, `\`, whitespace, control characters
and `;` are refused. It may not contain a `.` segment, any segment starting with `..` (which
covers the `..;` form that Tomcat-style servers normalise), or the percent-encoded forms
`%2e`, `%2f`, `%5c` (any case). This makes the constrained path the path that is sent:
without it, `/repos/me/a/../../other` would satisfy `path~=/repos/me/a/.*` and then be
normalised to `/other`.

**Execution pipeline** (inside the egress adapter, `adapters/http/egress-client.ts`):

1. Resolve A and AAAA records once. No answer is `provider_error`, `reason: 'dns_failed'`.
2. Refuse with `egress_refused`, `reason: 'blocked_address'`, unless **every** answer is
   outside the blocked ranges below; a single private answer refuses the whole call, so a
   round-robin record cannot be used to win a race.
3. Connect to one validated address (the adapter's `lookup` returns only that address), with
   TLS SNI and certificate and hostname verification against the host name. The adapter
   passes `rejectUnauthorized: true` and `ca: tls.rootCertificates` (Node's bundled CA list)
   explicitly, so `NODE_TLS_REJECT_UNAUTHORIZED=0` and `NODE_EXTRA_CA_CERTS` in the service
   environment change nothing for egress; doctor fails on the first (§3.43). A handshake,
   certificate or hostname failure is `provider_error`, `reason: 'tls_failed'`,
   `details.requestSent: false`. There is no second resolution between check and connect,
   which closes the rebinding window. Proxy environment variables (`HTTP_PROXY`,
   `HTTPS_PROXY`, `NO_PROXY`) are ignored. One connection per call; no keep-alive pool.
4. Send with `Host` derived from the rule, `Accept-Encoding: gzip, deflate, br` set by the
   bridge (agents cannot set it, §3.31), `User-Agent` from `ZTAB_HTTP_USER_AGENT` unless the
   agent set one, and the placement applied last.
5. Read the response, decoding `gzip`, `deflate` and `br`, capped at
   `ZTAB_HTTP_MAX_RESPONSE_BYTES` after decompression (§3.36 for what happens beyond it). A
   response with any other `Content-Encoding` is not decoded: status and kept headers are
   returned, `body` is `null` and `bodyOmitted` is `{ reason: 'unsupported_encoding',
   bytesRead }`.
6. **Redirects are never followed.** A 3xx whose `Location` resolves to the same scheme, host
   and port is returned to the agent as the result, with `location` scrubbed, and the agent
   may propose a follow-up call. A 3xx to any other origin fails the item with
   `egress_refused`, `reason: 'cross_host_redirect'`, `details: { requestSent: true,
   locationHost }`; the scrubbed status and headers stay in the record as evidence.
7. Timeouts: `ZTAB_HTTP_CONNECT_TIMEOUT_MS` for connect and TLS, `ZTAB_HTTP_TIMEOUT_MS` for
   the whole call. A failure before any request byte was written is `provider_error`
   (`details.requestSent: false`); a timeout or reset after that is `uncertain_outcome`
   (v1 §3.15). The adapter never retries.

**Blocked ranges.** An embedded IPv4 address is first unwrapped from IPv4-mapped
`::ffff:0:0/96`, IPv4-compatible `::/96`, NAT64 `64:ff9b::/96` and 6to4 `2002::/16`, and the
IPv4 row applies to it. Every other IPv6 answer must lie in global unicast `2000::/3` and
outside the ranges of the second row; anything outside `2000::/3` is refused as a whole.

| Family | Ranges |
|---|---|
| IPv4 | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT, includes Tailscale), `127.0.0.0/8`, `169.254.0.0/16` (link-local, cloud metadata), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4` |
| IPv6 inside `2000::/3` | `2001::/23` (IETF special use, includes Teredo), `2001:db8::/32` and `3fff::/20` (documentation) |
| IPv6 outside `2000::/3` (refused by the rule above; listed for the tests) | `::/128`, `::1/128`, `100::/64`, `64:ff9b:1::/48` (local-use NAT64), `5f00::/16` (SRv6), `fc00::/7` (unique local, includes `fd00:ec2::254`), `fe80::/10`, `ff00::/8` |

**No configuration relaxes the address policy**, including in tests: the real adapter takes
its resolver and address policy as constructor arguments, tests that drive it against a
local stub inject both, and no env key reaches that constructor argument (a config test
asserts `serverEnvSchema` has no such key). Private-network targets stay refused (§12 answer 22).

Only `adapters/http/egress-client.ts` may import `node:http`, `node:https`, `node:net`,
`node:tls`, `node:dns` or an HTTP client library outside `adapters/google` (dependency-cruiser
rule `egress-client-only` plus an ESLint `no-restricted-imports` entry).

### 3.33 Response scrubbing

The egress adapter is the only place where a plaintext value and a raw response coexist; it
returns only scrubbed data, and nothing raw is passed to a handler, the ledger, the audit or a
log. The scrubber is a pure, separately tested module, `adapters/http/scrub.ts`.

**Value set.** For the injected secret: the current value and every undestroyed previous
version (§3.30); for `basic`, the password and the string `username:password`.

**Encodings scrubbed**, each for every value in the set:

| # | Form |
|---|---|
| 1 | the literal value |
| 2 | standard base64 and base64url, each with and without `=` padding |
| 3 | the three alignment-stable base64 cores: base64 of the value prefixed with 0, 1 and 2 bytes, minus the characters the prefix or the final partial group influence, so the value is found inside a longer base64 blob |
| 4 | lowercase and uppercase hex |
| 5 | percent-encoding (`encodeURIComponent` form, every-byte form, uppercase and lowercase escapes) and form encoding (`+` for space) |
| 6 | percent-encoding of each base64 form in row 2 |
| 7 | the JSON string-escaped form (`"`, `\`, control characters, and the `\/` variant) |
| 8 | for JSON responses: every decoded string value and object key, after parsing, so arbitrary `\uXXXX` escaping is covered; when a replacement happens there the body is re-serialised |
| 9 | for `text/html`, `text/xml`, `application/xml` and `application/*+xml` bodies: the entity-decoded view (the predefined named entities and decimal and hex numeric character references), with each match replaced at the span of the original text it decodes from, so an escaped echo in an HTML error page is caught |

Each occurrence is replaced by the marker `[ztab-secret:<pool>/<name>]`. Scrubbing applies to
the body (text types only, see below), every response header that passes the allowlist, the
`Location` of a returned redirect, error messages and `details` produced while handling the
call (including TLS and socket errors that may echo a URL), and the redacted request stored
in the ledger. The result carries `scrubbed: <count>` so the owner and the agent can see that
the host reflected the value.

**Content types.** Bodies are delivered for `text/*`, `application/json`,
`application/*+json`, `application/xml`, `application/*+xml` and
`application/x-www-form-urlencoded`, decoded as UTF-8 (invalid sequences replaced) only when
the `charset` parameter is absent, `utf-8` or `us-ascii` (case-insensitive) and the body has
no UTF-16 or UTF-32 byte-order mark. Any other charset is reported as
`bodyOmitted: { reason: 'unsupported_encoding', bytesRead }`, as is an undecoded
`Content-Encoding` (§3.32 step 5); any other type as
`bodyOmitted: { reason: 'unsupported_type', bytesRead }`. Binary scrubbing is out of MVP.

**Response header allowlist** (all others dropped; `set-cookie` always, because a session
cookie the host sets is a minted credential that scrubbing cannot recognise, §3.28 residual 2): `content-type`,
`content-length`, `content-language`, `cache-control`, `date`, `etag`, `last-modified`,
`link`, `location` (same-origin redirects only), `retry-after`, `x-request-id`, `ratelimit`,
`ratelimit-policy`, `x-ratelimit-*`. There are no per-secret extensions (§12 answer 23).

**Logs.** The existing redaction layer (`apps/server/src/logger.ts`) stays pattern-based; the
egress adapter never passes a value or raw response to the logger, and a planted-secret log
test covers the whole call path (SR-39).

### 3.34 The `http.request` operation

Provider folder `http` (`core/domain/operations/http/`, `adapters/http/operations/`),
`custody: 'secrets'`, one descriptor:

| Operation id | Read-only | Reversible | Idempotent | Risk | Constrainable args | Pre-state | Undo |
|---|---|---|---|---|---|---|---|
| `http.request` | no | **no** | **no** | irreversible | `pool` (mustConstrain), `secret` (mustConstrain), `method`, `host`, `port`, `path` (advisory for RPC-style APIs) | staleness anchor only: `{ secretId, poolId, configVersion, placementKind, hostRule }` | — (not applicable, §3.45 X1) |

`scopes` is empty (no Google scope); `resourceAutoPolicy: true` (§3.35). Input (strict zod):

```ts
const httpRequestInputSchema = z.strictObject({
  pool: slugSchema,
  secret: slugSchema,
  method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']),
  host: hostNameSchema,
  port: z.number().int().min(1).max(65_535).optional(),
  path: httpPathSchema,                                          // §3.32 rules
  query: z.tuple([z.string().min(1).max(256), z.string().max(4096)]).array().max(100).optional(),
  headers: z.record(headerNameSchema, headerValueSchema).optional(),
  body: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('json'), value: jsonValueSchema }),
    z.strictObject({ kind: z.literal('text'), value: z.string(), contentType: mediaTypeSchema }),
    z.strictObject({ kind: z.literal('form'), fields: z.tuple([z.string(), z.string()]).array().max(200) }),
  ]).optional(),
});
```

Query and form fields are ordered pairs, so order and repeated names survive storage in
`jsonb`. `GET` and `HEAD` with a body are `validation`, `reason: 'body_not_allowed'`. The
serialised request body is capped at `ZTAB_HTTP_MAX_REQUEST_BYTES`.

**Closed world does most of the work.** `pool`, `secret`, `method`, `host` and `path` are
always present, so any non-empty grant must constrain all five (v1 §3.6). The new
provider-neutral `ConstrainableArg.mustConstrain: true` on `pool` and `secret` makes
issuance refuse a grant without a `required: true` constraint on each
(`validation`, `reason: 'secret_scope_required'`), which rules out the empty, admit-everything
grant. `pattern` `.+` is the idiom for "anything the secret's own binding allows" on `host`
and `path`.

**Grant shapes** (existing kinds only):

| Intent | Constraints |
|---|---|
| specific secrets | `pool!=personal-apis`, `secret!=todoist\|example-api` |
| a whole pool | `pool!=personal-apis`, `secret!~=.+` |
| several pools | `pool!=personal-apis\|dev`, `secret!~=.+` |
| read-only use | add `method=GET\|HEAD` |
| one API prefix | add `path~=/api/v1/.*` |

Constraints are per argument, so a grant naming two pools and two secrets admits every
existing pair; issuance warns `secret_cross_product` listing pairs it admits beyond the
named combinations. Membership is live (§3.29).

**Advisory path.** For endpoints that carry the operation in the body (GraphQL, JSON-RPC) a
`path` constraint does not bound what the call does; `ztab cred create` and the catalog label
it advisory for such hosts, as v1 labels the Gmail `q` pattern, and the enforceable limit is
the token's scope at the provider.

**Handlers.**

- `resourceSelector(input)` → `['secret:<pool>/<name>', 'host:<host>:<port>']`.
- `captureState` reads the secret binding through `SecretMetadataPort` (no outbound call) and
  returns the anchor above. `previewProject` stores its hash as `boundPreStateHash`; the
  executor recaptures before the call, so a change to placement, hosts, policy, rate limit or
  pool between approval and execution fails the item with `stale_target`,
  `reason: 'secret_config_changed'`, unless the owner approved with `allowStale` (v1 §3.9).
  A removed host rule fails regardless, through the host check. This is the v2 E5 relaxation
  (an irreversible descriptor may declare `captureState` as an anchor only), not a new rule.
- `execute(ctx, input, pre)` builds a `PreparedRequest`, consumes the quota, calls
  `ctx.egress.send` and returns the result shape of §3.36. Upstream 4xx and 5xx are results,
  not failures: the item is `executed`.
- `preview` renders §3.37 without an outbound call (there is nothing to re-fetch).
- `previewResult` renders status, kept headers and a capped body excerpt for the owner.
- `autoAllowed(ctx, input)` → `true` iff the secret's `approvalPolicy` is `auto`.
- No `undo`: `ztab op undo` returns `not_reversible`; `ztab project undo` skips the item with
  that reason (v1 §3.9, unchanged code).

**Retry.** The existing owner retry (`operationRetry`) requires `confirmedOutcome` for
non-idempotent items. For `http.request` that requirement follows `details.requestSent`: a
failure recorded with `requestSent: false` (blocked address, DNS, connect or TLS failure, a
re-check refusal before the call) retries without confirmation, because nothing reached the
host; every other failure (`uncertain_outcome`, a cross-host redirect, any failure after
send) still needs `confirmedOutcome`. A retry runs the full re-check and uses the current
version, not the version current at approval (§3.30). The rule is a provider-neutral
executor check on `details.requestSent` (E11).

### 3.35 Authorisation chain, approval policy and rate limits

The v1 §3.5 chain runs unchanged, with these additions in order:

- step 3a, after the registry lookup: a `secrets`-custody operation on a credential with a
  `connectionId`, or a `google` one on a connection-less credential, is `forbidden`,
  `reason: 'custody_mismatch'` (defense in depth behind issuance);
- step 6, constraints: the pure evaluator runs first, so a name outside the grant is
  `constraint_violation` before any lookup and existence is revealed only for granted names;
- step 6a: the secret exists in that pool (`not_found`, `secret_not_found`), is not revoked
  (`forbidden`, `secret_revoked`), has an undestroyed current version
  (`forbidden`, `secret_no_usable_version`), the host matches a rule
  (`constraint_violation`, `host_not_allowed`), the request is well formed (§3.31, §3.32);
- step 7, scopes: vacuous (`scopes` is empty);
- step 8, mode routing, below.

**Approval policy is per secret, default `batch`.** Mode routing for `http.request`:

| Credential mode | Secret policy | Outcome |
|---|---|---|
| `approval` | any | queued for owner approval (v1) |
| `auto`, issued with `allowHighRiskAuto` | `auto` | executed at submit, no owner interaction |
| `auto`, issued with `allowHighRiskAuto` | `batch` | `approval_required`, `reason: 'secret_policy_batch'` at proposal and submit |
| `auto` without `allowHighRiskAuto` | any | refused at issuance (`validation`, as for v1 high-risk operations) |

Both owner decisions must say `auto`: one on the credential at issuance, one on the secret.
**[decided, §12 answer 26: both keys]**: the *Brief* names only the per-secret decision; making
`allowHighRiskAuto` a second necessary condition is a design choice of this addendum.
An `auto` credential therefore cannot use a `batch` secret at all; the owner issues an
`approval` credential for that, which keeps every project single-mode as today. The policy is
read at proposal and submit and again by the executor before the call; a secret switched to
`batch` after an `auto` submit fails the item with `approval_required`.

**Why `batch` is the default.** The bridge cannot know whether an arbitrary endpoint is
side-effect free (a `GET` can trigger work, and the method is the agent's claim), the call
is irreversible by construction, and the response may carry owner data the agent should not
receive unreviewed. Starting closed and letting the owner open a secret after watching its
calls in the ledger matches v1 G7. The cost is approval latency for reads, which the owner
removes per secret with an `auto` policy plus an `auto` credential constrained to
`method=GET|HEAD`.

**Rate limits.** Three buckets, all checked by the executor immediately before the call:
`requestsPerMinute` (inbound, unchanged), the credential's outbound buckets
(`googleCallsPerMinute` / `googleCallsPerDay`, which keep their names and now count every
outbound call of either custody), and two new per-secret buckets in `rate_limit_counters`
keyed by secret id (`secret_calls_per_minute`, `secret_calls_per_day`) shared by every
credential, which protect the third-party account's own quota. Sharing is a design choice
**[decided, §12 answer 27: shared]**: one agent can exhaust a secret's bucket for every other
credential that uses it; the alternative is a bucket per credential and secret. Exceeding any bucket fails the
item with `rate_limited` and leaves the rest of the batch to the next window (v1 §3.5). The
owner probe (§3.38) neither consumes nor is refused by these buckets, but is audited (v2
SR-25a).

**Kill switch.** `http.request` is an agent-initiated write: `ZTAB_KILL_SWITCH=agent-writes`
refuses it before policy lookup. The owner probe runs under `agent-writes` and is refused
under `all`.

### 3.36 Ledger and audit representation

**Operation record.** `input` stores the agent's input as proposed (it never contains a
value). `result` stores:

```json
{ "secret": { "id": "uuid", "version": 3, "configVersion": 2,
              "approvalPolicy": "batch", "executionMode": "approval" },
  "request": { "method": "GET",
               "url": "https://api.todoist.com/<path>?filter=today",
               "headers": { "accept": "application/json",
                            "authorization": "[ztab-secret:personal-apis/todoist]" } },
  "response": { "status": 200, "headers": { "content-type": "application/json" },
                "body": { "encoding": "json", "value": { "results": [] } },
                "bodyOmitted": null, "scrubbed": 0 },
  "egress": { "address": "203.0.113.10", "port": 443, "tls": "TLSv1.3", "durationMs": 312 } }
```

`approvalPolicy` and `executionMode` are the values the executor checked immediately before
the call; G16's ledger query reads them. The placement target (header name, parameter name,
field path) is not secret: it appears in the redacted request, in `placement_collision`
errors and in discovery (§3.38); only the value is replaced. A body beyond
`ZTAB_HTTP_MAX_RESPONSE_BYTES` is never truncated silently: the item is `executed` (the call
happened), `body` is `null` and `bodyOmitted` is `{ reason: 'too_large', bytesRead }`;
`unsupported_type` and `unsupported_encoding` (§3.33) take the same shape.
The agent reads the result through the existing `GET /api/operations/:id`.

**Audit.** New actions:

| Action | Actor | Payload (never a value) |
|---|---|---|
| `secret.pool_created`, `secret.pool_deleted` | owner | pool id, name |
| `secret.created` | owner | secret id, pool, name, placement, hosts, policy, rate limit, grace, `valueLength`, credentials that gain it |
| `secret.config_changed` | owner | before and after of each changed field, new `configVersion`, credentials that gain or lose it |
| `secret.rotated`, `secret.rolled_back` | owner | secret id, new version, superseded version, `usableUntil` |
| `secret.revoked` | owner | secret id, destroyed versions, items that will fail |
| `secret.version_destroyed` | system | secret id, version |
| `http.call` | system | `{ secretId, secretVersion, configVersion, approvalPolicy, executionMode, request (redacted), response (scrubbed), egress, requestSent, error? }` with `callKind: 'execute' \| 'probe'` |

One `http.call` is appended for every `EgressPort.send`, including attempts refused before a
connection (`blocked_address`, `dns_failed`, `tls_failed`), which carry `requestSent: false`
and the error. The append happens in one wrapper, `auditedEgress(egress, audit)` in
`core/server/provider-context.ts`, used by `providerContextFor` and by the probe adapter, as
the existing provider context wraps Google calls with `google.call`.
`auditSubjectSchema` gains `secretId?`; the `callKind` refinement admits `http.call` next to
`google.call`. `credential.issued` records, for `http.request` grants, the pairs the grant
admitted at issuance and the `allowHighRiskAuto` acknowledgement. Retention purges
`http.call` payloads with the same rule as `google.call` payloads; the chain stays verifiable
(v1 §3.2).

### 3.37 Previews

Only v1 `PreviewBlock` kinds; the union does not change.

| Trusted block | Untrusted lane |
|---|---|
| `group[ resource(role 'Secret', provider 'http', id '<pool>/<name>', meta: placement kind, current version, approval policy, configVersion), resource(role 'Host', id '<host>:<port>', meta: scheme), text('Method', <method>), count('request body bytes', n), text('Warning', …) when the host rule is `http` or the placement is `query` ]` | path, query pairs, agent headers, body (capped at `ZTAB_HTTP_PREVIEW_MAX_CHARS` with the v2 `[truncated: showing N of M characters, sha256 …]` marker) |

Method and host are validated values and render as trusted text; everything else the agent
wrote is untrusted. The preview makes no outbound call, so the owner approves intent, as for
a Gmail compose (*TM §3* residual).

### 3.38 HTTP API additions

Same envelope, same `authorize(ctx, capability)` rule, same generated `docs/http-api.md`.
New capabilities: `secret:manage` (owner), `secret:read` (owner), `secret:discover` (agent);
the matrix snapshot changes in US-065.

| Method + path | Capability | Purpose | Notable errors |
|---|---|---|---|
| `GET /api/secret-pools` | `secret:read` | list pools with secret counts | — |
| `POST /api/secret-pools` | `secret:manage` | create `{ name, description? }` | `validation`, `conflict` |
| `DELETE /api/secret-pools/:id` | `secret:manage` | delete an empty pool | `not_found`, `conflict` |
| `GET /api/secrets` | `secret:read` | list secret metadata, never values | — |
| `POST /api/secrets` | `secret:manage` | create; returns metadata and warnings | `validation`, `conflict` |
| `GET /api/secrets/:id` | `secret:read` | metadata and versions (no values) | `not_found` |
| `PATCH /api/secrets/:id` | `secret:manage` | change placement, hosts, policy, rate limit, grace, pool, description; bumps `configVersion` | `validation`, `not_found`, `conflict` |
| `POST /api/secrets/:id/rotate` | `secret:manage` | `{ value, graceSeconds? }` → new current version | `validation`, `not_found`, `conflict` |
| `POST /api/secrets/:id/rollback` | `secret:manage` | previous version back within its grace window | `not_found`, `conflict` (`grace_expired`) |
| `POST /api/secrets/:id/revoke` | `secret:manage` | revoke and destroy every version | `not_found`, `conflict` |
| `GET /api/secrets/:id/usage` | `secret:read` | paginated records, credentials able to use it, bucket state | `not_found` |
| `POST /api/secrets/:id/probe` | `secret:manage` | owner `GET`/`HEAD` to an allowlisted host, scrubbed, audited `callKind: 'probe'` | `not_found`, `egress_refused`, `provider_error`, `validation` |
| `GET /api/registry/secrets` | `secret:discover` | secrets the calling credential may use now, with placement and hosts | — |

**Discovery rule.** A secret is listed iff it is unrevoked, some `http.request` grant of the
calling credential admits its `(pool, name)`, and at least one of its host rules satisfies
that grant's `host` and `port` constraints; `method` and `path` constraints do not take
part. The listing carries the full placement: the target is not secret (§3.36), and knowing
it lets an agent avoid `placement_collision`.

Agents make calls through the existing project routes; no new agent write route exists. The
declarations follow `core/contract/routes.ts`. Each table row also becomes one
`API_ROUTE_DOCS` entry (the `API_ROUTES` key, capability, purpose and notable errors as listed),
which the generated-docs check reads, for example `{ route: 'secretRotate', capability:
'secret:manage', purpose: 'store a new secret version', notableErrors: ['validation',
'not_found', 'conflict'] }`.

```ts
API_PATHS += {
  secretPools: '/api/secret-pools', secretPool: '/api/secret-pools/:id',
  secrets: '/api/secrets', secret: '/api/secrets/:id',
  secretRotate: '/api/secrets/:id/rotate', secretRollback: '/api/secrets/:id/rollback',
  secretRevoke: '/api/secrets/:id/revoke', secretUsage: '/api/secrets/:id/usage',
  secretProbe: '/api/secrets/:id/probe', registrySecrets: '/api/registry/secrets',
};
API_ROUTES += {
  secretPoolsList: route('GET', …secretPools), secretPoolCreate: route('POST', …secretPools),
  secretPoolDelete: route('DELETE', …secretPool), secretsList: route('GET', …secrets),
  secretCreate: route('POST', …secrets), secretGet: route('GET', …secret),
  secretUpdate: route('PATCH', …secret), secretRotate: route('POST', …secretRotate),
  secretRollback: route('POST', …secretRollback), secretRevoke: route('POST', …secretRevoke),
  secretUsage: route('GET', …secretUsage), secretProbe: route('POST', …secretProbe),
  registrySecrets: route('GET', …registrySecrets),
};
```

Schemas (all `.strict()`): `secretPoolPublicSchema`, `secretPoolCreateInputSchema`,
`secretPoolsListOutputSchema`; `secretPlacementSchema` and `secretHostRuleSchema` (in
`core/domain/secret.ts`); `secretPublicSchema` (`id`, `pool`, `name`, `description`,
`placement`, `hosts`, `extraRequestHeaders`, `approvalPolicy`, `rateLimit`, `graceSeconds`, `configVersion`,
`currentVersion`, `versions: { version, valueLength, createdAt, supersededAt, usableUntil,
destroyedAt }[]`, timestamps, `revokedAt`; no value field, enforced by the v1 US-006 style
schema test); `secretCreateInputSchema` (`poolId`, `name`, `value: string | { username,
password }`, `placement`, `hosts`, optional `extraRequestHeaders`, `approvalPolicy`,
`rateLimit`, `graceSeconds`, `description`); `secretCreateOutputSchema` / `secretUpdateOutputSchema` (`{ secret,
warnings }`, warning reasons `query_placement`, `insecure_transport`,
`credential_gains_secret`, `credential_loses_secret`, `credential_gains_host`, `auto_policy`); `secretUpdateInputSchema`
(every mutable field optional, at least one present); `secretRotateInputSchema`,
`secretRotateOutputSchema`; `secretRevokeOutputSchema`; `secretUsageOutputSchema`;
`secretProbeInputSchema` (`{ method: 'GET' | 'HEAD', host?, path, query? }`),
`secretProbeOutputSchema` (the §3.36 result shape); `secretsAvailableOutputSchema`
(`{ pool, name, placement, hosts, approvalPolicy }[]`, under the discovery rule above).
`credentialIssueInputSchema.connectionId` becomes optional and `credentialPublicSchema`
returns it nullable; `credentialWarningSchema.reason` gains `secret_cross_product` and
`advisory_constraint` is reused for RPC-style paths.

Values travel only in the body of `POST /api/secrets` and `.../rotate`, over loopback or the
owner's tailnet (v2 §3.16 peer guard); request logging never records those bodies (test).

### 3.39 CLI additions

| Command | Caller | Maps to |
|---|---|---|
| `ztab pool create <name> [--description …]` / `ztab pool list` / `ztab pool delete <name>` | owner | pool routes |
| `ztab secret create <pool>/<name> --value-file <path\|-> --placement '<spec>' --host <host[:port]>… [--allow-http <host>] [--allow-header <Name>]… [--approval batch\|auto] [--calls-per-minute n] [--calls-per-day n] [--grace <duration>] [--description …]` | owner | `POST /api/secrets` |
| `ztab secret list [--pool p]` / `ztab secret show <pool>/<name> [--usage]` | owner | `GET` secret routes |
| `ztab secret set <pool>/<name> [--add-host …]… [--remove-host …]… [--allow-header …]… [--disallow-header …]… [--placement …] [--approval …] [--calls-per-minute …] [--calls-per-day …] [--grace …] [--move-to <pool>]` | owner | `PATCH /api/secrets/:id` |
| `ztab secret rotate <pool>/<name> --value-file <path\|-> [--grace <duration>]` / `ztab secret rollback <pool>/<name>` / `ztab secret revoke <pool>/<name>` | owner | rotate, rollback, revoke |
| `ztab secret probe <pool>/<name> --path <p> [--method GET\|HEAD] [--host h]` | owner | `POST /api/secrets/:id/probe` |
| `ztab secrets available` | agent | `GET /api/registry/secrets` |
| `ztab call <pool>/<name> <METHOD> <url> [--header 'K: V']… [--json-body <file\|->\| --text-body <file\|-> --content-type t \| --form k=v…] [--project P] [--client-ref R] [--wait] [--wait-timeout s] [--fail-http]` | agent | without `--project`: create a one-item project, propose `http.request`, submit; with `--project`: propose only |
| `ztab cred create … --allow http.request --constrain 'http.request:…'` (no `--connection`) | owner | `POST /api/credentials` with `connectionId` absent |

**Values never travel in argv** (v2 SR-24): `--value-file -` reads stdin, a file must be
`0600` and owned by the caller (as for the owner token file). For `basic` the file holds
`{"username": "…", "password": "…"}`.

**Placement grammar** (`--placement`): `header:<Name>:bearer`, `header:<Name>:token`,
`header:<Name>:raw`, `header:<Name>:prefix=<text>`, `query:<name>`, `basic`,
`json:<key>[.<key>]…`, `cookie:<name>`.

**`ztab call`.** The CLI splits `<url>` into `host`, `port`, `path` and ordered query pairs
and refuses userinfo and fragments locally; the server re-validates everything. With an
`auto` credential and `--wait`, it prints the scrubbed response and exits 0 when the item is
`executed`, whatever the upstream status, unless `--fail-http` is given, in which case an
upstream status ≥ 400 exits 25 (`provider_error`, CLI-local; the record stays `executed`).
DNS, connect and TLS failures exit 25 as well, so agents tell an upstream error from a
transport failure through `--json` (`result.response.status` versus `error.details.reason`),
not through the exit code.
With an `approval` credential it exits 0 with `{ status: 'submitted', awaiting: 'owner',
projectId }`; the agent later reads the result with `ztab op show <id> --json`.

`--constrain` keeps the v1 grammar; the CLI resolves nothing for this provider (pool and
secret are names, compared literally). Examples are in §3.40.

### 3.40 Worked examples **[decided, §12 answer 18]**

Each example states host allowlist, placement, who may use it and what the ledger stores.
Names, pools and paths are the first set the stories build their fixtures and documentation
on; the owner creates the real secrets and credentials later (OA-13..OA-15) and may name them
differently, because none of these names is compiled in. No value appears anywhere in this
document.

**Example 1: Todoist API token**

| Item | Proposal |
|---|---|
| Secret | `personal-apis/todoist`, value kind `token` |
| Host allowlist | `api.todoist.com`, port 443, `https` |
| Placement | `header:Authorization:bearer` |
| Approval policy | `batch` (default) |
| Who may use it | `todo-assistant`, an `approval` credential: `pool!=personal-apis`, `secret!=todoist`, `method=GET\|POST`, `host=api.todoist.com`, `path~=/api/v1/.+` (the prefix of the current Todoist API; the retired `/rest/v2` and `/sync/v9` prefixes answer 410) |
| Ledger stores | the agent input (method, host, path, query, body), the result with `authorization` shown as the marker, the scrubbed response; the audit `http.call` carries the secret id and version only |

```
<password-manager command> | ztab secret create personal-apis/todoist --value-file - \
    --placement header:Authorization:bearer --host api.todoist.com
ztab cred create --name todo-assistant --mode approval --allow http.request \
    --constrain 'http.request:pool!=personal-apis' --constrain 'http.request:secret!=todoist' \
    --constrain 'http.request:method=GET|POST' --constrain 'http.request:host=api.todoist.com' \
    --constrain 'http.request:path~=/api/v1/.+'
ZTAB_TOKEN=… ztab call personal-apis/todoist GET 'https://api.todoist.com/api/v1/<path>' --json
  → { status: "submitted", awaiting: "owner", projectId }
```

**Example 2: GitHub fine-grained personal access token**

| Item | Proposal |
|---|---|
| Secret | `dev/github-agent`, value kind `token` |
| Host allowlist | `api.github.com`, port 443, `https` |
| Placement | `header:Authorization:bearer` |
| Approval policy | `batch` |
| Placement extras | `extraRequestHeaders: ['X-GitHub-Api-Version']` |
| Who may use it | `repo-assistant`, an `approval` credential: `pool!=dev`, `secret!=github-agent`, `method=GET\|POST\|PATCH`, `host=api.github.com`, `path~=/repos/<owner>/<repo>/(issues\|pulls)(/.*)?` (the owner names the repository when issuing the credential), which keeps `/hooks`, `/keys` and the other credential- and hook-creating paths out of reach (§3.28 residual 2) |
| Inner limit | the token's own repository selection and permissions, set by the owner at GitHub, stay the limit the bridge cannot see. A path pattern that excludes `/graphql` keeps the agent on REST, where path constraints mean something; admitting `/graphql` makes the path constraint advisory (§3.34) |
| Agent headers | `accept: application/vnd.github+json` passes; `X-GitHub-Api-Version` passes only because the secret lists it; `authorization` is forbidden |
| Ledger stores | as in Example 1 |

**Example 3: generic third-party API key in a custom header**

| Item | Proposal |
|---|---|
| Secret | `personal-apis/example-api` (a placeholder: no third provider is in the first set, §12 answer 18), value kind `token` |
| Host allowlist | `api.example.com` (placeholder), port 443, `https` |
| Placement | `header:X-Api-Key:raw` |
| Approval policy | `auto`, to show the unattended path for an API the owner judges read-only and low-stakes; no secret of the first set starts `auto` (§12 answer 20) |
| Who may use it | `lookup-agent`, an `auto` credential issued with `--allow-high-risk-auto`: `pool!=personal-apis`, `secret!=example-api`, `method=GET`, `host=api.example.com`, `path~=/v1/.*` |
| Ledger stores | as in Example 1; the call executes at submit and `ztab call --wait` returns the scrubbed response |

### 3.41 Web UI additions

A **Secrets** page lists pools and secrets with placement kind, hosts, policy, current
version, last use and revoked state; no value is ever rendered. Create and rotate use a
password field that is cleared after submit and never written to storage. Editing hosts,
placement, extra request headers, policy, rate limit, grace and pool shows the warnings of
§3.38 before the confirm step (credentials that gain or lose the secret or gain a host in
particular). Rotate, rollback (only while
the grace window is open, with the deadline shown) and revoke ask for confirmation; revoke
states that the token stays valid at the provider. A usage tab shows recent `http.request`
records and credentials able to use the secret. The credential issuance form gains
`http.request` grants with pool and secret pickers and the `allowHighRiskAuto` acknowledgement
for `auto`. The approval screen renders §3.37 previews with the existing trusted and
untrusted styles. The UI still talks only through `core/client`.

### 3.42 Error taxonomy additions

| Code | HTTP | Exit | Meaning |
|---|---|---|---|
| `egress_refused` | 403 | 34 | the egress policy refused the outbound call at execution or probe time: a resolved address in a blocked range, or a redirect to another origin; the agent cannot fix it by retrying |

Everything else maps to existing codes with a `details.reason`: `mixed_custody`,
`custody_mismatch`, `secret_scope_required`, `secret_cross_product` and
`credential_gains_host` (warnings),
`secret_not_found`, `secret_revoked`, `secret_no_usable_version`, `secret_policy_batch`,
`secret_config_changed`, `secret_too_short`, `value_not_encodable`, `host_not_allowed`,
`placement_collision`, `forbidden_header`, `duplicate_header`, `body_not_allowed`,
`path_invalid`, `pool_not_empty`, `grace_expired`, `dns_failed`, `tls_failed`,
`blocked_address`, `cross_host_redirect`. Transport reasons map as follows: `dns_failed` and
`tls_failed` are `provider_error` with `requestSent: false`; `blocked_address` and
`cross_host_redirect` are `egress_refused`. `ERROR_CODES` gains `egress_refused` and both maps
in `core/contract/http-status.ts` gain the row (US-066).

### 3.43 Operations

**Backup and restore.** Secrets live in the same database, so `ztab backup create` archives
their ciphertext; the master key is never in a backup (v2 SR-33) and the manifest format
does not change. A restore brings back every version that existed when the backup was taken,
including values the owner later rotated away or revoked in the bridge. `pnpm run restore`
therefore prints, after verification, the restored secrets with their current version and the
warning "secrets rotated or revoked after <backup createdAt> are live again in this
database: revoke them at the provider or run `ztab secret revoke`". Restore already refuses a
rollback past anchored history unless forced (v2 SR-33), so old versions return mostly on a
forced or unanchored restore; the warning is printed on every restore, forced or not.

**Rotation runbook.**

1. Create the new token at the provider while the old one stays valid.
2. `ztab secret rotate <pool>/<name> --value-file - [--grace 1h]`.
3. `ztab secret probe <pool>/<name> --path <harmless GET>`; expect a 2xx with `scrubbed`
   possibly non-zero.
4. On failure within the grace window: `ztab secret rollback <pool>/<name>`, then fix step 1.
5. Revoke the old token at the provider.
6. The sweeper destroys the superseded version when the window ends
   (`secret.version_destroyed`); with grace 0 it was destroyed in step 2.

**Leak runbook.**

1. Revoke the leaked token at the provider; that is the real revocation.
2. Mint a replacement with the narrowest scope.
3. `ztab secret rotate <pool>/<name> --value-file - --grace 0`: the leaked version is
   destroyed in the same transaction and every queued item uses the replacement (§3.30).
4. `ztab secret probe <pool>/<name> --path <harmless GET>`.
5. Review `ztab secret show <pool>/<name> --usage` and `ztab audit list` for `http.call`
   events of that secret id.

`ztab secret revoke` is for retiring a secret: it destroys every version, fails queued items
with `secret_revoked`, and keeps the name taken (§3.30).

**Sweeper.** Version destruction runs at boot and in the existing sweep loop.
`ZTAB_SWEEP_INTERVAL_SECONDS` keeps its explicit value; when unset it defaults to 3600 whatever
the retention setting, so a grace window set after boot is honoured without a restart
(at most one interval late, which `secrets.grace_overdue` reports beyond that).

**Doctor checks added** (v2 §3.25 shape):

| Check id | Runs in | `warn` when | `fail` when |
|---|---|---|---|
| `secrets.transport` | server | any host rule uses `http` | — |
| `secrets.query_placement` | server | any secret uses `query` placement | — |
| `secrets.auto` | server | any secret has policy `auto` and an unrevoked `auto` credential can use it (lists names only) | — |
| `secrets.grace_overdue` | server | a superseded version past `usableUntil` still holds ciphertext | — |
| `secrets.tls_env` | server | `NODE_EXTRA_CA_CERTS` is set (egress ignores it; Google calls may not) | `NODE_TLS_REJECT_UNAUTHORIZED=0` is set |

`doctor.ts` receives these facts as counts and flags from `SecretMetadataPort` and the
environment, so it holds no scheme or provider literal (§3.45).

### 3.44 Configuration additions

Server (`core/server/config.ts`, mirrored in `.env.example`):

| Key | Default | Story |
|---|---|---|
| `ZTAB_HTTP_ADAPTER` / `ZTAB_FAKE_HTTP_CALL_LOG` / `ZTAB_FAKE_HTTP_STATE_FILE` | `real` / unset / unset (state file accepted only with `fake`; boot refuses it otherwise) | US-066 |
| `ZTAB_HTTP_CONNECT_TIMEOUT_MS` / `ZTAB_HTTP_TIMEOUT_MS` | 5000 / 30000 | US-066 |
| `ZTAB_HTTP_MAX_REQUEST_BYTES` / `ZTAB_HTTP_MAX_RESPONSE_BYTES` | 262 144 / 2 097 152 | US-068, US-066 |
| `ZTAB_HTTP_PREVIEW_MAX_CHARS` | 20 000 | US-069 |
| `ZTAB_HTTP_USER_AGENT` | `zero-trust-ai-bridge/<version>` | US-066 |
| `ZTAB_SECRET_DEFAULT_CALLS_PER_MINUTE` / `ZTAB_SECRET_DEFAULT_CALLS_PER_DAY` | 60 / 2000 | US-069 |
| `ZTAB_SECRET_MAX_GRACE_HOURS` | 168 | US-065 |

No key enables private targets, wildcard hosts, redirect following or proxy use.

### 3.45 Deliberate exceptions

**Exceptions to v1 invariants.**

| # | Invariant | Exception | Why it is acceptable |
|---|---|---|---|
| X1 | v1 §3.9: writes capture pre-state and can be undone | `http.request` has no undo; its pre-state is a staleness anchor only; `ztab op undo` returns `not_reversible` | an outbound call to a third party has no general compensation; pretending otherwise would violate v2 G11. The ledger records exactly what was sent and received, which is the owner's evidence for a manual correction at the provider |
| X2 | v1 §3.5 step 8 / FR-15 (AADP): no compensation, no autonomy; v1 §3.5 credential-creation invariant (`auto` + non-reversible ⇒ `not_reversible`) | `http.request` may run in `auto` when the credential has `allowHighRiskAuto` and the secret's policy is `auto` at proposal, submit and execution (two-key rule **[decided, §12 answer 26: both keys]**) | the owner asked for per-secret auto-approval (*Brief*); two independent owner decisions, a default of `batch`, closed-world method and path constraints, per-secret rate buckets and a doctor warning bound it. The relaxation is a descriptor flag (`resourceAutoPolicy`) that `validateRegistry` accepts only on an irreversible `secrets`-custody descriptor with an `autoAllowed` handler, so no Google operation can use it |

**Files outside the provider folders (G4).** The provider-name structural test
(`core/domain/provider-vocabulary.test.ts`, v1 §3.3) changes its pattern from
`/gmail|drive|google/iu` to `/gmail|drive|google|http/iu` over the same files (every non-test
file under `core/server/usecases`, plus `core/domain/ledger.ts`, `approval.ts`,
`constraints.ts` and `state-machine.ts`). Use cases therefore never name a provider: custody
checks compare `meta.custody === 'secrets'` or test for a `connectionId`, never the `'google'`
literal; the secret use cases reach `http.request` through descriptors whose `custody` is
`secrets`, never through its id; scheme-dependent logic (the `insecure_transport` warning,
doctor counts) lives in `core/domain/secret.ts` helpers and `SecretMetadataPort`, which the
pattern does not cover. `secret` is this addendum's domain noun, not a provider name, and stays
outside the pattern (it already appears in `owner-auth.ts` and `credentials.ts`). Every shared
file a Phase 9 story touches is one of the rows below; the US-072 story log is checked against
them (M25).

| # | File(s) | Change | Why it cannot live in the provider folder |
|---|---|---|---|
| E9 | `core/domain/credential.ts`, `core/domain/project.ts`, `core/server/usecases/credentials.ts`, schema + migration | nullable `connectionId`; issuance custody rules (`mixed_custody`) | the credential and project shape is shared |
| E10 | `core/server/ports.ts`, `core/server/provider-context.ts` | `custody` on `OperationMetaBase`, `SecretsProviderCtx`, `SecretMetadataPort`, `EgressPort`, `SecretProbePort`, descriptor union, `providerContextFor`, `auditedEgress` | context construction is the shared seam |
| E11 | `core/server/usecases/projects.ts` (`modeRouting`, propose step 3a/6a hook), `core/server/usecases/credentials.ts` (issuance `not_reversible` rule), `core/server/usecases/executor.ts` (re-check before the call, approval or submit time passed to `providerContextFor` for version selection, retry rule on `details.requestSent`) | `resourceAutoPolicy` routing through `autoAllowed`; custody check; §3.30 version selection; §3.34 retry | the authorisation chain and the executor are shared (v1 §3.5) |
| E12 | `core/domain/constraints.ts` | `ConstrainableArg.mustConstrain` checked at issuance | issuance validation of constraints is shared |
| E13 | `core/domain/audit.ts`, `adapters/db/schema.ts` + migration | `http.call` and `secret.*` actions, `subject.secretId`, the `callKind` refinement | G13 requires every outbound call to be audited |
| E14 | `core/server/registry.ts` | `validateRegistry` admits `custody` and the X2 flag under the stated conditions | registry invariants are global |
| E15 | `apps/server/src/composition.ts`, `core/domain/operations/index.ts`, `core/server/config.ts`, `.env.example` | register `http`, wire the egress and probe adapters and the secret repository, env keys, the sweep-interval default | composition is the sanctioned wiring point |
| E16 | `adapters/db/repositories.ts`, `core/server/ports.ts` (`KeyRotationCounts`, maintenance) | `secretValues` in key rotation counts and re-encryption, `subject.secretId` in the audit hash input, the E35 secret repository mounted beside the ledger repositories, the pending-record listing a revoke reads | persistence and key rotation are shared |
| E17 | `core/server/usecases/secrets.ts` (new) | owner secret management, grant-based warnings, discovery, the probe route's call into `SecretProbePort`, version destruction | owner use cases live in `usecases`; this file holds no provider name (pattern-tested) |
| E18 | `core/domain/actor.ts` | `secret:manage`, `secret:read`, `secret:discover` in `CAPABILITIES` and `CAPABILITY_MATRIX` | capabilities are global |
| E19 | `core/contract/routes.ts`, `core/contract/http-status.ts`, `core/contract/index.ts`, `docs/http-api.md` (generated) | `API_PATHS`, `API_ROUTES`, `API_ROUTE_DOCS`, schemas, `egress_refused` maps | the contract is the only server-client bridge |
| E20 | `core/server/usecases/doctor.ts` | the §3.43 checks, fed by counts and flags | doctor is one shared report |
| E21 | `apps/server/src/sweeper.ts` | calls the E17 version destruction at boot and in the sweep loop | the sweep loop is shared |
| E22 | `core/server/usecases/keys.ts` | `secretValues` in the key rotation report | key rotation is shared |
| E23 | `apps/server/src/restore.ts` | the §3.43 resurrection warning | restore is a sanctioned composition point of its own |
| E24 | `apps/server/src/app.ts` | the new routes; create and rotate bodies excluded from request logging | route mounting is shared |
| E25 | `core/client/**`, `apps/cli/src/**`, `apps/web/src/**` | client methods, `ztab pool`, `ztab secret`, `ztab secrets available`, `ztab call`, the Secrets page and issuance and approval additions | clients reach the server only through `core/client` |
| E26 | `.dependency-cruiser.cjs`, `eslint.config.js`, `core/domain/provider-vocabulary.test.ts` | `egress-client-only` rule and import restriction; the pattern change above | boundaries are enforced globally |
| E27 | `docs/threat-model.md`, `docs/agents/README.md`, `docs/agents/skill/SKILL.md`, `README.md` | the secret pools sections | documentation |
| E28 | `core/server/usecases/undo.ts` | `UndoDescriptor` narrows to the connection-custody descriptor; a secrets-custody descriptor is refused as `not_reversible`; a project without a connection skips the connection lookup | the descriptor union of E10 does not type-check against the unnarrowed undo use case; undo of Google operations is unchanged |
| E29 | `core/domain/operation.ts` | `custody` on `OperationMetaBase` and `withCustody`, `ConstrainableArg.mustConstrain`, the `resourceAutoPolicy` flag; the `PreviewBlock` union is unchanged | the E10 and E12 types live in this file, not in `ports.ts` |
| E30 | `core/domain/errors.ts` | `egress_refused` in `ERROR_CODES` | the code list lives here; E19 only maps it |
| E31 | `core/domain/secret.ts` (new) | the pure secret domain model (§3.30) and the scheme-dependent helpers named above | domain rules live in `core/domain` |
| E32 | `core/domain/index.ts`, `core/server/index.ts` | barrel exports of `secret.ts` and the E17 use cases | the barrels are the layers' only entry points |
| E33 | `core/contract/notifications.ts`, `apps/server/src/notifier.ts` | a connection-less project's webhook payload carries `connectionId: null` | consequence of E9: the payload shape is shared |
| E34 | `core/server/usecases/read.ts`, `core/server/usecases/probe.ts` | `/api/read` and the connection probe refuse a secrets-custody descriptor (`custody_mismatch`) | consequence of E10: these use cases serve every connection-custody provider |
| E35 | `adapters/db/client.ts`, `adapters/db/secret-repository.ts` (new), `adapters/db/secret-values.ts` (new) | the secret repository, value encryption at rest, `DbHandle.secretMaterial` for the egress adapter | persistence is shared; kept beside `repositories.ts` instead of inside it |
| E36 | `adapters/db/rate-limit.ts` | per-secret buckets in `rate_limit_counters` (§3.35) | the rate-limit table is shared |
| E37 | `adapters/db/seed.ts` | smoke helpers: the G16 invariant over secret calls, the `http.call` count, the decrypted ledger dump | the seed entry point serves the shared smoke |

Untouched, asserted by the US-072 story log: `core/domain/state-machine.ts`,
`deriveProjectStatus`, `validateApproval` / `approveProject`
binding logic, `core/server/containment.ts`, the `PreviewBlock` union, every Gmail and Drive
handler file, and `core/server/usecases/health.ts` (its `providerAdapters` record gains an
`http` key from composition, without a code change).

### 3.46 Phase 2 design sketch (not normative)

**Request signing.** A placement kind `signature` in which the secret never leaves the
bridge, even as a header: `hmac` (the bridge signs owner-chosen request components, such as
method, path, a timestamp and a body digest, with HMAC-SHA256 and sends only the signature),
`jwt` (the bridge mints a short-lived JWT signed with a stored private key; the JWT is itself
a bearer for its lifetime, so it is scrubbed like a value), and SigV4-style canonical-request
signing for APIs that use it. Open design points: which components the owner fixes versus the
agent supplies, clock skew, replay windows, and whether a signature scheme can be expressed
as data or needs one adapter per scheme.

**Credential-helper socket.** An ssh-agent-style Unix socket served by the bridge for tools
that expect a credential helper (git, container registries, ssh signing). Each request on the
socket would be an operation in the ledger under an agent credential, with the private key
staying in the bridge. Open design points: authenticating the peer (`SO_PEERCRED` uid checks
cannot separate processes of one uid, v2 SR-23), approval latency for interactive tools, and
which helper protocols to speak.

---

## 4. User Stories

The v1 §4 and v2 §4 rules apply unchanged: one focused session per story, "check and smoke
pass" means `pnpm run check` and `pnpm run smoke` are both green, smoke only grows, every
story that changes the runtime path states its **smoke content at this story**, zero code
comments except a non-obvious `// why:`, TypeScript only, no Docker, PGlite default, ports
in 47xxx, never weaken a lint rule. Stories without smoke content leave the gate unchanged;
the agent call path is exercised by `e2e/` tests until US-072 grows smoke.

### Phase 9 — Secret pools

Order follows dependencies: connection-less credentials and `mustConstrain` (US-064) come
before anything that issues `http.request` grants, and the grant-based warnings sit in
US-069, where such grants first exist. Every story names under **Wired** where each new
module is consumed by non-test code at the end of the story, so knip stays green and no
module lands ahead of its caller.

### US-063: Secret domain model, tables and encryption at rest
**Description:** As an owner, I want pools, secrets and secret versions stored with their values encrypted under the existing master-key envelope, so the bridge can hold third-party tokens with the same at-rest guarantees as Google tokens.

**Acceptance Criteria:**
- [ ] `core/domain/secret.ts`: zod schemas for `SecretPool`, `Secret`, `SecretVersion`, `SecretPlacement` (§3.31), `SecretHostRule` (§3.32) and the slug rule; a test asserts no schema field holds a plaintext value
- [ ] Migration adds `secret_pools`, `secrets` (`(pool_id, name)` unique), `secret_versions` (primary key `(secret_id, version)`) with the fields of §3.30, plus the `secret.*` and `http.call` audit actions
- [ ] `SecretRepository` port with MUST-ATOMIC `create`, `rotate`, `rollback`, `updateConfig`, `revoke` and `destroyExpiredVersions`, each writing its audit event in the same transaction; PGlite round-trip tests and the repository suite on the Postgres lane
- [ ] Values are written through `EncryptorPort.encryptJson` with `secretId` and `version` inside the plaintext; a decrypt whose embedded id or version differs from the row is refused (test with two swapped ciphers)
- [ ] `rotateEncryptedBlobs` / `countEncryptedBlobs` cover secret values (`secretValues` count); the key-rotation test rotates a database holding secrets and decrypts them under the new key; the retention sweep leaves `secret_versions` untouched (test)
- [ ] Value rules of §3.30 (`secret_too_short`, `value_not_encodable`) table-tested per placement kind
- [ ] **Wired:** composition constructs the repository; `keys.ts` and the maintenance key rotation read secret versions in production code
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-064: Connection-less credentials and the `secrets` custody
**Description:** As a developer, I want credentials and projects without a Google connection, a second provider context for secret custody and a must-constrain flag on constrainable arguments, so the outbound-call provider plugs into the existing registry without touching Gmail or Drive handlers.

**Acceptance Criteria:**
- [ ] Migration makes `credentials.connection_id` and `projects.connection_id` nullable; domain and contract schemas follow; existing rows unchanged (migration test)
- [ ] Issuance rules of §3.29 (`mixed_custody`), propose step 3a (`custody_mismatch`), `ConstrainableArg.mustConstrain` (`secret_scope_required`) with tests against fixture descriptors (E9, E11, E12)
- [ ] `custody` on `OperationMetaBase`, `SecretsProviderCtx` (`secrets`, `audit`, `quota`; `egress` joins in US-066), `SecretMetadataPort` implemented by the US-063 repository, descriptor union and `providerContextFor` (E10); `validateRegistry` accepts `custody` and the X2 flag only under the §3.45 conditions (table test with fixture descriptors, E14)
- [ ] Custody checks compare `meta.custody` or the presence of `connectionId`, never a provider literal; the provider-name structural test's pattern becomes `/gmail|drive|google|http/iu` and passes; the story log shows no change under `adapters/google/operations/`
- [ ] **Wired:** issuance and propose call the custody and `mustConstrain` checks; composition passes the secret repository to `providerContextFor`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-065: Owner secret management: routes, CLI and grace sweeper
**Description:** As an owner, I want to create pools and secrets, change their bindings, rotate, roll back and revoke them from the CLI, so I manage custody without ever reading a value back.

**Acceptance Criteria:**
- [ ] Capabilities `secret:manage`, `secret:read` (owner only) and `secret:discover` (agent only) in `CAPABILITIES` and `CAPABILITY_MATRIX` (`core/domain/actor.ts`); matrix snapshot updated
- [ ] Owner routes of §3.38 (all except probe and registry) in `API_PATHS`, `API_ROUTES` and `API_ROUTE_DOCS` with the schemas listed there; `docs/http-api.md` regenerated; no response schema contains a value field (schema test, as v1 SR-1)
- [ ] `PATCH` bumps `configVersion` on binding changes; create and update responses carry `query_placement`, `insecure_transport` and `auto_policy` warnings (the grant-based warnings follow in US-069); an `extraRequestHeaders` entry the §3.31 extension may never admit is `validation` (table test)
- [ ] Rotate with and without grace, rollback inside and after the window (`grace_expired`), revoke destroying every version, create with a revoked `(pool, name)` refused (`conflict`); the sweeper destroys expired versions at boot and in the sweep loop, and `ZTAB_SWEEP_INTERVAL_SECONDS` defaults to 3600 whenever unset (tests with an injected clock)
- [ ] `ztab pool …` and `ztab secret create|list|show|set|rotate|rollback|revoke` with the placement grammar and `--allow-header` of §3.39; `--value-file` reads stdin or a `0600` file owned by the caller and refuses anything else; no value accepted from argv (test)
- [ ] Request logging never records the body of create or rotate (planted-value log test)
- [ ] **Wired:** the new routes call `core/server/usecases/secrets.ts`; `apps/server/src/sweeper.ts` calls version destruction
- [ ] **Smoke content at this story:** the owner creates pool `smoke` and secret `smoke/lifecycle` from a temp `0600` file, `ztab secret show` returns metadata without any value field, rotate makes version 2 current, revoke leaves both versions destroyed
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-066: Egress adapter with SSRF protection and a fake
**Description:** As an owner, I want one egress adapter that resolves once, refuses private addresses, pins the connection, verifies TLS whatever the environment says, never follows redirects and never retries, so a secret only ever reaches the public host I allowed.

**Acceptance Criteria:**
- [ ] `egress_refused` added to `ERROR_CODES` with HTTP 403 and exit 34 in `core/contract/http-status.ts` (exhaustiveness test)
- [ ] `EgressPort` in `core/server/ports.ts` and `egress` in `SecretsProviderCtx`; `adapters/http/egress-client.ts` implements the pipeline of §3.32 with an injected resolver and the address policy of `adapters/http/address-policy.ts`; dependency-cruiser rule `egress-client-only` and the ESLint entry; a planted import elsewhere fails `check`
- [ ] Blocked ranges of §3.32 table-tested: the IPv4 row, unwrapping of `::ffff:0:0/96`, `::/96`, `64:ff9b::/96` and `2002::/16`, refusal of everything outside `2000::/3` (including `64:ff9b:1::/48` and `5f00::/16`) and of `2001::/23`, `2001:db8::/32` and `3fff::/20`; a resolver answer mixing one public and one private address refuses
- [ ] Rebinding test: a resolver that answers public first and loopback second is asked once and the connect target is the validated address; `HTTPS_PROXY` set in the environment changes nothing (test)
- [ ] TLS: the adapter passes `rejectUnauthorized: true` and `ca: tls.rootCertificates`; with `NODE_TLS_REJECT_UNAUTHORIZED=0` and `NODE_EXTRA_CA_CERTS` pointing at the stub's CA, a self-signed local stub is refused with `provider_error`, `tls_failed`, `requestSent: false` (test)
- [ ] Redirect, timeout and decoding rules of §3.32 against a local TLS stub reached only through an injected test policy: same-origin 3xx returned, cross-origin 3xx `egress_refused`, timeout after send `uncertain_outcome`, decompressed size capped, `Accept-Encoding` set by the bridge, any other `Content-Encoding` returned as `bodyOmitted: { reason: 'unsupported_encoding' }`
- [ ] `auditedEgress` appends exactly one `http.call` per `send`, including attempts refused before connecting (one test per outcome: success, `blocked_address`, `dns_failed`, `tls_failed`)
- [ ] Fake adapter (`ZTAB_HTTP_ADAPTER=fake`) composes the real `address-policy.ts` and `scrub.ts` over a scripted resolver and transport, so `blocked_address` and scrubbing behave as in production; scripted hosts include an echo host that reflects the injected value in every §3.33 encoding; a call log with one entry per `send` (`ZTAB_FAKE_HTTP_CALL_LOG`) and the cross-process state file pattern of v2 US-042 (`ZTAB_FAKE_HTTP_STATE_FILE`, refused unless `fake`)
- [ ] `adapters/http/scrub.ts` lands with the literal form (row 1 of §3.33); US-067 completes it
- [ ] **Wired:** composition builds the real or fake adapter per `ZTAB_HTTP_ADAPTER` and passes it, wrapped by `auditedEgress`, to `providerContextFor`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-067: Response scrubbing
**Description:** As an owner, I want every response, header, redirect target and error scrubbed of the secret in all common encodings before anyone sees it, so a host that reflects the token does not hand it to the agent.

**Acceptance Criteria:**
- [ ] `adapters/http/scrub.ts` gains the remaining forms of §3.33 (rows 2-9), the marker format and the `scrubbed` count
- [ ] Property test: for generated values (16..256 bytes) embedded at random offsets in generated text, JSON (including arbitrary `\u` escaping), HTML (including entity-encoded characters) and base64 blobs, no listed form survives; known non-secret text is unchanged
- [ ] Content-type and charset rules of §3.33 (`unsupported_type`; `unsupported_encoding` for a charset other than UTF-8 or US-ASCII and for a UTF-16 or UTF-32 byte-order mark) and the response header allowlist; `set-cookie` always dropped (tests)
- [ ] Error path: TLS, socket and parse errors whose messages contain the URL or value are scrubbed before they leave the adapter (planted-value test over every failure branch)
- [ ] The adapter returns only scrubbed data: a type-level test that `EgressPort.send` has no raw-body field, and a G13 planted-secret test over the fake echo host
- [ ] **Wired:** the egress adapter and the fake already call `scrub.ts` (US-066); no new caller
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-068: Placement, request builder and the owner probe
**Description:** As an owner, I want the bridge to build every outbound request itself from typed input and my placement, and to test a secret with a harmless call, so an agent cannot choose where the secret goes or smuggle a host, path, method override or encoding past the constraints, and I can check a secret right after storing it.

**Acceptance Criteria:**
- [ ] `http.request` input schema of §3.34 in `core/domain/operations/http/request.meta.ts` with `pool` and `secret` marked `mustConstrain`; a structural test asserts no input field can name a placement target (G15)
- [ ] Pure `prepareRequest(input, secretBinding)` in the provider folder: URL construction and re-parse checks of §3.32 (`path_invalid` table covering `.`, `..`, `..;`, `;`, `%2e`, `%2F`, `\`, `//host`, whitespace, `?`, `#` and characters outside `pchar` and `/`), body rules, `ZTAB_HTTP_MAX_REQUEST_BYTES`
- [ ] Agent-header allowlist of §3.31 with the secret's `extraRequestHeaders`: `range`, `if-range`, `accept-charset`, `accept-encoding`, the method-override names and any unlisted name are `forbidden_header`; `content-type` must match the body kind; `duplicate_header` (table test)
- [ ] Placement application for all five kinds as a marker-bearing plan (the value itself is applied only inside the egress adapter); collision refusals per §3.31 table-tested
- [ ] Property test: for generated inputs that pass `prepareRequest`, the serialised URL's host and port equal the rule and its path equals the input `path`
- [ ] Owner probe: `SecretProbePort` in `core/server/ports.ts`, implemented by `adapters/http/probe.ts` over `prepareRequest` and the audited egress; `POST /api/secrets/:id/probe` and `ztab secret probe` (owner context, `GET`/`HEAD` only, allowlisted host, scrubbed, audited `callKind: 'probe'`, outside the buckets, allowed under `agent-writes`, refused under `all`)
- [ ] **Wired:** composition wires the probe adapter; `core/server/usecases/secrets.ts` calls it from the probe route; the meta is exported from `core/domain/operations/http/index.ts` and imported by `prepareRequest` (registration follows in US-069)
- [ ] **Smoke content at this story:** with `ZTAB_HTTP_ADAPTER=fake`, the owner creates `smoke/echo` (placement `header:Authorization:bearer`, host `echo.smoke.test`) and `ztab secret probe smoke/echo --path /echo` returns a body containing the marker and not the value
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-069: `http.request` authorisation, approval policy, execution and ledger
**Description:** As an owner, I want agent calls through a secret to run through proposal, constraints, approval and the executor like any other operation, so every call is bounded, reviewable and recorded.

**Acceptance Criteria:**
- [ ] Descriptor handlers of §3.34 (`resourceSelector`, `captureState` anchor, `execute`, `preview`, `previewResult`, `autoAllowed`), registered under provider `http` in `core/domain/operations/index.ts` and the composition registry
- [ ] Chain additions of §3.35 in order; existence of names outside the grant is not revealed (test: an ungranted existing name and an ungranted missing name return the same error)
- [ ] Mode routing table of §3.35 including `secret_policy_batch`; executor re-check fails an item whose secret switched to `batch` after an `auto` submit (E11)
- [ ] Staleness: a binding change between approval and execution fails with `stale_target` (`secret_config_changed`), `allowStale` overrides it, a removed host rule fails regardless
- [ ] Version selection of §3.30: an item approved before a rotation with grace executes with the previous version inside the window and with the current version after it; with grace 0 it uses the current version (tests with an injected clock)
- [ ] Retry of §3.34: a failure with `details.requestSent: false` retries without `confirmedOutcome`, any other failure still needs it, and a retry uses the current version (tests)
- [ ] Per-secret buckets in `rate_limit_counters` and the credential outbound bucket checked before the call; owner probe exempt (tests)
- [ ] Ledger result shape of §3.36 including `approvalPolicy` and `executionMode`; `http.call` audit with `subject.secretId` and `callKind: 'execute'`; upstream 4xx/5xx are `executed`; oversize and undecodable bodies `bodyOmitted`; G13 count test (fake `send` attempts, including `blocked_address` and `dns_failed` refusals, equal `http.call` events)
- [ ] Grant-based warnings: `credential_gains_secret` / `credential_loses_secret` on create and pool move, `credential_gains_host` on host addition (§3.29), `secret_cross_product` at issuance; one test each
- [ ] `ztab cred create` accepts a credential without `--connection` when every grant is `secrets`-custody, and `ztab cred list` shows `connection: —`
- [ ] Previews per §3.37: trusted secret, host, method; untrusted path, query, headers, body with the truncation marker
- [ ] `ztab op undo` on an `http.request` record returns `not_reversible`; `ztab project undo` lists it under `skipped` (X1)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-070: Agent discovery and `ztab call`
**Description:** As an agent, I want to see which secrets I may use and make a call in one command, so I can work with third-party APIs without ever holding a token.

**Acceptance Criteria:**
- [ ] `GET /api/registry/secrets` (`secret:discover`) returns `{ pool, name, placement, hosts, approvalPolicy }[]` under the discovery rule of §3.38; it never returns descriptions, versions or values (schema test); a credential with no `http.request` grant gets `[]`; a secret none of whose host rules satisfies the grant's `host`/`port` constraints is not listed (test)
- [ ] `ztab secrets available` and `ztab call` per §3.39: URL splitting with userinfo and fragments refused locally, one-item project path, `--project` path, `--wait`, `--fail-http`, `--json` envelopes and exit codes
- [ ] `docs/agents/README.md` and `docs/agents/skill/SKILL.md` gain a secret-call section; every example runs in CI against the fake (`e2e/agent-guide.test.ts`)
- [ ] e2e `e2e/secret-calls.test.ts`: approval credential call waits for the owner; auto credential with an `auto` secret returns the scrubbed echo; `host_not_allowed` exits 20; `blocked_address` exits 34
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-071: Secrets in the web UI
**Description:** As an owner, I want to manage secrets and approve secret calls in the web UI, so I can review calls from the review machine without the CLI.

**Acceptance Criteria:**
- [ ] Secrets page, create and rotate forms, binding editor (including extra request headers) with warnings, rollback, revoke and usage tab per §3.41; no value is rendered or stored by the UI (test greps the rendered DOM and storage after create and rotate)
- [ ] Credential issuance form supports `http.request` grants and the `allowHighRiskAuto` acknowledgement for `auto`
- [ ] Approval screen renders §3.37 previews with untrusted styling for agent-authored parts
- [ ] `e2e-web/*.spec.ts` screenshots: secrets list, create form, rotate with grace, approval of an `http.request` item
- [ ] Verified in browser (headless Playwright gate `pnpm run e2e:web`)
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-072: Doctor, restore warning, threat model and end-to-end smoke
**Description:** As an owner, I want unsafe settings in doctor, a warning when a restore resurrects old values, and a threat model that states what is now true, so the feature is operable and honestly documented.

**Acceptance Criteria:**
- [ ] Doctor checks of §3.43 table-tested, including `secrets.tls_env` failing on `NODE_TLS_REJECT_UNAUTHORIZED=0`; `doctor.ts` receives counts and flags and holds no scheme literal
- [ ] `pnpm run restore` prints the §3.43 warning listing restored secrets on every restore (tests against a backup taken before a rotation, with and without `--force`)
- [ ] `docs/threat-model.md` gains a "Secret pools" section with §3.28's assets, controls and all nine residual risks; `README.md` describes `ztab secret create`, the rotation runbook and the leak runbook
- [ ] Story log lists every touched shared file and checks it against the E rows of §3.45 (G4, M25)
- [ ] **Smoke content at this story:** with `ZTAB_HTTP_ADAPTER=fake` and `smoke/echo` from US-068: the owner issues an `approval` credential and an `auto` credential (`--allow-high-risk-auto`); the approval credential's `ztab call` waits, the owner approves, the agent reads a result whose body contains the marker and not the value; the owner sets policy `auto` and the auto credential's `ztab call --wait` returns at once; a call to a non-allowlisted host exits 20; the G16 ledger invariant query returns zero rows; a grep of the decrypted ledger, audit payloads and captured logs for the planted value returns nothing
- [ ] `pnpm run check` and `pnpm run smoke` pass

---

## 5. Phase 10 — Secret pools audit (process)

No user stories; a gate between Phase 9 and pointing any `auto` credential at a real secret
(v1 SR-18: a new provider triggers an audit). Same shape as v2 §5: two security auditors of
different model families, one correctness auditor, one test-quality auditor, an arbiter, a
remediation pass and `docs/audits/secret-pools-audit.md` with a "Pending owner acceptance"
section only the owner fills.

**Focus:** value disclosure paths (reflection, error paths, logs, previews, discovery, CLI
output), SSRF and rebinding, URL construction and path normalisation, redirect handling,
placement collisions, the agent-header allowlist, response charsets and encodings, TLS
settings, credential-minting endpoints reachable through the worked examples' grants
(§3.28 residual 2), the X2 relaxation and its re-checks, custody mixing, backup/restore
resurrection, scrubber completeness. **Mutation probes**, each of which the suite must kill:
skip the post-resolution address check; re-resolve the host at connect time; follow a
cross-origin redirect; drop the base64url form, the JSON decoded-string pass or the
entity-decoded pass from the scrubber; return an unscrubbed error message; allow an agent
`Authorization` header; admit an agent `range` header; admit a method-override header; decode
a non-UTF-8 charset as UTF-8; admit a `..;` path segment; skip the re-parse path equality
check; drop `rejectUnauthorized: true` or honour `NODE_TLS_REJECT_UNAUTHORIZED=0`; let an
`auto` credential use a `batch` secret; skip the execution-time policy re-check; omit the
`http.call` event on the failure path or for an attempt refused before connecting; accept a
swapped cipher; honour `HTTPS_PROXY`.

**Done when:** zero open critical/high findings that are neither fixed nor accepted by the
owner in writing; every listed mutant killed; `pnpm run check`, `pnpm run smoke` and
`pnpm run test:postgres` green; threat model current.

---

## 6. Functional Requirements

v1 FR-1..FR-45 and v2 FR-46..FR-76 remain, except as superseded in §0.

- FR-77: The owner can create, list and delete (when empty) secret pools; create secrets in exactly one pool with a value, placement, host allowlist, approval policy, rate limit and grace window; change every binding field; rotate, roll back within the grace window and revoke; no route, command or UI returns a value.
- FR-78: The registry contains `http.request` (provider `http`, custody `secrets`, irreversible, non-idempotent, no undo) in addition to v2 FR-56's operations.
- FR-79: A credential holds only `google`-custody grants (with a connection) or only `secrets`-custody grants (without one); mixing is refused at issuance and checked again at proposal.
- FR-80: An `http.request` grant must carry required constraints on `pool` and `secret`; closed world then forces constraints on `method`, `host` and `path`.
- FR-81: Placement is fixed by the owner per secret (`header`, `query`, `basic`, `json_body`, `cookie`); agent input that names or collides with the placement target, or sets a header outside the closed agent-header allowlist and the secret's `extraRequestHeaders`, is refused.
- FR-82: The agent's host and port must match one of the secret's host rules at proposal and at execution; the bridge builds and re-parses the URL and sends only a path equal to the constrained input path.
- FR-83: The egress adapter resolves once, refuses unless every answer is public, connects to the validated address with TLS verification against the bundled CA list (`rejectUnauthorized: true` whatever the environment says), sets `Accept-Encoding` itself, omits bodies in other encodings or charsets, ignores proxy settings, never follows redirects (same-origin 3xx returned, cross-origin 3xx `egress_refused`) and never retries.
- FR-84: Responses, kept headers, returned redirect targets, error messages and the stored request are scrubbed of the current and undestroyed previous values in the encodings of §3.33 before leaving the egress adapter.
- FR-85: Approval policy is per secret, default `batch`; an item approved before a rotation uses the version current at approval while it is undestroyed (§3.30); `auto` execution requires an `auto` credential issued with `allowHighRiskAuto` and policy `auto` at proposal, submit and execution.
- FR-86: Per-secret call buckets and the credential's outbound buckets bound every agent call.
- FR-87: The ledger stores the agent input, the redacted request and the scrubbed response; the audit stores secret id and version, never a value; every outbound attempt, including one refused before connecting, is one `http.call` event, which records the approval policy and execution mode.
- FR-88: Agents can list the secrets their credential may use (pool, name, placement, hosts, policy) and nothing more.
- FR-89: `ztab call` proposes and submits a one-item project or proposes into a given project, with `--json` and taxonomy exit codes.
- FR-90: Secret values are encrypted with the existing `EncryptorPort` envelope, bound to their row id and version inside the plaintext, included in key rotation, and destroyed when superseded beyond the grace window or revoked.

---

## 7. Security Requirements

v1 SR-1..SR-20 and SR-22, and v2 SR-23..SR-35 remain.

- SR-36: **Secret values never leave the bridge**, to agents or to the owner: no response schema has a value field (schema test), the egress adapter returns only scrubbed data, and G13's planted-secret test covers every surface.
- SR-37: **Egress is closed-world.** Exact host rules, `https` unless the owner opts in per rule, TLS verified with `rejectUnauthorized: true` and the bundled CA list regardless of `NODE_TLS_REJECT_UNAUTHORIZED` and `NODE_EXTRA_CA_CERTS`, every resolved address public (IPv6 only from `2000::/3`), one resolution per call, no redirects followed, no proxies, agent headers from a closed allowlist, no configuration that relaxes the address policy.
- SR-38: **Use is not read.** The agent never chooses placement; collisions and headers outside the allowlist are refused; reflection is scrubbed; the residuals that a host may transform or slice the value, or mint a new credential, are stated, and only trusted hosts and narrow paths belong in a grant.
- SR-39: **Values never reach logs or argv.** CLI values come from stdin or a `0600` file; request bodies of create and rotate are never logged; a planted-value test covers the server log, CLI output and error envelopes.
- SR-40: **Irreversible calls default to owner approval**; the only path to unattended execution is the two-key rule of FR-85, re-checked at execution, and doctor warns about every secret that uses it.
- SR-41: **Custody is separated.** A credential reaches either a Google connection or secret pools, never both, in MVP.
- SR-42: **Restores can resurrect values.** Restore warns on every restore, forced or not (on top of the v2 SR-33 anchor check), and the runbooks make revocation at the provider the real revocation.
- SR-43: **Third-party responses are untrusted** in every surface, like Gmail and Drive content (v2 SR-31).

---

## 8. Technical considerations

**Migrations** (starting at `drizzle/0017_…`): secret tables and `secret.*` / `http.call`
audit actions with `subject.secretId` (US-063); nullable `connection_id` on credentials and
projects (US-064). Every enum addition is additive; no migration rewrites audit rows.

**MUST-ATOMIC additions** (v1 §8.2 rule):

| Port method | Covers |
|---|---|
| `SecretRepository.create(pool?, secret, version, auditEvent)` | secret row + version 1 + `secret.created` |
| `SecretRepository.rotate(secretId, newVersion, auditEvent)` | insert version, move `currentVersion`, supersede (and destroy when grace is 0) the previous one + audit |
| `SecretRepository.rollback(secretId, auditEvent)` | grace check + new version from the previous cipher + supersede + audit |
| `SecretRepository.updateConfig(secretId, patch, auditEvent)` | binding change + `configVersion` bump + audit |
| `SecretRepository.revoke(secretId, auditEvent)` | `revokedAt` + destroy every version + audit |
| `SecretRepository.destroyExpiredVersions(nowIso, auditEvents)` | null expired ciphers + one event per version |

**Testing.** The fake egress backs every e2e and smoke test; the real adapter is tested only
against a local TLS stub through injected resolver and policy. Property tests cover the
request builder (US-068) and the scrubber (US-067). Live behaviour of the first secrets is
verified only through the owner actions of §10.

**Layering.** `core/domain/secret.ts` and `core/domain/operations/http/` are pure;
`adapters/http/` holds the egress client, address policy, scrubber, probe adapter and handlers; only
`adapters/http/egress-client.ts` opens sockets; `apps/cli` and `apps/web` import only
`core/client` and `core/contract`.

---

## 9. Success Metrics

| # | Metric | Target | How measured |
|---|---|---|---|
| M20 | Planted secret values found on any surface | 0 | G13 test, smoke grep |
| M21 | Outbound connections outside the allowlist or to blocked addresses | 0 | G14 property test, fake call log |
| M22 | Outbound attempts (`EgressPort.send`) without an `http.call` event | 0 | G13 count test |
| M23 | Executed calls without approval outside the two-key rule | 0 | G16 ledger invariant in smoke |
| M24 | Phase 10 mutation probes killed | 100% | `docs/audits/secret-pools-audit.md` |
| M25 | Shared files touched outside the provider folders that are not an E row of §3.45 | 0 | US-072 story log |

---

## 10. Owner actions

| # | Action | Command / place | Record in |
|---|---|---|---|
| OA-12 | Review the answers of §12, given on the owner's behalf on 2026-11-13, and reverse any of them | answer in chat | this document, §12 |
| OA-13 | Mint each token at its provider with the narrowest scope (GitHub: fine-grained, selected repositories, minimal permissions) | provider settings | `docs/threat-model.md` secret pools section, token scope per secret, no values |
| OA-14 | Store each value from a password manager through stdin | `… \| ztab secret create <pool>/<name> --value-file - …` | — |
| OA-15 | Probe each secret and record the result | `ztab secret probe <pool>/<name> --path …` | §3.40 notes |
| OA-16 | Change a grace window or an approval policy per secret when wanted; the defaults are grace 0 and `batch` (§12 answers 19 and 20) | `ztab secret set … --grace … --approval …` | — |
| OA-17 | Review the Phase 10 report's pending items and sign or reject them | `docs/audits/secret-pools-audit.md` | that file |

---

## 11. Prior art

**the-17/agentsecrets** (`github.com/the-17/agentsecrets`), as noted by the owner (not
re-fetched for this draft): a local proxy that keeps secrets in the OS keychain and injects
them into an agent's outbound requests. Two of its choices are rejected here. Its placement
is agent-chosen (the agent writes a placeholder where the value should go), so the agent can
put the value into a URL path, a body field of an endpoint that stores and returns content, or
a header of a request to an endpoint that echoes it, and turn use into read; v3 fixes
placement per secret and refuses collisions (§3.31). Its environment-variable mode places
the value in the agent's process environment, which ends the use-without-read guarantee
entirely; v3 has no such mode. Its custody is a per-machine keychain; this draft infers,
beyond what the owner noted, that such a keychain is readable by processes of the same uid,
typically the uid the agent runs under. v3 keeps central custody in the bridge's encrypted
store, behind the same owner credential, ledger and audit as Google tokens.
Borrowed: the catalog of injection modes (bearer and custom headers, basic auth, query
parameter, body field, cookie), response redaction of the value and its encodings, and SSRF
blocking of private and metadata ranges. Whether it also handles DNS rebinding, redirects or
scrubbing of error paths was not verified; v3 specifies all three.

---

## 12. Open questions and their answers

On 2026-11-13 the owner delegated these answers to the agent running the project ("decide for
me, I review afterwards"). Every answer below was therefore chosen by the agent, not stated by
the owner, and stays open to the owner's review (OA-12). The rule applied: where the draft
already proposed a default, the answer keeps the default that grants the agent less; where a
question asked about a later phase, the answer is "not now" and nothing is built for it. Each
answer names what a reversal costs.

18. **First secrets.** Are the three worked examples of §3.40 the right first set (Todoist
    token, GitHub fine-grained token, one generic API key), with the proposed pools
    `personal-apis` and `dev`, hosts, placements and credentials? Which provider is Example 3?

    **Answer.** The first set is two secrets: `personal-apis/todoist` and `dev/github-agent`,
    exactly as in Examples 1 and 2, with the Todoist path narrowed to `/api/v1/.+`. Example 3
    stays a placeholder that documents the custom-header placement and the `auto` path; no
    third provider is chosen. The GitHub repository is named by the owner when the credential
    is issued. *Reversal:* free. Pools, names, hosts and paths are data the owner types at
    `ztab secret create` and `ztab cred create`; only fixtures and documentation use them.

19. **Grace window.** Default 0 (previous value destroyed at rotation). Is the proposed
    meaning of "usable" right (§3.30): items approved before the rotation run with the
    version current at approval until `usableUntil`, new items, probes and retries use the
    current version, and rollback is an addition? Calls never fall back to another version
    on a 401; should the bridge retry `GET`/`HEAD` with the previous version during the
    window instead?

    **Answer.** Default 0, the meaning of "usable" as drafted in §3.30, rollback included, and
    no retry with another version on a 401 for any method. *Reversal:* the default is one
    constant; a retry on 401 is new behaviour in the executor and its tests.

20. **Auto-approval defaults.** Every secret starts `batch`. Should any of the first secrets
    start `auto` (paired with an `auto`, `GET`-only credential), or should `auto` wait until
    each secret has a week of reviewed calls in the ledger?

    **Answer.** Every secret starts `batch` and none of the first set starts `auto`. Switching
    a secret to `auto` is an owner action per secret (OA-16) with no built-in waiting period.
    *Reversal:* free, `ztab secret set <pool>/<name> --approval auto`.

21. **One credential for Google and secret pools.** MVP refuses mixing (§3.29). Should a later
    phase allow one agent credential to hold Drive/Gmail grants and secret-pool grants, at
    the cost of mixed approval batches and a wider blast radius per leaked agent token?

    **Answer.** No. Mixing stays refused with `mixed_custody` and no later phase is planned
    for it. *Reversal:* a new feature (project and batch model, review UI).

22. **Private-network targets.** Should a later phase allow an owner-acknowledged host rule
    to a private address (a home server), and under which extra controls?

    **Answer.** No. Private, loopback and link-local targets stay refused with no override
    and no environment key. *Reversal:* a new feature with its own threat-model section.

23. **Response header allowlist.** Is the fixed list of §3.33 enough, or should each secret
    allow extra response headers (some APIs put pagination or cursors in custom headers)?

    **Answer.** The fixed list is enough for the first set: it carries `link`, which GitHub
    uses for pagination, and Todoist returns its cursor in the body. No per-secret
    extensions. *Reversal:* a small addition (one column, one validation rule, scrubbing
    already covers header values).

24. **Minimum value length.** 16 bytes. Do any of the intended secrets fall below it?

    **Answer.** 16 bytes stays. Both secrets of the first set are far longer. *Reversal:* one
    constant, at the price of weaker scrubbing for short values.

25. **Step-up for allowlist widening.** Adding a host to a secret lets an owner-equivalent
    attacker receive the value. Should adding a host, switching to `http`, or switching a
    policy to `auto` require the step-up factor discussed in v2 Open Question 17?

    **Answer.** Not in this phase. v2 Open Question 17 is itself unanswered, and a step-up
    factor only for secrets would be a second, partial mechanism. Every such change is
    audited (§3.36) and §3.28 residual 7 records the gap. *Reversal:* a new feature, decided
    together with v2 Open Question 17.

26. **Two-key rule for `auto`.** The *Brief* makes approval policy a per-secret decision.
    This draft also requires the credential to be issued `auto` with `allowHighRiskAuto`
    (§3.35, X2), so neither decision alone enables unattended calls. Keep both keys, or let
    the secret's policy alone decide for `approval` credentials too?

    **Answer.** Both keys stay. *Reversal:* a change to the authorisation table of §3.35 and
    to exception X2, and it would make a project hold items of both modes.

27. **Shared per-secret buckets.** The per-secret buckets are shared by every credential
    using the secret (§3.35), which protects the third-party quota but lets one agent starve
    the others. Keep them shared, make them per credential and secret, or both?

    **Answer.** Shared, as drafted. The credential's own outbound buckets already bound what
    one agent can spend. *Reversal:* a change of the bucket key and its tests.

**Design choices of the draft, accepted with the same delegation.** The draft made ten choices
the *Brief* did not fix. All ten stand as written:

| # | Choice | Where |
|---|---|---|
| D1 | No new constraint kind; `ConstrainableArg` gains `mustConstrain` | §3.34, E12 |
| D2 | One credential never mixes `google` and `secrets` custody | §3.29 |
| D3 | Descriptors carry a `custody` field and `secrets` handlers get their own context | §3.29, E10 |
| D4 | `auto` needs the credential flag and the secret policy | §3.35, X2 |
| D5 | A secret binding changed between approval and execution fails the item with `stale_target` | §3.34 |
| D6 | The grace window serves rollback and already approved items only; default 0 | §3.30 |
| D7 | A stored value is never readable again, by the owner either | SR-36 |
| D8 | Redirects are never followed; a redirect to another origin fails the item with the new code `egress_refused` | §3.32, §3.42 |
| D9 | The URL is rebuilt and re-parsed, response headers pass a fixed allowlist, bodies are text only | §3.32, §3.33 |
| D10 | An owner probe route exists; values are at least 16 bytes | §3.38, §3.30 |
