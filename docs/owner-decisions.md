# Owner decisions

This list consolidates the decisions from `docs/audits/system-audit-2.md` §4 and
`docs/security-audit-2026-10-13.md`. S-1, S-2, S-3 and S-obs-1 appear in both
reports; each is listed once here with the newer security-audit evidence.
The owner accepted option A for every item on 2026-11-08. Implementation notes below
record completed work; items without an implementation note remain to be implemented.
The items are ordered by severity, then by impact.

| # | id(s) | severity | area | recommendation |
|---|---|---|---|---|
| 1 | S-3 | medium (raised from low) | Drive sharing | apply the shared rule under `wholeDrive` |
| 2 | S-1 | medium | owner lockout | count only verified owner requests |
| 3 | C-4 | medium | Drive containment | amend the spec to the whole-chain rule |
| 4 | S-2 | low | CSRF | compare scheme, host and port |
| 5 | NO-5 | low | owner token | token-only rotation |
| 6 | S-obs-1 | low | session cookie | `__Host-` only under https |
| 7 | NO-4 | low | database at rest | bind the mode onto the project; defer row MACs |
| 8 | C-9 | low | undo quotas | unmetered (still audited) owner undo |
| 9 | C-15 | low | owner auth audit | aggregate event per window |
| 10 | NI-2 | low | Drive untrash | amend the spec to preview and execution |
| 11 | NO-6 | info | containment errors | keep the reasons, record a residual |

## 1. S-3 (medium, raised from low): `wholeDrive` waiver bypasses the SR-30 shared rule

**Problem.** A Drive credential can be issued with the `wholeDrive` waiver instead of a
`within` folder constraint. Under that waiver there is no containment chain, so the check
that refuses writes into shared folders (SR-30) never runs. Both security auditors
reproduced it: an `auto` `wholeDrive` credential copied a Doc into a shared folder with no
approval (copy is low risk, so `allowHighRiskAuto` was not needed), and moved a private
original into a shared folder. Sharing a file is a disclosure that undo cannot take back.
Until this is decided, SR-18 holds: no `auto` Drive credential may be pointed at the real
Drive.

**Options.**
- A. Under the waiver, still resolve the destination parent chain (copy, create, move) and
  the target chain (update), and apply the SR-30 shared rule unless the grant sets an
  explicit, audited `allowShared`. Add the issuance warning "wholeDrive auto: shared
  destinations are refused unless allowShared". Test in `e2e/drive-writes.test.ts`.
- B. Require an explicit, audited `allowShared` acknowledgement whenever `wholeDrive` is
  used, without resolving chains.
- C. Accept the bypass as a property of the waiver and document it as a residual.

**Recommendation.** A. It keeps SR-30 true for every credential, fails closed on shared
destinations, and still leaves an audited way to allow them on purpose. B only records
consent, and C leaves an irreversible disclosure path open to unattended agents.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `3f0902d`.

## 2. S-1 (medium): forged owner-shaped requests drain the owner global bucket

**Problem.** The global rate limiter decides which bucket a request belongs to before it
checks any credential. Any request that carries some `ztab_session=` cookie value or a
well-formed `ztabo_` bearer counts against the owner's global budget, even on
unauthenticated routes such as `/api/health/live`. Both security auditors reproduced it:
after about 120 to 130 forged requests, a valid owner token and a valid owner session both
get `rate_limited`, and no `owner.auth_failed` event is written. So any process on the
host, including an agent, can lock the owner out of approvals. This is wider than system
audit 2 first recorded. PRD v2 §3.25 and threat model §7 currently accept it.

**Options.**
- A. Run the cheap owner verification (the sha-256 token lookup or the session-hash lookup)
  before choosing the bucket. Only a verified owner counts in
  `global_owner_requests_per_minute`; unverified owner-shaped requests go to the general
  bucket, or to `failed_auth_owner_peer` once they reach auth. Amend §3.25 and threat model
  §7. Test: 200 forged-cookie `GET /api/health/live` and 200 forged `ztabo_` requests, then a
  valid owner approve and a valid session `whoami` both succeed.
- B. Keep the current behaviour and the accepted residual.

**Recommendation.** A. The check is one hash lookup, the same kind of work the request
would do anyway, and it removes a lockout that SR-25a was meant to rule out.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `932dae5`.

## 3. C-4 (medium): shared hop computed above the matched root

**Problem.** When a Drive write is checked against a `within` root, the resolver reports a
shared folder anywhere in the ancestor chain, including above the matched root
(`adapters/google/operations/drive/containment.ts:95-102`). PRD v2 §3.19 only looks at the
stretch between the item and the matched root. As a result, `auto` writes under a private
root whose parent is shared are refused (`shared_destination`), and issuance gives no
`shared_root` warning for such a root. The code is stricter than the spec and fails
closed. Drive sharing is inherited from ancestors, so the stricter reading matches how
Drive actually behaves.

**Options.**
- A. Amend §3.19 to the whole-chain rule, add an issuance warning when any ancestor of a
  root is shared, and keep the T-2 test rule-agnostic (it already is).
- B. Change the code to the spec: only consider the stretch below the matched root.

**Recommendation.** A. Inherited sharing means a file under a shared ancestor is already
visible to the people it is shared with, so refusing it is the safer and more accurate rule.
B would allow unattended writes into folders that are effectively shared.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `3f0902d`.

## 4. S-2 (low): same-origin check ignores scheme and port

**Problem.** For cookie-authenticated changes, `sameOriginAllowed` compares only the host
name in the `Origin` header. When the browser sends no `Sec-Fetch-Site`, an `Origin` of
`http://127.0.0.1:<another port>`, `https://127.0.0.1` or `http://localhost:1` passes. An
auditor got a 200 on `POST /api/audit/verify` that way. Modern browsers send
`Sec-Fetch-Site` and are still stopped, so the gap matters for older clients and for other
local services that run in the owner's browser on another port.

**Options.**
- A. Compare scheme, host and port against the server's own origins
  (`http://<allowed host>:<ZTAB_PORT>`, with the SEC-12 host normalisation) and
  `ZTAB_PUBLIC_ORIGIN`. Test: a cookie POST with `Origin: http://127.0.0.1:<ZTAB_PORT+1>` and
  no `Sec-Fetch-Site` gets 403; the same-port origin gets 2xx.
- B. Keep the host-only comparison and rely on `Sec-Fetch-Site`.

**Recommendation.** A. It is a small, exact check that matches what "same origin" means and
does not depend on the browser sending fetch metadata.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `932dae5`.

## 5. NO-5 (low): a browser cookie session can rotate and read the owner token

**Problem.** `POST /api/owner/token/rotate` accepts a web cookie session. It returns the new
permanent owner token in the response and revokes the old token and every session. So
anyone who takes over a web session (XSS, or a stolen cookie within its 12-hour lifetime)
can turn it into a permanent owner token and lock the owner out until `owner:reset` is run.
PRD v2 §3.16 lets any owner principal rotate.

**Options.**
- A. Allow rotation only for owner principals that authenticated with the token
  (`via: token`), and return `forbidden` to cookie sessions. Amend the §3.16 route-table
  row. Test: cookie-session rotate is forbidden; token rotate still works.
- B. Keep rotation open to cookie sessions.

**Recommendation.** A. The only client today is `ztab owner rotate`, and the web UI has no
rotate action, so nothing the owner uses changes, while a short-lived session can no longer
become permanent control.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `932dae5`.

## 6. S-obs-1 (low): plain `ztab_session` accepted under an https public origin

**Problem.** When `ZTAB_PUBLIC_ORIGIN` is https, the server sets the stronger
`__Host-ztab_session` cookie but still accepts a plain `ztab_session` cookie next to it. Another
service on the same host can plant a plain cookie. SEC-6 already removed the forced-logout
effect of that, but the plain name stays weaker than `__Host-`. Using it still requires a
valid session id.

**Options.**
- A. Under an https public origin, honour only `__Host-ztab_session`; ignore and clear a plain
  `ztab_session`. Test: under https, a valid session presented as a plain `ztab_session` is
  not accepted.
- B. Keep accepting both names.

**Recommendation.** A. It is the point of the `__Host-` prefix, and it costs nothing for a
browser that received its cookie from this server.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `932dae5`.

## 7. NO-4 (low): authority rows have no integrity protection at rest

**Problem.** Owner token hashes, owner sessions and credential rows (`execution_mode`,
`allow_high_risk_auto`, grants, `secret_hash`) are stored without any authentication tag,
and the executor reads the execution mode from the live credential row. Anyone who can write
the live database, even without the master key, can mint an owner token or switch a
credential to `auto`, including for projects that were already submitted. Under SR-23 such
a writer is already owner-equivalent, and SEC-1 has closed the backup path to the same
result.

**Options.**
- A. Bind `executionMode` and `allowHighRiskAuto` onto the project at submit, and refuse
  execution when the live credential disagrees. Defer per-row HMAC tags. Amend threat model
  §5 to say that write access to the live database, or to Postgres as the database role, is
  owner-equivalent.
- B. A plus per-row HMAC tags under an HKDF key now (every row needs re-tagging on key
  rotation).
- C. Only document the residual in threat model §5.

**Recommendation.** A. It stops a database edit from changing what an already submitted
project may do, at low cost, and states the trust boundary honestly. B adds rotation
complexity for an attacker who is already owner-equivalent.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `6a1d700`.

## 8. C-9 (low): owner undo metered against the agent's Google-call buckets

**Problem.** When the owner undoes an operation, the Google calls count against the agent
credential's `googleCallsPerMinute` and `googleCallsPerDay` limits, and the undo can be
refused because the agent used up its budget (`core/server/usecases/undo.ts:201`). This is
deliberate and tested, but it conflicts with §3.19 (owner contexts are unmetered) and
SR-25a (the owner must not be locked out by an agent).

**Options.**
- A. Use `unmeteredQuota` (still audited) for owner undo, update the "undo outbound guards"
  test in `undo.test.ts`, and amend the spec text.
- B. Keep metering undo against the agent and amend §3.19 and SR-25a instead.

**Recommendation.** A. Undo is the owner's recovery tool; an agent that has burned its quota
is exactly the case where the owner most needs it to work.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `6a1d700`.

## 9. C-15 (low): over-limit owner auth failures are not audited

**Problem.** Once the owner failed-auth bucket is full, further failures return
`rate_limited` without an `owner.auth_failed` event, so a flood of bad attempts is not
fully visible in the ledger. Separately, an expired session cookie is not cleared while the
bucket is full.

**Options.**
- A. Amend §3.16 to "audited up to the bucket limit, then one aggregate event per window".
- B. Keep auditing every failure (needs protection against ledger flooding).
- C. Audit an aggregate counter only.

Independently of the choice: return `session_expired` and clear the cookie for a
definitely-expired session even when the bucket is full; that is safe now.

**Recommendation.** A, plus the expired-cookie change. It keeps the attack visible without
letting an attacker grow the ledger without bound.

Decision: A (owner accepted the recommendation, 2026-11-08). Includes the independent expired-cookie change.
Implemented in `932dae5`.

## 10. NI-2 (low): implicitly trashed item refused for untrash only at preview and execution

**Problem.** §3.20 requires refusing an untrash of an item that was trashed only because its
parent was trashed, and it requires that at proposal time too. The proposal path runs no
provider handler, so today the refusal happens at preview and at execution. The item never
executes either way; the agent just learns later. Adding a proposal-time check needs a new
provider-neutral hook in the approval subsystem, which §3.27 limits.

**Options.**
- A. Amend §3.20 to "refused at preview and execution".
- B. Add a §3.27 exception for a `validateTarget` hook run at proposal (metered against the
  agent, audited).

**Recommendation.** A. The safety property already holds; B adds an extension point and
provider calls at proposal for an earlier error message only.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `3f0902d`.

## 11. NO-6 (info): containment refusal reasons tell the agent things

**Problem.** When an agent supplies a Drive id that fails containment, the
`constraint_violation` reason distinguishes four cases: unresolved, outside containment,
shared drive or multiple parents, and shared. An agent that holds ids it saw in readable
mail can learn facts about files outside its grant. PRD v2 §3.19 specifies these distinct
reasons.

**Options.**
- A. Keep the reasons and record the residual in threat model §9, next to "Drive search is
  not an oracle".
- B. Collapse every non-shared refusal to `outside_containment` for agents, and keep the
  detail in the audit payload and the owner views.

**Recommendation.** A. The agent must already hold a high-entropy Drive id, what it learns is
coarse, and the distinct reasons help an honest agent fix its request. Choose B if secrecy
matters more than agent ergonomics.

Decision: A (owner accepted the recommendation, 2026-11-08).
Implemented in `3f0902d`.
