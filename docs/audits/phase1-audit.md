# Phase 1 audit

Audited tree: branch `audit`, Phase 1 (core) as merged in `c59fd5f`, plus the fake-Gmail
end-to-end suite added in `bf95195`. Fixes landed in `ad263cc`.
Normative source: `tasks/prd-zero-trust-ai-bridge.md` (§3 architecture, §6 SR-1..SR-22,
US-003..US-016). Layer rules and gates: `CLAUDE.md`.

## 1. Scope and method

Three independent auditors read the whole Phase 1 surface against the PRD, each in its own
scratch copy of the worktree, and none of them edited the audited tree:

- **Correctness audit** — domain entities, the operation state machine and project-status
  derivation (§3.4), canonical hashing, closed-world constraints (§3.6), the operation
  registry and its boot invariants, project lifecycle, approval binding (§3.8/§3.9), the
  executor and the undo engine. Claims were checked by running targeted probes against the
  project's own modules rather than by reading alone.
- **Security audit** — SR-1..SR-22 line by line: secret handling, the loopback trust
  boundary, the owner/agent identity rule, rate limits, the kill switch, the audit chain
  and its anchor, retention, preview provenance, and the registry denylist. Environment
  parsing was probed against the project's own zod version (this is how the
  `z.coerce.boolean()` defect was proven rather than guessed).
- **Test-quality audit** — every `*.test.ts` file (39 files, 9,806 lines at the time of the
  snapshot) plus 62 isolated source mutations, each applied and reverted one at a time, with
  a clean baseline run before and after. Mutation results are summarised in §7.

Two build activities fed the same audit:

- **End-to-end harness.** A fake in-memory Gmail provider (`adapters/google/fake/gmail.ts`)
  with a call recorder and fault injection, the Phase 2 Gmail handlers it backs, and a
  vitest project `e2e` that boots the real Hono app in-process on PGlite and drives it both
  through the typed client and through a spawned CLI. The matrix is in §6.
- **Independent verification.** After the fixes were applied, both gates were re-run from a
  clean tree on exactly the committed content (§8).

Findings were triaged into accepted, rejected and deferred. Every accepted finding below was
re-verified in this tree after the fix commit: the fix is cited at `file:line`, and so is at
least one regression test that fails without it.

## 2. Consolidated findings

Severity uses the audit's own scale: **blocker** = the stated guarantee does not hold and the
feature is unusable or the control is bypassable; **major** = a real defect with a bounded or
conditional blast radius; **minor** = correctness or hardening debt.

| id | sev | area | status | one-line fix |
|---|---|---|---|---|
| COR-2 | blocker | project-status derivation (§3.4) | fixed | Derive over the non-rejected items once one has left the approval stage, and refuse an approve with no items awaiting approval |
| SEC-3 | blocker | rate limits (SR-15, FR-16) | fixed | Replace read-then-write with a single conditional upsert whose empty `RETURNING` means `rate_limited` |
| SEC-1 | major | boot config / owner surface (SR-2) | fixed | Parse the override as the literal `true`/`false`, warn at boot, report it on `/api/health`, and guard owner routes by socket peer |
| SEC-2 | major | browser confused deputy (SR-21) | fixed | Reject cross-site `Sec-Fetch-Site`/`Origin`, non-allowlisted `Host`, and non-JSON content types before any route |
| SEC-4 | major | batch and body bounds (SR-15, §8.5) | fixed | Enforce `ZTAB_MAX_BATCH_ITEMS` before persistence, mount `bodyLimit`, complete the §8.5 env keys |
| COR-8 | major | ledger atomicity (§8.2) | fixed | Append the audit event inside the same transaction as the ledger write for `finishExecution`, `startUndo` and `finishUndo` |
| COR-9 | major | batch proposals (FR-41, US-028) | fixed | Two-phase the batch: evaluate every item, then persist all or none, with per-item results in the envelope |
| COR-3 | major | undo status derivation (US-007) | fixed | Derive over write records only, refresh the project status after every undo, and stop short-circuiting on `executed` |
| SEC-9 | major | crash recovery (SR-12) | fixed | Add the `undoing → undo_failed` interrupted transition and sweep both status sets at boot |
| SEC-16 | major | per-project execution lock (US-016) | fixed | Back `withExecutionLock` with a session-scoped `pg_try_advisory_lock` on a pinned connection |
| SEC-8 | major | execution-time mode routing (§3.5, FR-15) | fixed | Share one `modeRouting` across propose/submit/execute and bind the registry version for auto items |
| SEC-11 | major | preview provenance (§3.8, FR-27, SR-7) | fixed | Add an `untrusted` preview block, emit it for every agent-derived string, and fence it in the CLI |
| COR-13 | minor | undo path guards (FR-16) | fixed | Give the undo path the outbound bucket, the connection status check and the scope check |
| COR-10 | minor | kill switch vs. retry (SR-12) | fixed | `retryOperation` returns `forbidden` while agent writes are disabled |
| COR-11 | minor | approval expiry (§3.4) | fixed | Return a discriminated expiry reason instead of comparing an error message |
| COR-14 | minor | project TTL boundary | fixed | One `isProjectExpiredAt` shared by the read, approve, executor and sweeper paths |
| COR-5 | minor | pattern constraints (§3.13) | fixed | Reject redundant `^`/`$` anchors at issuance and correct the PRD recipes |
| COR-6 | minor | constraint value typing (§3.13) | fixed | The CLI sends raw strings; the server types each value against the descriptor input schema |
| SEC-12 | minor | closed-world footgun (§3.6) | fixed | Warn once per constrainable path when a grant constrains nothing |
| SEC-14 | minor | registry denylist (SR-13) | fixed | Refuse the full-mailbox scope and permanent-delete operation ids at boot |
| COR-16 | minor | registry handler invariants | fixed | Require `execute`/`preview`/`resourceSelector` and refuse reversible + irreversible risk |
| COR-15 | minor | undo audit trail | fixed | Audit `operation.proposed` and `operation.executing` for the compensation record |
| SEC-7 | minor | audit anchor (SR-22) | fixed | Compare the stored anchor against the chain at boot and at `audit verify`, then append |
| COR-19 | minor | audit payload retention (§3.2) | fixed | Make the audit payload nullable and skip only the payload checks when it is null |
| SEC-19 | minor | input bounds | fixed | Cap `note` at 2000 characters in the contract and the domain |
| SEC-5 | minor | auth timing (SR-1) | fixed | Async scrypt and a dummy-hash pass so both failure branches cost one derivation |
| SEC-18 | minor | bearer in argv (SR-21) | fixed | Add `--token-file`, warn when `--token` is used |
| SEC-17 | minor | documentation (SR-21) | fixed | Write `docs/threat-model.md` and link it from the README |
| SEC-20 | minor | contract regression guard (SR-1) | fixed | Walk every output schema for token-shaped keys |
| TQ-1 | minor | test quality | fixed | Two-scope fixtures so `every` cannot degrade to `some` |
| TQ-2 | minor | test quality | fixed | Approve without `allowStale` and assert `stale_target` |
| TQ-3 | minor | outbound accounting | fixed | Skip the pre-capture bucket charge when the descriptor has no `captureState` |
| TQ-4 | minor | test quality | fixed | The `finishUndo` fake applies the supplied statuses verbatim |
| TQ-5 | minor | audit hash coverage | fixed | Mutate each covered cleartext column and pin the hash input |
| TQ-6 | minor | rollback coverage | fixed (merged into COR-8) | Inject a failure after the first write of each atomic method |
| TQ-7 | minor | authorization seam | fixed | `authorizeAgent` narrowing helper plus a structural test over every use case |
| TQ-8 | minor | rate-limit buckets | fixed | Assert two distinct bucket rows at the midnight window boundary |
| TQ-9 | minor | key length | fixed | Table-test 0/1/16/24/31/33/64-byte keys as rejected |
| TQ-10 | minor | tautological tests | fixed (partial) | Tautology removed; the suggested denied-actor case does not exist (see §2.2) |

### 2.1 Verification evidence

| id | fix | regression test |
|---|---|---|
| COR-2 | `core/domain/state-machine.ts:205-209`, `core/server/usecases/projects.ts:711`, `core/server/usecases/projects.ts:373-374` | `core/domain/state-machine.test.ts:292`, `:296`; `e2e/approval-flow.test.ts:259` (terminal status + approve replay → `conflict`) |
| SEC-3 | `adapters/db/rate-limit.ts:33`, `:48-58` | `adapters/db/rate-limit.test.ts:109`, `:131`; `e2e/limits-and-recovery.test.ts:42` (40 parallel → 5×200 / 35×429) |
| SEC-1 | `core/server/config.ts:16`, `apps/server/src/entry.node.ts:12`, `core/contract/routes.ts:88`, `core/server/usecases/health.ts:13`, `apps/server/src/app.ts:84` | `core/server/config.test.ts:52`; `apps/server/src/env.test.ts:36`; `apps/server/src/app.test.ts:1162` |
| SEC-2 | `apps/server/src/app.ts:133-157`, `:108-112`, `:189`, `core/client/http.ts` (`credentials` removed) | `apps/server/src/app.test.ts:1111`, `:1148` |
| SEC-4 | `core/server/config.ts:21`, `:24-25`, `:33-34`, `core/server/usecases/projects.ts:507-509`, `apps/server/src/app.ts:195`, `.env.example:13`, `:17-18`, `:22-23` | `apps/server/src/app.test.ts:1179`, `:1231`; `apps/server/src/env.test.ts:43` |
| COR-8 | `adapters/db/repositories.ts:249`, `:700-723`, `:759-778`, `:786-845` | `adapters/db/repositories.test.ts:1461`, `:1487`, `:1520`, `:1554`, `:1201` |
| COR-9 | `core/server/usecases/projects.ts:501-567` | `core/server/usecases/projects.test.ts:1573`, `:1604` |
| COR-3 | `core/domain/state-machine.ts:205-207`, `core/server/usecases/undo.ts:153-156`, `:311`, `core/server/usecases/projects.ts:88-93` | `core/server/usecases/undo.test.ts:701`, `:711`; `e2e/approval-flow.test.ts:204` (`undone`), `:238` (`partially_undone`) |
| SEC-9 | `core/domain/state-machine.ts:114`, `core/server/usecases/executor.ts:475-495` | `core/server/usecases/executor.test.ts:899` |
| SEC-16 | `adapters/db/client.ts:108-110`, `:132-134`, `adapters/db/repositories.ts:356` | `adapters/db/repositories.test.ts:1593` |
| SEC-8 | `core/server/usecases/projects.ts:381`, `:192`, `:589`, `core/server/usecases/executor.ts:169-175` | `core/server/usecases/executor.test.ts:783`, `:793`, `:825`, `:835`; `core/server/usecases/projects.test.ts:1626` |
| SEC-11 | `core/domain/operation.ts:67`, `:78`, `:88`, `adapters/google/operations/gmail/messages-modify.ts:70-71`, `.../thread-and-create.ts:158-160`, `apps/cli/src/cli.ts:160-183`, `:210` | `adapters/google/operations/gmail/handlers.test.ts:141-173` (canary); `apps/cli/src/cli.test.ts:482` |
| COR-13 | `core/server/usecases/undo.ts:50`, `:57`, `:148`, `:182-187`, `:265` | `core/server/usecases/undo.test.ts:601`, `:610`, `:622`, `:634`, `:646` |
| COR-10 | `core/server/usecases/executor.ts:452` | `core/server/usecases/executor.test.ts:875`, `:886` |
| COR-11 | `core/server/usecases/executor.ts:205-222`, `:286` | `core/server/usecases/executor.test.ts:847`, `:863` |
| COR-14 | `core/domain/project.ts:44`, `adapters/db/repositories.ts:512` | `core/domain/entities.test.ts:401`; `adapters/db/repositories.test.ts:540` |
| COR-5 | `core/domain/constraints.ts:146-162`, PRD lines 440 and 902 | `core/domain/constraints.test.ts:638`, `:656` |
| COR-6 | `apps/cli/src/cli.ts:49-79` (no scalar guessing), `core/server/usecases/credentials.ts:127` | `core/server/usecases/credentials.test.ts:455`, `:473`, `:482`, `:488`; `apps/cli/src/cli.test.ts:798` |
| SEC-12 | `core/domain/constraints.ts:188-190` | `core/server/usecases/credentials.test.ts:520` |
| SEC-14 | `core/server/registry.ts:31-32`, `:101-105` | `core/server/registry.test.ts:159`, `:166` |
| COR-16 | `core/server/registry.ts:54`, `:68-69` | `core/server/registry.test.ts:172`, `:179` |
| COR-15 | `core/server/usecases/undo.ts` (`startUndo` audit set) | `core/server/usecases/undo.test.ts:686` |
| SEC-7 | `apps/server/src/anchor.ts:23-36`, `apps/cli/src/cli.ts:133-147` | `apps/server/src/anchor.test.ts:79`, `:89`, `:116`; `apps/cli/src/cli.test.ts:643`, `:664` |
| COR-19 | `core/domain/audit.ts:65`, `adapters/db/schema.ts:209`, `drizzle/0005_audit_findings.sql` | `adapters/db/repositories.test.ts:1620` |
| SEC-19 | `core/contract/routes.ts:178`, `core/domain/project.ts:28` | `core/contract/routes.test.ts:128` |
| SEC-5 | `adapters/crypto/secret-hasher.ts:31-40`, `apps/server/src/app.ts:80-90`, `:164` | `apps/server/src/app.test.ts:1083` |
| SEC-18 | `apps/cli/src/cli.ts:224`, `:234`, `:237` | `apps/cli/src/cli.test.ts:194`, `:228` |
| SEC-17 | `docs/threat-model.md`, `README.md:42` | n/a (documentation) |
| SEC-20 | `core/contract/routes.test.ts:73-123` (guard is itself the test) | `core/contract/routes.test.ts:114` |
| TQ-1 | fixtures at `core/server/usecases/projects.test.ts:92`, `core/server/usecases/executor.test.ts:922`, `core/server/usecases/read.test.ts:293` | `core/server/usecases/projects.test.ts:1556`, `:1567`; `core/server/usecases/executor.test.ts:941`, `:952`; `core/server/usecases/read.test.ts:310`, `:317` |
| TQ-2 | n/a (test-only) | `e2e/approval-flow.test.ts:293` (omitted `allowStale` → `stale_target`; explicit `true` → `executed`) |
| TQ-3 | `core/server/usecases/executor.ts:290` | `core/server/usecases/executor.test.ts:760`, `:771` |
| TQ-4 | `core/server/usecases/undo.test.ts:277-297` (fake applies the supplied statuses) | `core/server/usecases/undo.test.ts:660` |
| TQ-5 | n/a (test-only) | `adapters/db/repositories.test.ts:1643`, `:1672`, `:1694` (pinned hash input) |
| TQ-6 | see COR-8 | `adapters/db/repositories.test.ts:1487`, `:1554`, `:1722` |
| TQ-7 | `core/server/authorize.ts:21`, `core/server/usecases/projects.ts:464`, `:501`, `:577`, `core/server/usecases/read.ts:73` | `core/server/authorize.test.ts:45`, `:68` (structural: every context-taking use case opens with an authorization call) |
| TQ-8 | n/a (test-only) | `adapters/db/rate-limit.test.ts:83` |
| TQ-9 | n/a (test-only) | `adapters/crypto/encryptor.test.ts:37`, `:41` |
| TQ-10 | `core/domain/actor.test.ts` (self-comparing case removed) | `core/domain/actor.test.ts:6`, `:10` |

PRD amendments that accompany code fixes are in `tasks/prd-zero-trust-ai-bridge.md`: §3.4
precedence over non-rejected write items and the undo-record clarification (COR-2, COR-3,
COR-15), the `undoing → interrupted → undo_failed` row (SEC-9), §3.5 steps 0-8 including the
high-risk auto arm (SEC-8), and the pattern-anchor recipes in §3.6/§3.13 (COR-5).

### 2.2 Scope decisions

**SEC-12 — closed by `🧹 Docs and contract consistency`.** Credential warnings
carry machine-readable reasons through HTTP and the `credential.issued` audit payload.
Two scope decisions remain:

1. **TQ-10 — the suggested denied-actor registry case has no reachable shape.** All three
   actor kinds hold `registry:read` and the actor union is closed, so there is no denied
   actor to assert. Only the actionable half (deleting the self-comparing assertion) was
   applied; `core/server/ports.test.ts` was left as the compile-surface contract it is.
2. **node-postgres advisory-lock session.** The node-postgres session path is covered by
   `pnpm run test:postgres` (live Postgres lane); `pnpm run check` alone exercises only
   the PGlite factory.

One item deserves a note for planning rather than action: **SEC-1's per-request loopback
guard was scheduled for US-027 (Phase 3) but already landed here** as a `peerAddress` port on
`AppDeps` with the middleware at `apps/server/src/app.ts:84`. It is tested; US-027 is
therefore partly pre-empted and its owner should treat the middleware as existing.

## 3. Rejected findings

| id | reason |
|---|---|
| COR-1 | Already fixed at `bf95195`: `approvalIdFor` was split into `boundApproval` (binding validation before capture) and `anchorHolds` (staleness after capture); the regression test `core/server/usecases/executor.test.ts:388` plus the approval-flow e2e cover it. Nothing left to do. |
| COR-20 | Informational by its own statement and partly stale: `POST /api/read`, `executeRead`, `ztab read`, 11 Gmail descriptors and the CLI's `project approve\|undo\|preview`, `op undo\|retry`, `--allow-stale` all exist. The genuinely missing pieces (connections/OAuth, audit list, retention, web UI) are tracked by their own stories. |
| SEC-6 | Factually stale and over-scoped: `read.served` is emitted for every `POST /api/read` (`core/server/usecases/read.ts`), which is the read path SR-6 names. The PRD's closed `AuditAction` union has no action for ledger views and nowhere asks for one. Auditing ledger reads is reasonable hardening, but it belongs in the US-033 audit scope, not here. |

## 4. Deferred findings

| id | target | why deferred |
|---|---|---|
| SEC-10 — raw `String(cause)` in provider errors and verbatim stderr JSON | US-018 (Phase 2) + US-031 (Phase 4) | The redaction layer and the planted-secret log test are explicitly US-031; the Google error mapping that stops stringifying raw causes is US-018. Until a real Google client exists no token can reach these sinks. US-018 must map fetch/Google errors to the taxonomy instead of `String(cause)`. |
| SEC-13 — no retention sweep, `decryptJson` ignores `kid`, `preStatePurgedAt` has no writer | US-032 (Phase 4) | Both halves are US-032. COR-19 (nullable audit payload) was accepted now precisely so the sweep will not need a second migration. |
| COR-17 — write previews render agent input without a Google re-fetch | US-025 (Phase 2) | The re-fetch is exactly US-025. The part that could not wait — marking agent-derived preview text as untrusted — was accepted as SEC-11. US-025 acceptance should include "every write preview issues ≥1 `google.call` with `callKind: preview`". |
| SEC-4 (body/global sub-part) — credential-independent request rate limit and failed-auth throttle | US-031 (Phase 4) | The batch bound and the one-line `bodyLimit` mount were taken now because they are cheap and close the measured 13 s single-request hole; the global limiter is US-031. |

## 5. Deferred-vs-accepted boundary

Two findings were split rather than deferred wholesale, and the split is worth recording:
SEC-1 (config parsing, boot warning, health flag accepted now; per-request peer guard
scheduled for US-027 but landed early) and SEC-4 (per-batch bound and body cap now, global
limiter later). SEC-11 is the accepted half of COR-17.

## 6. End-to-end scenario matrix

All scenarios run against the fake Gmail provider (`ZTAB_GMAIL_ADAPTER=fake`) with the real
Hono app in-process on PGlite, driven through the typed client and a spawned CLI.

| # | scenario | test file | result |
|---|---|---|---|
| a | credential issuance, read served immediately (CLI), in-constraint proposals, one denied, submit | `e2e/approval-flow.test.ts:52` | pass |
| a' | closed-world denial of an unconstrained present argument | `e2e/approval-flow.test.ts:112` | pass |
| b | preview stores a `PreviewBlock` and `boundPreStateHash`; wrong hash → `approval_invalid`; no preview → fails closed | `e2e/approval-flow.test.ts:135` | pass |
| c | execution: pre-state per message, mailbox changed exactly as proposed, `google.call` events equal the fake's call count, project `executed` | `e2e/approval-flow.test.ts:174` | pass |
| d1 | project undo via CLI: labels restored by set, project reaches `undone`, second undo skips everything with reasons | `e2e/approval-flow.test.ts:204` | pass |
| d2 | single-item undo reports `partially_undone` | `e2e/approval-flow.test.ts:238` | pass |
| e1 | per-item reject: rejected item stays `rejected`, sibling executes, project reaches a terminal status, identical approve replay → `conflict` | `e2e/approval-flow.test.ts:259` | pass |
| e2 | mailbox mutated between preview and execute → `stale_target`; `allowStale` executes | `e2e/approval-flow.test.ts:293` | pass |
| f1 | auto credential granting a non-reversible operation → refused at issuance | `e2e/auto-mode.test.ts:55` | pass |
| f2 | auto mode executes reversible operations on submit with no approval recorded | `e2e/auto-mode.test.ts:68` | pass |
| f3 | kill switch `agent-writes` blocks agent writes (CLI exit 4) but owner undo works; `all` blocks undo | `e2e/auto-mode.test.ts:86` | pass |
| g1 | `requestsPerMinute` exceeded → HTTP 429 / CLI exit 24 / `rate_limited` | `e2e/limits-and-recovery.test.ts:17` | pass |
| g2 | 40 parallel requests under `requestsPerMinute: 5` → exactly 5×200 and 35×429 | `e2e/limits-and-recovery.test.ts:42` | pass |
| g3 | `googleCallsPerMinute` exceeded mid-batch → the offending items fail `rate_limited`, the batch continues, project `partially_failed` | `e2e/limits-and-recovery.test.ts:66` | pass |
| h | a row left `executing` is interrupted at boot (`operation.interrupted` audited); `ztab op retry` refuses a non-idempotent operation and succeeds with `--confirmed-outcome` | `e2e/limits-and-recovery.test.ts:117` | pass |
| i1 | revoking a credential invalidates the pending approval (item fails `credential_expired`, mailbox untouched) | `e2e/isolation-and-audit.test.ts:37` | pass |
| i2 | a foreign credential gets `not_found` on another agent's project (client and CLI) | `e2e/isolation-and-audit.test.ts:70` | pass |
| j | `audit verify` returns a head (client and CLI agree); a tampered row is detected and the app refuses to boot | `e2e/isolation-and-audit.test.ts:88` | pass |
| k1 | send is approval-only by construction (catalog `reversible: false`, auto issuance refused) | `e2e/send.test.ts:36` | pass |
| k2 | recipient-domain pattern enforced before anything reaches the provider | `e2e/send.test.ts:52` | pass |
| k3 | preview shows the full body, send happens once, the fake records it, undo → `not_reversible` | `e2e/send.test.ts:70` | pass |

21 e2e tests across 5 files, all passing.

Two deliberate deviations from the scenario brief: (1) an out-of-constraint proposal is
denied with `constraint_violation` (HTTP 403, exit 20), not plain `validation` — that is the
taxonomy §3.6 and §6 require; a separate case asserts `validation` for input that fails the
descriptor's own zod schema. (2) Scenario j mutates the tampered row through `createDb` after
stopping the app, because PGlite is single-process and a second connection to a live data
directory is impossible; detection is then asserted twice, through `verifyChain()` and
through `compose()` refusing to boot.

## 7. Mutation-survivor summary

The test-quality audit ran 62 isolated mutations across domain, use cases and adapters, each
reverted before the next, with a clean `pnpm test` baseline before and after (42 files / 347
tests at the snapshot). **45 were caught, 17 survived** their closest complete test suite.

| survivor group | mutation | finding |
|---|---|---|
| M29, M36 | scope intersection `.every` → `.some` at proposal and at execution | TQ-1 |
| M32 | every minted approval forced to `allowStale: true` | TQ-2 |
| M42 | first outbound-denial result ignored | TQ-3 |
| M48 | `failureOriginalStatus` forced to `undone` | TQ-4 |
| M53–M56 | `action`, `subject`, `callKind`, `payloadHash` each dropped from the audit hash input | TQ-5 |
| M57–M61 | `db.transaction` removed from `freezeAndSubmit`, `approveItems`, `startExecution`, `startUndo`, `finishUndo` | TQ-6 (merged into COR-8) |
| M16 | first authorization return disabled in `createProject` | TQ-7 |
| M52 | minute counter relabelled as the day bucket | TQ-8 |
| M50 | 16-byte AES keys accepted | TQ-9 |

The strongest areas under mutation were the state-machine transition table, project-status
precedence, the pure closed-world evaluator, canonical JSON, the individual approval-binding
comparisons, stale-target denial, retry confirmation and LIFO undo selection. Every survivor
above now has a regression test cited in §2.1; the suite grew from 347 to 531 tests.

## 8. Gate results

Run from a clean tree on exactly the committed content (`ad263cc`), independently of the
worker that applied the fixes:

- `pnpm run check` — **pass**. 51 test files, 531 tests, 42.8 s. Coverage: statements 98.5 %
  (6714/6816), branches 96.26 % (2269/2357), functions 99.09 % (439/443), lines 98.5 %. The
  ratchet floor (98 % statements / 96 % branches) is cleared.
- `pnpm run smoke` — **pass** (7.2 s): lockfile check, throwaway PGlite migration, server
  boot, CLI drive, operations catalog, audit-chain verification, unauthorized taxonomy, and
  the error taxonomy against a closed port.
- `pnpm run test:e2e` — **pass**, 5 files / 21 tests.
- Working tree clean; nothing pushed.

Note: `pnpm run depcruise` cruises `core adapters apps scripts` only. The new `e2e/` folder
is test-only and is covered by eslint and typecheck but not by dependency-cruiser.

## 9. Residual risks for Phase 2

1. **No real Google client exists yet.** Every provider behaviour in this audit was proven
   against the in-memory fake. Retries, partial failures, quota errors, token refresh and
   Gmail's own idempotency semantics are unproven. US-018 must map fetch/Google errors into
   the taxonomy rather than stringifying causes (this is also the deferred half of SEC-10).
2. **Previews still render agent-supplied text.** SEC-11 marks it untrusted and the CLI
   fences it, but until US-025 re-fetches the target from Google the owner is approving a
   description written by the agent. The phishing surface is reduced, not removed.
3. **Secret redaction is not implemented.** With a live connection, a provider error or an
   unhandled throw could carry token material into stderr or into an error envelope. US-031
   owns the redaction layer and the planted-secret log test; US-018 must not widen the sink
   in the meantime.
4. **Retention and key rotation are absent.** `preState`, `result` and audit payloads are
   retained indefinitely; `decryptJson` ignores `kid`. The ledger's value to an attacker
   grows monotonically until US-032 lands the sweep and the keyring.
5. **The non-loopback deployment path is still unproven.** The peer guard exists early, but
   no deployment story, TLS story or reverse-proxy story does. `ZTAB_OWNER_ALLOW_REMOTE=true`
   remains an owner-visible foot-gun with only a boot warning and a health flag behind it.
6. **Cross-process execution locking is only exercised on PGlite.** The `postgres` driver
   path (FR-43) shares the control flow but has never been run against a real daemon; the
   first multi-process deployment should start by re-running the contention test there.
7. **Approval TTL and project TTL now agree at the boundary, but the sweeper is still the
   only active expirer.** With a real executor queue under load, lazy expiry on read plus a
   periodic sweep is the invariant to watch; the SEC-16 advisory lock is session-scoped, so a
   process killed mid-execution releases it only when its connection closes.
8. **Scale is unbounded in one direction.** `ZTAB_MAX_BATCH_ITEMS` (default 1000) and the
   1 MiB body cap bound a single request, but nothing yet bounds the total number of
   concurrent projects, the executor queue depth, or the ledger's growth rate.
