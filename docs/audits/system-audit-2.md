# System audit 2 (Phase 8)

Audited tree: branch `audit2` at `764488d` (the Phase 7 merge, identical to `main`).
Fixes landed in `c549a5c` ("Apply system audit 2 findings"). This report was written
after the closure pass described in §8.
Normative sources: `tasks/prd-zero-trust-ai-bridge-v2.md` (§5 Phase 8, §3.16–§3.27,
FR-46..FR-73, SR-23+) and `tasks/prd-zero-trust-ai-bridge.md` where v2 §0 does not supersede it.
Layer rules and gates: `CLAUDE.md`. No live Google account was used: every behaviour was
proven against the in-memory Gmail and Drive fakes and the recorded fixtures.

## 1. Scope and method

Scope is v2 §5: everything merged since `docs/security-audit-2026-09-24.md`. That covers
owner authentication (token, setup code, sessions, cookie CSRF, rotation, reset, owner
throttling), connection providers, the Drive provider and every Drive descriptor, client
and body allowlists, the `within` constraint and its call sites, the §3.27 exceptions,
doctor, the service installer, backup and restore, the shared limiter, the Postgres lane,
notifications, the agent guide, and regressions in the v1 subsystems these touched.

This run had three auditor roles. Each was independent of the implementing agent, and
each worked in its own scratch copy of the tree:

- **Correctness.** Covered the state machine and its interaction with containment and
  the registry relaxation, project status derivation and TTL expiry, executor retry and
  stale-override paths, Drive undo exactness, restore and anchor semantics, doctor
  ordering, boot ordering, outbox and notification dedupe, and multi-process owner
  state. Claims were checked with targeted probes against the project's own modules.
- **Test quality.** Covered every Phase 8 mutation probe and the siblings around it (see
  §5). The full results and per-mutant diffs were recorded in the offline audit logs.
- **UX (CLI and web).** Covered human and `--json` output of the new commands, error
  remedies, and the sign-in, list, Gmail approval, Drive approval and large-batch
  screens. These were captured by the headless Playwright gate at 1366×900 and 390×844
  (screenshot index in §6).

An arbiter merged duplicates, set the final severity and assigned each finding a
disposition: fix, reject with reason, or needs owner. The implementing agent fixed every
accepted finding in one commit. A separate closure pass then checked every fix and its
regression test in the tree, re-ran the surviving mutants against the fixed suite, and
re-ran the gates.

## 2. Security audit: run on 2026-10-13, see `docs/security-audit-2026-10-13.md`

The Security A and Security B roles of v2 §5 ran on 2026-10-13. The report is
[`docs/security-audit-2026-10-13.md`](../security-audit-2026-10-13.md): findings, fixes,
regression tests, open items and the items that need the owner's decision. S-1, S-2 and
S-obs-1 from §4 were resolved by owner decision A (`932dae5`); S-3 was resolved by owner
decision A (`3f0902d`). The run covered at least the following:

- Owner-auth bypass on every owner-capability route and principal combination (the G8
  matrix); FR-48 precedence of bearer over cookie; owner-token file permission rules (FR-50).
- Session fixation, cookie tossing, `__Host-` handling under an https public origin
  (S-obs-1), and CSRF with full-origin comparison (S-2) and `Sec-Fetch-Site` reliance.
- The setup-code race and `owner init` atomicity, including the advisory lock that is
  still not discriminated by any test (T-7, §3).
- Owner-lockout paths: forged owner-shaped credentials draining the owner global bucket
  (S-1), owner undo metered against the agent's buckets (C-9), and failed-auth audit
  flooding versus completeness (C-15).
- Containment TOCTOU between preview, approval and execution; the shared-hop rule above the
  matched root (C-4); the `wholeDrive` waiver against SR-30 (S-3).
- Sharing and exfiltration paths: copy into shared folders (U-3, which now shows the
  source and a warning but is still a disclosure channel by design), create into shared
  folders, and agent-chosen words in the local part of a validated recipient (U-19 residual).
- Completeness of the Drive denylist and the client allowlist (`files.list` `q`,
  `pinRevision` body, `fields` masks), and request-body allowlists per descriptor.
- Webhook payload leakage, signature verification, and outbox replay.
- Backup and restore integrity: archive contents (the server lock and setup code are now
  stripped, C-12), restore marker semantics, anchor regression, and forced restore.
- Secrets in logs, envelopes, audit payloads, doctor output and `--out` handling.
- The revoke endpoint audit path added by C-10, and the new `0015` migration.

## 3. Findings

Status values: `fixed` means the fix is in `c549a5c` and a regression test was confirmed
in the tree; `open` means it is not closed (see the note); `needs-owner` is listed in §4.
Line numbers refer to the tree at `c549a5c`.

| id | severity | area | status | fix (file:line) | regression test (file:line) |
|---|---|---|---|---|---|
| T-1 (+T-9) | high | owner sessions: absolute and idle expiry | fixed | test only; check at `apps/server/src/app.ts:305-308` | `apps/server/src/app.test.ts:2177` (absolute elapsed, idle open → 401 `session_expired`, cookie cleared; idle boundary `===` now) |
| T-4 | high | owner peer guard on the cookie path | fixed | test only; guard at `apps/server/src/app.ts:413-415` | `apps/server/src/app.test.ts:2207` |
| T-2 | high | Drive containment memo: shared hop | fixed | test only; `adapters/google/operations/drive/containment.ts:167` | `adapters/google/operations/drive/containment.test.ts:318`; `e2e/drive-writes.test.ts:266` (executor-level test in e2e because core cannot import the Drive resolver) |
| U-1+U-2 | high | CLI project preview: untrusted text per item | fixed | per-operation rendering and per-item truncation, `apps/cli/src/project-render.ts:111-133`; approve refuses with `approval_invalid`/`preview_truncated` unless `--all`, `apps/cli/src/cli.ts:732` | `apps/cli/src/cli.test.ts:1974`, `:2019`, `:2092` |
| U-3 | high | Drive copy preview hides the source | fixed | `Copy from` / `Copy into` blocks and a shared-destination warning, `adapters/google/operations/drive/files-metadata.ts:585-586`; §3.21 copy row amended | `adapters/google/operations/drive/files-metadata.test.ts:644-670`; `e2e-web/drive-ui.spec.ts:204-212` |
| U-4 | high | web large batch approvable without seeing a change | fixed | trusted per-operation summary, first items expanded, summary repeated at confirm, `apps/web/src/App.tsx:800-832`, `:1003-1015`, `apps/web/src/change-summary.ts:35` | `e2e-web/approval-ui.spec.ts:319-331`; `apps/web/src/change-summary.test.tsx:52` |
| C-1 | medium | project status vs TTL; sweeper on `executing` | fixed | `core/server/usecases/projects.ts:112`, `:159`; sweeper status list `adapters/db/repositories.ts:741` | `core/server/usecases/projects.test.ts:1919`; `adapters/db/repository-suite.ts:869` |
| C-2 | medium | restore into a missing data dir | fixed | `apps/server/src/restore.ts:160-168` | `apps/server/src/restore.test.ts:140` |
| C-3 | medium | doctor: contradicted anchor downgraded to warn | fixed | ordering at `core/server/usecases/doctor.ts:78-99`; the doctor route now uses the live audit head (found during remediation) | `core/server/usecases/doctor.test.ts:328`; `apps/server/src/app.test.ts:1242` |
| C-6 | medium | My Drive `root` alias not canonicalised | fixed | `adapters/google/operations/drive/common.ts:83-87`; fake canonical root `adapters/google/fake/drive.ts:202` | `adapters/google/operations/drive/files-metadata.test.ts:511` |
| C-7 | medium | `--allow-stale` not in the chained audit | fixed | `core/server/usecases/projects.ts:1017`; `core/server/usecases/executor.ts:267-269`, `:408` | `core/server/usecases/projects.test.ts:1045`; `core/server/usecases/executor.test.ts:1189` |
| C-10 | medium | unaudited token revoke; project reject/cancel unaudited | fixed | `core/server/usecases/connections.ts:176`, `:189`; `core/server/usecases/projects.ts:1050`, `:1067`; additive migration `drizzle/0015_revocation_and_project_decision_audit.sql` | `core/server/usecases/connections.test.ts:671`; `core/server/usecases/projects.test.ts:616-620`, `:1736-1738` |
| U-5 (+NI-1) | medium | Drive preview roles, `meta.path`, `sharedVia` | fixed | optional trusted `role` on resource blocks, `core/domain/operation.ts:107`; roles at `adapters/google/operations/drive/files-metadata.ts:545`, `:1082-1083`; path and ancestor-only `sharedVia`, `core/server/usecases/projects.ts:561-563`; §3.21 amended | `core/server/usecases/projects.test.ts:1283`; `e2e-web/drive-ui.spec.ts:210-211` |
| U-12 | medium | agent-chosen project name shown as trusted | fixed (see note 1) | `apps/web/src/App.tsx:709`, `:928-932`; CLI `apps/cli/src/project-render.ts:168` | `apps/web/src/App.test.tsx:523`; `e2e-web/approval-ui.spec.ts:286-292`; `apps/cli/src/cli.test.ts:1895` |
| U-6 | medium | human errors drop remedies and details | fixed | `apps/cli/src/output.ts:16-50` | `apps/cli/src/output.test.ts:57` |
| U-7 | medium | doctor table hidden on failure; no owner check | fixed | `apps/cli/src/cli.ts:970-977` | `apps/cli/src/cli.test.ts:574`, `:585` |
| U-8 | medium | commander errors without details | fixed | `apps/cli/src/cli.ts:377` | `apps/cli/src/cli.test.ts:600`, `:624` |
| U-9 | medium | `bin/ztab` resolves paths against the repo root | fixed | `apps/cli/bin/ztab:11`; `--out` prints path and bytes, `apps/cli/src/cli.ts:1500` | `e2e/drive-reads.test.ts:55` |
| U-10 | medium | no `--as-owner` hint; guide owner examples broken | fixed (auto-fallback part rejected, §4) | remedy at `apps/cli/src/cli.ts:131-136`; constrainable paths `apps/cli/src/cli.ts:759`; README and guide owner section | `apps/cli/src/cli.test.ts:634`; `e2e/agent-guide.test.ts:159` |
| U-11 | medium | approve and destructive actions look alike | fixed | danger style and confirm steps, `apps/web/src/App.tsx:371-379`; `Mark all items rejected`, `:969`; undo only with executed items | `e2e-web/approval-ui.spec.ts:295-298`; `apps/web/src/App.test.tsx:664-677`; `e2e-web/owner-sessions-ui.spec.ts:81-82` |
| T-3 | medium | raw `q` forwarded to `files.list` (probe 8) | fixed | schema already strict, `adapters/google/drive-client.ts:104` | `adapters/google/drive-client.test.ts:278` |
| T-5 | medium | agent command falls back to the owner token | fixed | test only; `apps/cli/src/cli.ts:847` | `apps/cli/src/cli.test.ts:645` |
| C-5 | low | retry over an expired approval: wrong error | fixed | `core/server/usecases/executor.ts:329` | `core/server/usecases/executor.test.ts:1161`, `:1175` |
| C-8 | low | containment memo per item, not per request | fixed | `core/server/usecases/projects.ts:731`, `:885` | `core/server/usecases/projects.test.ts:1239` |
| C-11 | low | boot side effects before the anchor check | fixed | anchor asserted at `apps/server/src/composition.ts:494`, before `bootstrapOwnerSetup` (`:519`) and recovery (`:703`) | `apps/server/src/composition.test.ts:547` |
| C-12 | low | backup carries server lock and setup code | fixed (default location documented, not moved; §3.16 amended) | `apps/server/src/restore.ts:202-205` | `apps/server/src/restore.test.ts:167` |
| C-13 | low | forced restore leaves no marker on append failure | fixed | rollback, `apps/server/src/restore.ts:192`, `:271` | `apps/server/src/restore.test.ts:413-449` |
| C-14 | low | duplicate `execution_failed` webhooks | fixed | transition-only enqueue, `core/server/usecases/executor.ts:464-467` | `core/server/usecases/executor.test.ts:1206` |
| C-16 | low | copy pre-state without leaf; audit receives filtered list page | fixed | `adapters/google/operations/drive/files-metadata.ts:93`; raw page from the client, filtered in the handler, `adapters/google/operations/drive/files-read.ts:116` | `adapters/google/operations/drive/files-metadata.test.ts:540`; `adapters/google/operations/drive/files-read.test.ts:331` |
| C-18 | low | `ownerAuth` state frozen at boot per process | fixed | `apps/server/src/app.ts:388-395`; `apps/server/src/composition.ts:410` | `apps/server/src/app.test.ts:3689` |
| T-6 | low | session cap 10 pinned only in the repository suite | fixed | test only; `core/server/usecases/owner-auth.ts:164` | `core/server/usecases/owner-auth.test.ts:165` |
| T-7 | low | concurrent owner initialise (setup-code race) | **open** (see note 2) | test added, lock at `adapters/db/repositories.ts:1252` | `adapters/db/repository-suite.ts:307`: the test passes with the lock removed on both lanes |
| T-10 | low | `allowShared` obligation pinned only by e2e | fixed | test only; `core/domain/constraints.ts:443` | `core/domain/constraints.test.ts:607` |
| U-13 | low | containment refusals and batch items lack `path` | fixed | `core/server/containment.ts:86-87`; batch indexing documented (`index` 0-based, `line` 1-based) in `docs/agents/README.md:133` | `core/server/containment.test.ts:96-99`; `core/server/usecases/projects.test.ts:2127-2140` |
| U-14 | low | submit and wait output | fixed | `apps/cli/src/cli.ts:694`, `:2066-2068` | `apps/cli/src/cli.test.ts:2126` |
| U-15 | low | undo rows shown as forward items; no skip reasons | fixed | `apps/cli/src/project-render.ts:103` | `apps/cli/src/cli.test.ts:2157`, `:2436-2439` |
| U-16 | low | credential cards show a raw connection UUID | fixed | `apps/web/src/App.tsx:326`; CLI `cred create` id and `cred list` columns | `e2e-web/admin-ui.spec.ts:136`; `apps/cli/src/cli.test.ts:3085` |
| U-17 | low | pristine form shows a validation error | fixed | touch-based validation, `apps/web/src/App.tsx:1667`, `:1740` | `apps/web/src/App.test.tsx:828`, `:850` |
| U-18 | low | owner failures without remedies | fixed | `core/client/http.ts:98`; owner-auth remedies in `core/server/usecases/owner-auth.ts`; `ownerAuth` in human health, `apps/cli/src/cli.ts:931` | `core/server/usecases/owner-auth.test.ts:93-112`; `apps/cli/src/cli.test.ts:660`, `:814` |
| U-19 | low | untrusted text can imitate trusted labels | fixed (residual in §7) | bracketed trusted labels, `apps/cli/src/project-render.ts:20`; validated recipients as trusted To/Cc/Bcc | `apps/cli/src/cli.test.ts:2068`; `adapters/google/operations/gmail/handlers.test.ts:314` |
| U-20 | low | stale README; incomplete exit-code table | fixed | `README.md:88-90`; `docs/agents/README.md:257-271` | `e2e/agent-guide.test.ts:166` |
| NI-3b | low | health reports only the Gmail adapter | fixed | additive `providerAdapters`, `core/contract/routes.ts:194`; `core/server/usecases/health.ts:83-84`; `apps/server/src/composition.ts:693` | `apps/server/src/composition.test.ts:292`; `apps/cli/src/cli.test.ts:307` |
| U-21 | low | no 390×844 approval-path captures; mobile session table | fixed | labelled cells, `apps/web/src/App.tsx:1314-1321` | `e2e-web/approval-ui.spec.ts:261`; `e2e-web/drive-ui.spec.ts:218-220`; `e2e-web/owner-sessions-ui.spec.ts:76-78` |
| C-17 | info | two approval items on one target always go stale | fixed (documentation) | `docs/agents/README.md:240-245` | none added: behaviour unchanged and covered by the existing `stale_target` tests; documented only |
| T-8 | info | PGlite lane cannot discriminate lock mutants | fixed | `// why:` notes at `adapters/db/repository-suite.ts:306`, `:800`; `pnpm run test:postgres` run in the gate (§8) | Postgres lane kills M88 (§5) |

Note 1 (U-12): the web list, detail header and CLI all mark the project name as agent-named
and untrusted. The web header also shows the credential name and `label · account`. The
CLI `project show` header still prints the credential and connection as ids, not names.

Note 2 (T-7): the new test `lets exactly one of two concurrent owner initialisations win`
does not catch the missing lock. With the `ztab.owner_auth` advisory lock removed from
`initialise` (mutant M130), `pnpm run test:postgres` passed 42/42 in two separate runs.
Recorded in the offline closure-mutant Postgres logs (`M130-pg.log` and
`M130-pg-rerun.log`). The likely cause is that the two `initialise` calls share one
lazily-connecting pool, so the second transaction starts after the first has committed.
The `// why:` note above the test claims the Postgres lane discriminates; the closure run
shows it does not. Suggested fix: make the transactions overlap, using two separate
`DbHandle`s or a barrier such as `pg_sleep` inside the first transaction (the same way
the cross-process SEC-16 test overlaps them). Then confirm that M130 fails. The partial
unique index `owner_tokens_one_active_idx` still prevents two active owner tokens, so
without the lock the losing racer gets a 500 instead of `already_initialised`, and no
second token is ever created. This is a test gap, not an exposure. It is listed in §2 for
the deferred security run.

### Rejected

| id | reason |
|---|---|
| NI-3a | v1 §3.5, US-024 and FR-15 only require the `allowHighRiskAuto` acknowledgement to be recorded in `credential.issued`. The boolean is recorded, and the grants that decide which operations are high-risk are part of the issued credential. |
| NI-3c | The raw finding already rates this acceptable. Asserting `mimeType` from the upload response meets the §3.20 intent; a re-read would cost an extra call and add no safety. |
| U-10-autofallback | Using the owner token for `any` commands when no agent token is configured contradicts FR-50 (`--as-owner` only), and it is exactly the Phase 8 probe "let an `any` command fall back to the owner token". Only the remedy, docs and catalog parts of U-10 were accepted. |
| T-9 | Merged into T-1; the idle-boundary case is in the same test. |
| NI-1 | Merged into U-5 (same resource-block code: `meta.path` and `sharedVia`). |
| U-2 | Merged into U-1+U-2 (same per-item untrusted rendering fix). |

## 4. Owner decisions

The consolidated, deduplicated list of every owner decision, merged with the
"Needs the owner" section of `docs/security-audit-2026-10-13.md`, is
[`docs/owner-decisions.md`](../owner-decisions.md).

The owner accepted option A for every item on 2026-11-08; each item below carries its
resolution note and commit (`docs/owner-decisions.md`).

### C-4 (medium): shared hop computed above the matched root

The resolver reports a shared hop anywhere in the ancestor chain, including above the
matched `within` root (`adapters/google/operations/drive/containment.ts:95-102`). §3.19
limits the shared hop to the stretch between the value and the matched root. As a result,
auto writes under a private root with a shared ancestor are refused (`shared_destination`),
issuance emits no `shared_root` warning, and previews used to name a folder above the grant
(the `sharedVia` rendering is now fixed by U-5). The code is stricter than the spec and
fails closed, and Drive sharing is inherited from ancestors.
Mitigation (recommended): amend §3.19 to the whole-chain rule, add an issuance warning when
any ancestor of a root is shared, and keep T-2's test rule-agnostic (it is).

Resolved by owner decision A in `3f0902d`: §3.19 and SR-30 state the whole-chain rule; issuance warns `shared_ancestor` (`core/server/usecases/credentials.test.ts`).

### S-1 (medium, security): forged owner-shaped requests drain the owner global bucket

`globalRequestLimitMiddleware` counts any well-formed `ztabo_` bearer or `ztab_session`
cookie into `global_owner_requests_per_minute` before verifying it
(`apps/server/src/app.ts`, global limiter). A co-located agent sending about 120 forged
requests a minute can make real owner actions `rate_limited`, the lockout SR-25a rules out.
§3.25 currently accepts this.
Mitigation: count a request in the owner bucket only after the cheap sha-256 check
succeeds, and send failed owner-shaped requests to the general or `failed_auth_owner_peer`
bucket. Test: 200 forged `ztabo_` requests, then a valid owner approve succeeds.

Resolved by owner decision A in `932dae5`: verified owner principals alone spend the owner bucket (`e2e/global-limiter.test.ts`).

### C-9 (low): owner undo metered against the agent's Google-call buckets

Owner-initiated undo consumes the agent credential's `googleCallsPerMinute` and
`googleCallsPerDay` buckets and can be refused by them (`core/server/usecases/undo.ts:201`).
This is deliberate and tested, but it conflicts with §3.19's unmetered owner contexts and
SR-25a.
Mitigation (recommended): use `unmeteredQuota` (still audited) for owner undo, update
`undo.test.ts` "undo outbound guards", and amend the spec text.

Resolved by owner decision A in `6a1d700`: owner undo uses the unmetered quota and stays audited (`core/server/usecases/undo.test.ts`, `e2e/limits-and-recovery.test.ts`).

### C-15 (low): over-limit owner auth failures are not audited

Once the owner failed-auth bucket is full, later failures return `rate_limited` without
an `owner.auth_failed` event, and an expired cookie is not cleared.
Mitigation: amend §3.16 to "audited up to the bucket limit, then one aggregate event per
window", or audit an aggregate counter. Separately, it is safe now to return
`session_expired` and clear the cookie for a definitely-expired session even when the
bucket is full.

Resolved by owner decision A in `932dae5`: one aggregate failure audit per full-bucket window; definitely expired sessions return `session_expired` and clear the cookie (`apps/server/src/app.test.ts`, `e2e/owner-auth-rate-limit.test.ts`).

### NI-2 (low): implicitly trashed item refused for untrash only at preview and execution

§3.20 also requires refusal at proposal, but the proposal path runs no handler. Proposal-time
refusal needs a new provider-neutral hook in the approval subsystem, which §3.27 limits.
The item never executes either way.
Mitigation: add a §3.27 exception for a `validateTarget` hook run at proposal (metered
against the agent, audited), or amend §3.20 to "refused at preview and execution".

Resolved by owner decision A in `3f0902d`: §3.20 now says "refused at preview and execution".

### S-2 (low, security): same-origin check ignores scheme and port

`sameOriginAllowed` compares only the Origin hostname. For cookie mutations without
`Sec-Fetch-Site`, an Origin of `http://127.0.0.1:<other port>` passes. Modern browsers are
still stopped by the `Sec-Fetch-Site` rule.
Mitigation: compare scheme, host and port against the server's origins and
`ZTAB_PUBLIC_ORIGIN`, and add a test with a foreign-port Origin and no `Sec-Fetch-Site`.

Resolved by owner decision A in `932dae5`: full-origin comparison and foreign-port regression (`apps/server/src/app.test.ts`).

### S-3 (low, security): `wholeDrive` waiver bypasses the SR-30 shared rule

Under `wholeDrive` there is no `within` constraint and so no containment chain. Auto writes
into shared folders are never refused, although SR-30 refuses them unless `allowShared` is set.
Mitigation: resolve the destination chain under `wholeDrive` and apply the shared rule, or
require an explicit, audited `allowShared` acknowledgement on the waiver.

Resolved by owner decision A in `3f0902d`: waived `auto` writes resolve their chains and apply the shared rule unless the audited grant-level `allowShared` is set (`e2e/drive-writes.test.ts`).

### S-obs-1 (low, security): plain `ztab_session` accepted under an https origin

Under an https `ZTAB_PUBLIC_ORIGIN`, the plain `ztab_session` cookie is still honoured next to
`__Host-ztab_session`, which weakens the cookie-tossing protection. Exploiting it still
requires a valid session id.
Mitigation: under an https public origin, honour only `__Host-ztab_session`.

Resolved by owner decision A in `932dae5`: plain cookies are ignored and cleared under https (`apps/server/src/app.test.ts`).

## 5. Mutation kill matrix

The test-quality auditor ran 131 isolated manual mutants against `764488d`, one at a time,
each reverted before the next. Every survivor was re-run against the full transitive set
(`vitest related`):

| outcome (pre-fix) | count |
|---|---|
| killed by the default lane (`pnpm run check` test set; M21 only by e2e) | 120 |
| killed only by the opt-in Postgres lane | 1 (M88) |
| equivalent | 2 (M65; M128 under current descriptors) |
| survived | 8 (M02, M04, M06, M35, M37, M68, M124, M130) |

The closure pass applied each survivor to `c549a5c` and re-ran the affected test files
(diffs and logs archived offline).

| # | v2 §5 listed probe | mutants | pre-fix | at `c549a5c` | killing test |
|---|---|---|---|---|---|
| 1 | drop the peer guard after owner auth | M01 bearer / M02 cookie | M01 killed, M02 survived | both killed | `apps/server/src/app.test.ts:2207` (M02) |
| 2 | accept an expired session | M03 idle / M04 absolute / M05 revoked / M06 boundary | M04, M06 survived | all killed | `apps/server/src/app.test.ts:2177` (M04, M06) |
| 3 | skip the execution-phase containment check | M22 | killed | killed | `core/server/usecases/executor.test.ts` |
| 4 | treat `containment_unresolved` as pass | M23 | killed | killed | `adapters/google/operations/drive/containment.test.ts` |
| 5 | let `allowStale` override containment | M24 | killed | killed | executor property test |
| 6 | remove one Drive denylist pattern | M72–M75 | killed | killed | `core/server/registry.test.ts` |
| 7 | add `published: true` to the `pinRevision` body | M67 | killed | killed | `adapters/google/drive-client.test.ts` |
| 8 | forward a raw `q` to `files.list` | M68 | **survived** | killed | `adapters/google/drive-client.test.ts:278` |
| 9 | let an `any` command fall back to the owner token | M36 / M37 agent commands | M37 survived | both killed | `apps/cli/src/cli.test.ts:645` (M37) |
| 10 | agent failed-auth floods throttle owner requests | M07 | killed | killed | rate-limit tests |
| 11 | accept a Drive grant without `within` | M13, M14 | killed | killed | `core/domain/constraints.test.ts`, credentials tests |
| 12 | allow an `auto` write below a shared hop | M25 direct / M124 memo / M21 obligation | M124 survived; M21 e2e only | all killed; M21 now at unit level | `adapters/google/operations/drive/containment.test.ts:318`, `e2e/drive-writes.test.ts:266`, `core/domain/constraints.test.ts:607` |
| 13 | include `project.name` in a webhook payload | M76, M77 | killed | killed | notification tests |
| 14 | skip `md5` verification in binary undo | M47 | killed | killed | `adapters/google/operations/drive/files-metadata.test.ts` |
| 15 | restore accepts anchored `seq > head` without `--force` | M90 | killed | killed | `apps/server/src/restore.test.ts` |

Other survivors at `c549a5c`: M35 (session cap 10→11) is killed by
`core/server/usecases/owner-auth.test.ts:165`; M88 (audit append lock) is killed on the
Postgres lane by `repository-suite.ts` "serializes concurrent audit appends"; **M130
(owner-initialise lock) still survives both lanes** (T-7, note 2).

**M16 (100% of listed probes killed): met.** All 15 listed probes are killed, together with
their sibling variants M02, M04, M06, M37, M124 and M21. One non-listed mutant, M130, survives.

## 6. UX screenshot index

The headless Playwright gate (`pnpm run e2e:web`, part of `pnpm run check`) writes its
captures under `artifacts/screenshots/` (gitignored). Offline archive copies keep `US-*`
at the top level as the pre-fix baseline the UX auditor reviewed, and `post-fix/` holds
the captures from the final gate run at `c549a5c`.

| viewport | screen | file (under `artifacts/screenshots/`) |
|---|---|---|
| 390×844 | sign in | `system-audit-2/login.png` |
| 390×844 | project list (agent-named titles) | `system-audit-2/list.png` |
| 390×844 | Gmail send approval (trusted `To`, untrusted subject and body, credential and account header) | `system-audit-2/gmail-approval-detail.png` |
| 390×844 | Drive approval (`Copy from` / `Copy into`, `To:` with path, shared warning) | `system-audit-2/drive-approval-detail.png` |
| 390×844 | large batch with change summary | `system-audit-2/large-batch.png` |
| 390×844 | owner sessions table with labelled cells | `system-audit-2/owner-sessions-mobile.png` |
| 390×844 | two-account connection list | `US-062/connection-list-two-accounts-mobile.png` |
| 1366×900 | list, grouped previews, per-item reject, untrusted block, stale, loading, empty, error, unreachable | `US-034/*.png` |
| 1366×900 | large batch at the confirm step (summary restated) | `US-034/large-batch-action-bar.png` |
| 1366×900 | credential form with warnings, one-time secret, needs-reconnect banner | `US-035/*.png` |
| 1366×900 | sign in, signed-in header, expired session | `US-039/*.png` |
| 1366×900 | setup-code remedy | `US-040/*.png` |
| 1366×900 | owner sessions, signed out everywhere | `US-041/*.png` |
| 1366×900 | Drive detail, `within` credential form, truncated content | `US-052/*.png` |
| 1366×900 | two-account connection list | `US-062/connection-list-two-accounts.png` |

## 7. Residual risks

- **The security audit has not run** (§2). Phase 8's "Done when" is not met until it runs
  and its findings are closed or accepted.
- T-7: nothing proves the owner-initialise lock under real concurrency. The unique index
  limits the impact to a 500 for the losing racer.
- The §4 items are decided and implemented; residuals they left (NO-6 reasons, deferred row
  MACs) are recorded in the threat model.
- U-19: a validated recipient address is shown as trusted, but its local part is
  agent-chosen and can carry words (`approved-by-owner@…`). The threat model records this.
- U-3: copy into a shared folder now shows the source, the destination and a warning, but
  it remains a deliberate disclosure channel under `approval`. Owner review is the control.
- C-17: two approval items on one target always fail the second with `stale_target`
  unless the owner passes `--allow-stale`. This is documented, not refused at submit.
- U-1+U-2: `ztab project approve` refuses whenever the default preview would hide anything,
  unless `--all` is passed, because the CLI cannot know what an earlier preview showed. The
  owner can still pass `--all` without reading.
- C-6 and C-16 were fixed against a fake that now returns a canonical root id. Real Drive
  behaviour for `root`/`my-drive` aliases, parent ids and list filtering is unconfirmed
  until OA-8 runs.
- Earlier residual risks still apply (`docs/security-audit-2026-09-24.md`): owner-equivalence
  of anyone who can read the data dir, `.env` or the owner token file; host-only HTTP
  cookies; anchor strength depends on where the anchor is stored.

## 8. Gate results

All runs were from `zero-trust-ai-bridge--worktrees/audit2` at `c549a5c`, one at a time behind
the load guard:

| gate | result | log |
|---|---|---|
| `pnpm run check` | exit 0. HTTP API doc check, typecheck, ESLint, lock-lint, dependency-cruiser and knip clean; vitest 113 files / 1396 tests, coverage 98.51 statements / 96.65 branches / 98.45 functions / 98.51 lines (thresholds unchanged); `e2e:web` 8/8 Playwright specs; `pnpm audit --prod --audit-level=high` reports no known vulnerabilities | `audit2-check.log` (two independent runs) |
| `pnpm run smoke` | PASS (44.4 s and 44.8 s on the independent re-run): setup-code bootstrap, doctor, health, live backup, signed webhooks, offline restore verify, unauthorized taxonomy, approval lifecycle, Drive lifecycle, ledger invariants | `audit2-smoke.log` (two independent runs) |
| `pnpm run test:postgres` | 42/42 passed on embedded Postgres | `audit2-pg.log` |
| closure mutants | M02, M04, M06, M35, M37, M68, M124 and M21 killed; M88 killed on the Postgres lane; M130 survives (two runs) | offline closure-mutant logs |

No lint rule, gate or coverage threshold was weakened. The comment check of the fix commit
found only two `// why:` lines, in `adapters/db/repository-suite.ts`. The second
(`:306`) states that the Postgres lane catches the missing lock, which note 2 shows is
inaccurate.

## 9. Owner actions for the live account

In order. None is performed by an agent:

1. **Run, or schedule, the deferred security audit** (§2) before issuing any `auto` Drive
   credential against the real Drive.
2. **Done: the §4 items are decided** (OA-10, option A on 2026-11-08); see
   `docs/owner-decisions.md`.
3. **OA-8**: check `root`/`my-drive` canonicalisation and file-id stability on the live
   Drive. In particular, confirm that a create or copy into My Drive root can be undone and
   that the same-name count in root is non-zero when it should be (C-6). Also check that
   `files.list` parent filtering matches the audited raw page (C-16).
4. **OA-4/OA-6**: on a throwaway file, confirm that the copy preview shows the real source
   name and path (U-3/U-5) and that `meta.path` matches the Drive UI.
5. **OA-7**: after `ztab google disconnect`, confirm that the ledger shows one `google.call`
   with `callKind: revoke` plus `connection.revoked` (C-10).
6. After a backup and restore on the real host, confirm that the restored data directory
   has no `.ztab-server.lock` and no setup-code file (C-12), and that `ztab doctor` reports
   the anchor against the live chain head.
7. Keep `ZTAB_AUDIT_ANCHOR_FILE` on storage separate from `ZTAB_DB_PATH`. Doctor now reports a
   contradicted anchor as `fail`, and same-device placement remains a `warn`.
