# Security audit 2026-10-13

Audited tree: `main` at `d11562c`. Accepted-finding fixes landed in `240a2dc` ("Apply
security audit 2026-10-13 findings") on branch `secaudit`; the V-1 follow-up landed in
`6c81a04` ("Close V-1 with a linear-time pattern engine") on branch `v1fix`. No live
Google account was used: every probe ran against the fake Gmail adapter
(`ZTAB_GMAIL_ADAPTER=fake`) and the fake Drive.
Normative sources: `tasks/prd-zero-trust-ai-bridge-v2.md` (SR-23..SR-35) and
`tasks/prd-zero-trust-ai-bridge.md` (SR-1..SR-22), `docs/threat-model.md`, and the previous
record `docs/security-audit-2026-09-24.md`.

## Scope

This is the security run that `docs/audits/system-audit-2.md` §2 deferred. It covered that
list:

| §2 item | where it landed |
|---|---|
| Owner-auth bypass on every owner route (G8 matrix), FR-48 bearer-over-cookie precedence, FR-50 token-file rules | Probe: an agent bearer on all 25 owner routes returned `forbidden`. NO-5 resolved by owner decision A (`932dae5`): rotation requires the owner token. The token-file checks follow symlinks and do not check the parent directory (residual) |
| Session fixation, cookie tossing, `__Host-` under https (S-obs-1), CSRF with full-origin comparison (S-2), `Sec-Fetch-Site` reliance | SEC-6, SEC-12; S-2 and S-obs-1 resolved by owner decision A (`932dae5`). A full Origin/Sec-Fetch-Site/Host probe matrix |
| Setup-code race, `owner init` atomicity, the undiscriminated advisory lock (T-7) | M-1, M-2 |
| Owner lockout: S-1, C-9, C-15 | S-1, C-15 (`932dae5`) and C-9 (`6a1d700`) resolved by owner decision A. SEC-5 and SEC-7 cover agent-on-agent lockout |
| Containment TOCTOU, C-4, S-3 | SEC-9. S-3 and C-4 resolved by owner decision A (`3f0902d`). A `within` containment probe matrix passed |
| Sharing and exfiltration (U-3, create into shared folders, U-19) | S-3 and NO-6 resolved by owner decision A (`3f0902d`). A-17 was rejected as a restatement of residuals already recorded |
| Drive denylist and client allowlist, request-body allowlists | SEC-13 (revision download had no size cap). No other finding |
| Webhook payload leakage, signature, outbox replay | Probe passed: only ids, counts and status are sent, the HMAC is present and redirects are not followed. The secret-file check follows symlinks and checks no uid (residual) |
| Backup and restore integrity, restore marker, anchor regression, forced restore | SEC-1 (high), NO-4 |
| Secrets in logs, envelopes, audit payloads, doctor output, `--out` | Planted-secret grep over logs, webhook capture, call logs, audit dump, CLI stderr and backup archive: 0 hits. SEC-8 |
| Revoke endpoint audit path (C-10), migration `0015` | No finding raised |

Findings outside that list: SEC-2 (pattern ReDoS), SEC-3 (TRASH/SPAM through modify), SEC-4
(CLI provider-text lane), SEC-10 (runtime code tree is owner-equivalent), SEC-11 (runtime
outside the production audit).

## Method

1. Two independent auditors worked on `d11562c`. Auditor A (Opus) reviewed the code and ran
   lab probes. Auditor B (gpt-5.6-sol) ran live probes against a booted server on a scratch
   worktree with PGlite, an anchor file, a backup directory and a loopback webhook
   listener.
2. An Opus arbiter merged duplicates, set severities and sorted each finding into one of
   four groups: accepted for a fix, needs the owner (it changes a recorded spec decision or
   an item already pending in system-audit-2 §4), rejected, or merged.
3. gpt-5.5 fixed the accepted findings and added regression tests in one commit,
   `240a2dc`.
4. A separate gpt-5.5 run verified the result on a clean tree. It ran `pnpm install
   --frozen-lockfile`, `pnpm run check`, `pnpm run smoke` and `pnpm run test:postgres`,
   grepped the diff for comments, and spot-checked fixes.
5. A closure pass (Opus) checked every accepted finding: it re-read the diff and confirmed
   each fix and regression test at a file:line. It also probed the pattern guard against
   `240a2dc`. That probe found V-1.
6. gpt-5.5 fixed V-1 in `6c81a04` by adding `re2js` `^2.8.6` as a runtime dependency and
   routing issuance and runtime grant compilation through that adapter. The prior
   conditional no-new-dependency veto has no recorded owner approval in this report, so
   the new runtime dependency needs the owner's acknowledgement.

## Findings

Statuses: **fixed**, **open**, **needs-owner**, **rejected**. File:line references are
against `240a2dc`, except the SEC-2/V-1 closure refs which cite the V-1 fix worktree.

| id | severity | area | status | fix | regression test |
|---|---|---|---|---|---|
| SEC-1 | high | backup integrity | fixed | Manifest format `ztab-backup/2` with `manifestMac`, an HMAC-SHA256 under HKDF(`ZTAB_MASTER_KEY`, `ztab-backup-manifest/1`) over the canonical manifest (`apps/server/src/composition.ts:343`, `core/contract/backup.ts:41`). Restore checks the MAC in constant time before it reads the archive (`apps/server/src/restore.ts:124`, `:261`). `ztab-backup/1` is refused unless `--allow-unsigned` is passed; that flag warns and is recorded in the restore marker | `apps/server/src/restore.test.ts:120` (signed round trip), `:145` (archive tampered with a recomputed hash), `:173` (manifest field edit; v1 refused) |
| SEC-2 | medium | constraint pattern ReDoS | fixed | Pattern constraints compile through an injected `ConstraintPatternEngine` (`core/domain/constraints.ts:143`), and the server composition uses the `re2js` implementation (`adapters/regex/re2js.ts:74`, `apps/server/src/composition.ts:633`). The evaluated input is still capped at 512 (`core/domain/constraints.ts:7`) | `adapters/regex/re2js.test.ts:24`, `:45`, `:55`, `:74`, `:88` |
| V-1 | medium | constraint pattern ReDoS (regression in the SEC-2 fix) | fixed | The fallback guard was replaced by the preferred `re2js` path: issuance and runtime grant compilation receive the same linear-time engine (`core/server/usecases/credentials.ts:178`, `core/server/usecases/read.ts:137`, `core/server/usecases/projects.ts:441`, `core/server/usecases/executor.ts:169`), and the adapter rejects oversized compiled programs (`adapters/regex/re2js.ts:81`) | `adapters/regex/re2js.test.ts:24`, `:55`, `:65` |
| SEC-3 | medium | Gmail high-risk gate | fixed | `messages.modify` and `threads.modify` refuse `TRASH` and `SPAM` in `addLabelIds`. Removing them is still allowed (`core/domain/operations/gmail/messages-modify.meta.ts:6`, `threads-modify.meta.ts:6`). The PRD v1 Gmail table and the agent guide record the rule | `core/domain/operations/gmail/modify.meta.test.ts:7`, `core/server/usecases/projects.test.ts:689`, `core/server/usecases/executor.test.ts:393` |
| SEC-4 | medium | CLI preview trust lanes | fixed | Provider-origin titles and meta values go on `! ` lines under a `PROVIDER TEXT` legend. The trusted role and id get their own line (`apps/cli/src/project-render.ts:29`, `:55`) | `apps/cli/src/cli.test.ts:2092` |
| SEC-5 | low | agent failed-auth lockout | fixed | The credential is looked up first. A known id peeks only its own credential bucket; an unknown id peeks the peer and credential buckets. Every failure consumes both (`apps/server/src/app.ts:223`, `adapters/db/rate-limit.ts:103`). The threat model's out-of-scope text was rewritten | `apps/server/src/app.test.ts:1583` |
| SEC-6 | low | cookie tossing / forced logout | fixed | Up to 4 distinct session cookie values are tried in header order. A failure is recorded and cookies are cleared only when none is active. This also applies to `whoami` and the cookie-mutation gate (`apps/server/src/app.ts:299`, `:374`) | `apps/server/src/app.test.ts:1990` |
| SEC-7 | low | global limiter drained by rejected browser traffic | fixed | The header-source middleware now runs before `globalRequestLimitMiddleware` (`apps/server/src/app.ts:637`) | `apps/server/src/app.test.ts:3741` |
| SEC-8 | low | log redaction (SR-24) | fixed | New patterns for `(__Host-)ztab_session=` and OAuth `4/0…` codes. The key pattern now also matches `cookie`, `set-cookie`, `session_id` and `code_verifier` (`apps/server/src/logger.ts:10`, `:13`, `:15`) | `apps/server/src/logger.test.ts:23` |
| SEC-9 | low | preview/pre-state TOCTOU | fixed | Preview rendering captures the state, renders, then captures again. If the two hashes differ the preview is `unavailable` (`core/server/usecases/projects.ts:590`) | `core/server/usecases/projects.test.ts:1174` |
| SEC-10 | low | runtime code tree is owner-equivalent | fixed | The threat model §1, SR-23 and README name the checkout and `node_modules` as owner-equivalent. New doctor check `code.writable` (`core/server/usecases/doctor.ts:81`) | `core/server/usecases/doctor.test.ts:145` |
| SEC-11 | low | supply chain | fixed | `tsx` moved to `dependencies` (`package.json:59`). Overrides added: `handlebars >=4.7.10` and `source-map-js >=1.2.2` (`:96-97`) | `scripts/runtime-dependencies.test.ts:14` |
| M-1 | low | owner-init advisory lock (T-7, M130) | fixed | New Postgres test: two separate handles plus a blocking `LOCK TABLE`. The remediation run applied M130, saw the test fail on `owner_tokens_one_active_idx`, then reverted M130 | `adapters/db/repositories.postgres.test.ts:158` |
| SEC-12 | info | IPv6 host matching | fixed | A helper strips the brackets from IPv6 hosts for Host, Origin, `ZTAB_HOST` and the public origin (`apps/server/src/app.ts:517`, `apps/server/src/composition.ts:383`) | `apps/server/src/app.test.ts:3415` |
| SEC-13 | info | headers and the revision download cap | fixed | CSP `default-src 'self'` and `form-action 'self'`. HSTS is sent only under an https public origin, without `includeSubDomains` (`apps/server/src/app.ts:601`, `:608`, `:612`). The undo path's revision download passes `maxBytes` (`adapters/google/drive-client.ts:500`, `adapters/google/operations/drive/files-metadata.ts:810`) | `apps/server/src/app.test.ts:644`, `adapters/google/drive-client.test.ts:406` |
| M-2 | info | inaccurate `// why:` line | fixed | The comment now points at the test that discriminates (`adapters/db/repository-suite.ts:306`) | covered by M-1 |
| S-1 | medium | owner global bucket drained by forged owner-shaped requests | resolved: owner decision A | Verified owners alone spend the owner bucket (`932dae5`) | `e2e/global-limiter.test.ts` |
| S-3 | medium (raised from low) | `wholeDrive` waiver bypasses the SR-30 shared rule | resolved: owner decision A | Waived auto writes resolve their chains and apply the shared rule unless the audited grant-level `allowShared` (`3f0902d`) | `e2e/drive-writes.test.ts` |
| S-2 | low | same-origin check ignores scheme and port | resolved: owner decision A | Full-origin comparison including public origin (`932dae5`) | `apps/server/src/app.test.ts` |
| S-obs-1 | low | plain `ztab_session` accepted under https | resolved: owner decision A | Ignore and clear plain cookie under https (`932dae5`) | `apps/server/src/app.test.ts` |
| NO-4 | low | authority rows have no integrity protection at rest | resolved: owner decision A | Submit binds executionMode/allowHighRiskAuto onto the project, the executor refuses with approval_invalid/execution_binding_changed, threat model §5 states live-DB write = owner-equivalent, row MACs deferred (`6a1d700`) | `core/server/usecases/executor.test.ts`, `e2e/approval-flow.test.ts` |
| NO-5 | low | a cookie session can rotate and read the owner token | resolved: owner decision A | Rotation requires token authentication (`932dae5`) | `apps/server/src/app.test.ts` |
| NO-6 | info | containment refusal reasons tell the agent things | resolved: owner decision A | Reasons kept; residual recorded in threat model §9 (`3f0902d`) | `core/server/containment.test.ts` |
| A-17 | — | restatement of recorded residuals | rejected | — | — |
| B-8 (gate part) | — | make the full `pnpm audit` a gate | rejected | — | — |
| B-4 (fix variant) | — | verify before consulting the failed-auth bucket | rejected | — | — |

### Test-coverage notes from the closure pass

- SEC-1: the tamper test flips an archive byte instead of rewriting `owner_tokens` or
  `credentials` rows. That is equivalent, because the MAC covers `archiveSha256`.
  `apps/server/src/restore.test.ts` ("accepts an explicitly allowed unsigned backup")
  covers `--allow-unsigned` acceptance and the `unsignedManifest` marker; only the stderr
  warning is unasserted.
- SEC-2/V-1: the timed `re2js` regression covers `(\w+\s?){1,10}`, `(a{1,20})*x`,
  `(a|a){1,40}x`, `(a|aa)+`, `(a+)+`, adjacent-unbounded fixtures and the bounded-repeat
  refusal at `adapters/regex/re2js.test.ts:24` and `:55`. The same file covers
  backreference, lookaround and `\u` rejection (`:45`), the compiled-program-size refusal
  (`:65`), the documented recipient example (`:74`) and the `i` flag (`:88`).
- M-1: the M130 kill was reported by the remediation run. The closure pass did not re-run it.

## Open findings

None.

## Owner decisions

The consolidated, deduplicated list of owner decisions, merged with
`docs/audits/system-audit-2.md` §4, is [`docs/owner-decisions.md`](owner-decisions.md).
The original findings and recommendations below are retained; resolution notes record implemented decisions.

### S-1 (medium): forged owner-shaped requests drain the owner global bucket

This is confirmed, and it is wider than system-audit-2 §4 recorded. `globalRequestBucket`
(`apps/server/src/app.ts`) counts a request in `global_owner_requests_per_minute` before
any verification when it carries any `ztab_session=` cookie value or a well-formed `ztabo_`
bearer. That includes unauthenticated routes such as `/api/health/live`. Both auditors
reproduced it. After about 120 to 130 forged-cookie health requests, a valid owner token
and a valid owner session both get `rate_limited`, and no `owner.auth_failed` is
recorded. PRD v2 §3.25 and threat model §7 currently accept this residual.

Recommendation: accept the mitigation. Run the cheap owner verification (the sha-256 token
lookup or the session-hash lookup) before choosing the bucket. Only a verified owner
principal counts in `global_owner_requests_per_minute`. Unverified owner-shaped requests go
to the general bucket, or to `failed_auth_owner_peer` once they reach auth. Amend §3.25 and
threat model §7. Test: 200 forged-cookie `GET /api/health/live` and 200 forged `ztabo_`
requests, then a valid owner approve and a valid session `whoami` both succeed.

Resolved by owner decision A in `932dae5`: only verified owner requests spend the owner bucket; the forged-request regression is in `e2e/global-limiter.test.ts`.

### S-3 (medium, raised from low): `wholeDrive` waiver bypasses the SR-30 shared rule

Under the waiver there is no `within` constraint. `containmentObligations` therefore yields
none, and the shared rule in `checkChain` never runs. Both auditors ran it. An `auto`
`wholeDrive` credential copied a Doc into a shared folder with no approval (copy is
`riskClass: low`, so `allowHighRiskAuto` was not needed). It also moved a private original
into a shared folder. This is a disclosure that undo cannot reverse, and it contradicts
SR-30.

Recommendation: under the waiver, still resolve the destination parent chain for copy,
create and move, and the target chain for update. Apply the SR-30 shared rule unless the
grant sets an explicit, audited `allowShared`. Add the issuance warning "wholeDrive auto:
shared destinations are refused unless allowShared". Test in `e2e/drive-writes.test.ts`:
a `wholeDrive` auto copy and a `wholeDrive` auto move into a shared folder both fail with
`shared_destination` unless `allowShared` is set. Keep SR-18 until this is decided: no
`auto` Drive credential against the real Drive.

Resolved by owner decision A in `3f0902d`: under the waiver, `auto` writes resolve their target and destination chains and are refused below a shared folder unless the grant sets the audited grant-level `allowShared`; issuance warns `containment_waiver_auto` (`e2e/drive-writes.test.ts`).

### S-2 (low): same-origin check ignores scheme and port

`sameOriginAllowed` compares only the Origin hostname. A cookie mutation with no
`Sec-Fetch-Site` and an Origin of `http://127.0.0.1:<other port>`, `https://127.0.0.1` or
`http://localhost:1` passes. Auditor B got a 200 on `POST /api/audit/verify`. Browsers that
send `Sec-Fetch-Site` are still stopped.

Recommendation: accept. Compare scheme, host and port against the server's own origins
(`http://<allowed host>:<ZTAB_PORT>`, using the SEC-12 host normalisation) and
`ZTAB_PUBLIC_ORIGIN`. Test: a cookie POST with Origin `http://127.0.0.1:<ZTAB_PORT+1>` and no
`Sec-Fetch-Site` returns 403, and the same-port Origin returns 2xx.

Resolved by owner decision A in `932dae5`: scheme, host and port must match the server or configured public origin (`apps/server/src/app.test.ts`).

### S-obs-1 (low): plain `ztab_session` accepted under an https public origin

Under an https `ZTAB_PUBLIC_ORIGIN`, a plain `ztab_session` cookie is still accepted
alongside `__Host-ztab_session`, so a same-host service can toss one. SEC-6 removes the
forced-logout effect, but the plain-name fallback is still a weaker cookie than `__Host-`.

Recommendation: accept. Under an https public origin, honour only `__Host-ztab_session`;
ignore and clear a plain `ztab_session`. Test: under https, a valid session presented as a
plain `ztab_session` is not accepted.

Resolved by owner decision A in `932dae5`: https accepts only the host-prefixed cookie and clears a plain cookie (`apps/server/src/app.test.ts`).

### NO-4 (low): authority rows have no integrity protection at rest

`owner_tokens.token_hash`, `owner_sessions` and the credential rows (`execution_mode`,
`allow_high_risk_auto`, grants, `secret_hash`) are stored as plaintext with no
authentication. The executor reads `executionMode` from the live credential row. Anyone
who can write the live database without the master key can therefore mint an owner token
or flip a credential to `auto`, including for projects that were already submitted.
Under SR-23 such a writer is already owner-equivalent. SEC-1 closes the backup path.

Recommendation: bind `executionMode` and `allowHighRiskAuto` onto the project at submit,
and refuse execution when the live credential disagrees. Defer per-row HMAC tags under an
HKDF key, because they would need re-tagging on key rotation. Amend threat model §5 to say
that write access to the live database, or to Postgres as the DB role, is
owner-equivalent.

Resolved by owner decision A in `6a1d700`: binding at submit plus executor refusal; per-row MACs deferred (`e2e/approval-flow.test.ts`).

### NO-5 (low): a browser cookie session can rotate and read the owner token

`POST /api/owner/token/rotate` accepts a cookie session. It returns the new permanent owner
token in JSON and revokes the old token and every session. So a web-session compromise
(XSS, or a stolen cookie within its 12 h lifetime) becomes a permanent owner token and
locks the owner out until `owner:reset` is run. PRD v2 §3.16 grants rotation to any owner
principal.

Recommendation: allow rotation only for `via: token` owner principals and return
`forbidden` to cookie sessions. The only client today is `ztab owner rotate`; the web UI has
no rotate action. Amend the §3.16 route-table row. Test: a cookie-session rotate is
forbidden, and a token rotate still works.

Resolved by owner decision A in `932dae5`: only token-authenticated owners may rotate (`apps/server/src/app.test.ts`).

### NO-6 (info): containment refusal reasons tell the agent things

For an agent-supplied Drive id, the `constraint_violation` reasons distinguish four cases:
unresolved, outside containment, shared-drive or multi-parent, and shared. An agent that
holds ids it saw in readable mail learns facts beyond its grant. PRD v2 §3.19 specifies
these distinct reasons.

Recommendation: keep the reasons. The agent must already hold a high-entropy Drive id, and
what it learns is coarse. Record this as a residual in threat model §9, next to "Drive
search is not an oracle". If the owner prefers secrecy, collapse every non-shared refusal
to `outside_containment` for agents, and keep the detail in the audit payload and the owner
views.

Resolved by owner decision A in `3f0902d`: the distinct reasons stay and the residual is recorded in threat model §9 next to "Drive search is not an oracle".

## Rejected findings

- **A-17**: not a defect. It restates recorded spec decisions and residuals: SR-12 (reads
  continue under the kill switch), SR-25a (the owner bucket is consulted after
  verification, with 256-bit secrets), the U-3 and U-19 residuals, C-4 (pending in
  system-audit-2 §4) and T-7 (covered by M-1). A kill-switch level that stops reads would
  be a new feature and can be raised separately.
- **B-8, gate part**: merged into SEC-11. Making the full `pnpm audit` a gate contradicts
  the recorded policy that dev-only advisories are accepted (threat model "Out of scope";
  2026-09-24 A-20). The real gap was that the production runtime sat outside `--prod`, and
  moving `tsx` into `dependencies` fixes that.
- **B-4, fix variant**: merged into SEC-5. Its "verify first, then consult the bucket" fix
  would run scrypt for every forged bearer and remove the CPU cap that 2026-09-24 A-14 put
  in place. SEC-5 uses A-5's lookup-first variant instead.

## Gate results

The independent verification run on `240a2dc` ran each gate once, one at a time, behind
the load guard:

| gate | result |
|---|---|
| `git status --short` | clean before and after |
| `pnpm install --frozen-lockfile` | exit 0, lockfile up to date |
| `pnpm run check` | exit 0. Typecheck, ESLint, lock-lint, dependency-cruiser, knip and vitest with coverage were green. `e2e:web` passed 8 of 8 Playwright specs. `pnpm audit --prod` found no known vulnerabilities |
| `pnpm run smoke` | PASS (46.1 s): setup-code bootstrap, doctor, live backup, signed webhooks, offline restore verify, unauthorized taxonomy, approval lifecycle, Drive lifecycle, ledger invariants |
| `pnpm run test:postgres` | 43 of 43 passed, including the new M-1 test |
| comment check of the fix diff | no comment that describes what the code does |

The V-1 verification run on `6c81a04` also ran each gate once, one at a time, behind the
load guard:

| gate | result |
|---|---|
| `git status --short` | clean before and after |
| `pnpm run check` | exit 0. Typecheck, ESLint, lock-lint, dependency-cruiser, knip and vitest with coverage were green |
| `pnpm run smoke` | PASS |
| `pnpm run test:postgres` | 43 of 43 passed |
| timed pattern probe | bounded; the V-1 catastrophic fixtures completed under the probe timeout |

No lint rule, gate or coverage threshold was weakened.

## Residual risks

- **The needs-owner items** were all decided by the owner (option A, 2026-11-08) and
  implemented in `932dae5`, `3f0902d` and `6a1d700`; see `docs/owner-decisions.md`. S-3 is
  closed, so SR-18 (tasks/prd-zero-trust-ai-bridge.md:1488) no longer depends on it; its US-033 gate
  still stands: no `auto` Drive credential against the real Drive before the deferred audit
  (`docs/audits/system-audit-2.md` §9, action 1).
- **The SEC-6 candidate cap of 4.** A same-host service that tosses four or more distinct
  `ztab_session` values on paths matching a route can push the valid cookie past the cap,
  which brings the forced logout back for that route. This was reasoned from the code and
  not probed. S-obs-1 plus https removes the plain-cookie variant.
- **The SEC-5 residual.** A process that knows a credential id can still fill that
  credential's `failed_auth_credential` bucket and throttle it.
- **SEC-10 scope closed.** The doctor's `code.writable` check resolves the runtime code
  root from the server module location, so a service started from another directory checks
  the executed tree. Keeping that tree inaccessible to agent uids remains a deployment rule.
  Both service templates set `UMask=0077` (launchd `Umask` 63); the data directory is `0700`.
- **SEC-3 against real Gmail.** Whether real Gmail accepts `TRASH`/`SPAM` through `modify`
  is not confirmed (an OA step). The bridge now refuses it either way.
- **File-permission checks.** The owner-token-file and webhook-secret-file checks use
  `stat`, which follows symlinks. The webhook secret check verifies no uid. The token check
  warns when the parent directory is writable by other uids or owned by a uid other than
  the current uid or root.
- **Production dependency advisory.** Zod was raised from `^4.4.3` to `^4.6.7` after
  `pnpm audit --prod --audit-level=high` reported GHSA-mrhx-c7xc-m3w5
  (CVE-2023-54404, excessive memory use while validating oversized collections).
- **Remaining dev-only advisories**: vitest 3 and tinypool, braces (no patched release),
  smol-toml. They fall under the existing dev-only policy.
- **Earlier residuals still apply** (`docs/security-audit-2026-09-24.md`,
  `docs/audits/system-audit-2.md` §7): anyone who can read the data directory, the env file
  or the owner token file is owner-equivalent, and so now is anyone who can write the runtime
  code tree. Also: host-only HTTP cookies, an anchor only as strong as where it is stored,
  agent-chosen words in a validated recipient's local part (U-19), and copy into shared
  folders under approval as a deliberate disclosure channel (U-3).
