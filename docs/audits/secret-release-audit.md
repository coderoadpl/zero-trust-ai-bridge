# Secret release audit (Phase 12)

Audited tree: branch `secret-release` at `8cdf4a0` (the end of Phase 11, US-073 to US-080).
Remediation, its verification and this closure: `8cdf4a0..1a3f9c2`, 33 commits, 61 files
changed; `200f488` then corrected one statement of the threat model (section 8, "threat model
current"). Normative source: `tasks/prd-zero-trust-ai-bridge-v4.md` (§3.47 to §3.61, §5, FR-91 to
FR-99, SR-44 to SR-50, M26 to M29). Layer rules and gates: `CLAUDE.md`. No real secret and no
real third-party host was used; the bridge ran on its fake adapters, PGlite and a throwaway
Postgres.

This report gates switching release on for any instance other than the test cluster (PRD v4 §5,
owner action OA-21).

## 1. Scope and method

**Scope** is the focus list of PRD v4 §5: every path to a value other than `collect`; the order
and completeness of the collect re-checks; lease opening and ending; approval binding; existence
hiding of profile names; the empty-grant credential; logging of the collect body; the CLI's
handling of the value (environment of the child, temporary file lifetime, signals, `--json` on
stderr); and the twelve mutation probes of §5 (section 5).

**Find and judge (at `8cdf4a0`).** Four auditor roles, each independent of the implementing
agent, read the tree; the test-quality role also ran mutants one at a time in a mutation
worktree, each reverted before the next:

- **Security**: the §5 focus list.
- **Security, second voice**: the same list from another model family (see below).
- **Correctness**: the data model, the lifecycle against PRD §3.48 to §3.51, the transactions of
  PRD §8, the G17 and G18 records and the pointers of the story logs.
- **Test quality and mutation probes**: the twelve probes of §5 as 34 mutants and 53 mutants of
  the audit's own (87 rows in the offline audit mutation table).

An arbiter merged duplicates, set the final severity and gave every item a disposition. It
judged 52 raw findings (12 security, 10 second voice, 8 from the partial cross-family unit, 10
correctness, 12 test quality), the six surviving mutants and the three findings US-080 carried
over, into 20 accepted findings, N-1 to N-20 (3 high, 12 medium, 5 low, none critical), and 2
rejections. Four accepted findings needed the owner (N-8, N-9, N-15, N-17); the owner's standing
recommendation decided each (section 4).

**The second model family.** The gpt-6.1-sol security unit stopped early: one of its own
discovery probes failed against its fixture, and it returned a partial result, marked failed,
with eight findings (six high, two medium; areas: a revocation racing a collect, a grant changed
during an approval, the collect's time of check, grant changes and the binding, the rendered
binding, the owner CLI approval, agent discovery, retention). Its role was redone on
claude-opus-5-5. The arbiter judged the eight partial findings beside the others; they are among
the sources of N-1, N-2, N-5, N-7, N-8 and N-9 and of one rejection (section 3). What this leaves
uncovered: no complete security pass of another model family over the whole focus list at
`8cdf4a0`, and none over the remediation delta, whose every verification ran on claude-opus-5-5
and every ruling on claude-fable-5-2. Another model family took part in the gate repairs GATE-1
and GATE-2 (gpt-6.1-sol) and in this closure (section 4.7). The gates of every wave ran on
grok-4.7; they run the gate commands and review nothing.

**Remediation (three fix waves).** Fix wave 1 closed N-1 to N-20 in three groups, one commit per
finding, each with a regression test seen failing before the fix. Its `check` gate was red on
one test that the N-4 fix made stale; the gate repair GATE-1 fixed it. Wave 2 closed the two
findings of the verification of wave 1 (O-1, O-2), and wave 3 the three of the verification of
wave 2 (Q-1 to Q-3) plus the orchestrator's item D-1 (the test cluster manifest); its `check`
gate was red on the M28 record test, which the gate repair GATE-2 fixed. The choices made while
fixing are the "Phase 12 audit" entries 1 to 29 of `docs/secret-release-decisions.md`. Rulings
that closed a class of findings rather than the reported cases:

| ruling | class it closes | findings |
|---|---|---|
| one global lock order (profile, credential, secret, grant, release, then the audit lock), the clock read after the locks, a conditional lease update | every interleaving of approve, collect or request with an owner write on Postgres | N-2 |
| one lease length, `releaseLeaseLength(grant, limits)`, for the lease opened, the card and the hash, mapped once in `releaseBindingOf` | a lease longer than the bound in force or than the card showed | N-3, O-1, Q-3 |
| every trusted field of the card and of the CLI detail is bound by the stored hash, or sits in the group marked not part of the approval, or stands on a card that says the binding moved and offers no approval | every owner or operator change between request, render and approve | N-8, O-1, Q-1 |
| an owner switch turned off and on between approval and collect leaves no collectable release | grant removal and release mode | N-7 |
| the server switch refuses every agent release route, checked by a route matrix generated from `API_ROUTE_DOCS` | agent release routes, including later ones | N-4 |
| the `insecure_server` check sits in `withClient` for every `ztab release` command | release commands, including later ones | N-11 |

**Verification of each wave.** After wave 1 (with GATE-1), after wave 2 and after wave 3 (with
GATE-2), a verifier took each fix out (a revert or a hand mutant) and ran its regression test
(section 5.3), and read the delta; the arbiter judged what it found. Wave 1's verification
accepted O-1 (medium) and O-2 (low) and rejected one item; wave 2's accepted Q-1 (medium), Q-2
and Q-3 (low); wave 3's accepted S-1 and S-2 (both low) and rejected one item. No verification
accepted anything critical or high.

**Closure (at `75d406c..1a3f9c2`).** S-1 (`4b4d824`) and S-2 (`1a3f9c2`) were closed without a
verification unit of their own (section 4.8). The mutation probes were re-run at `1a3f9c2`
(recorded in the offline closure mutation table, 90 rows, with three
listed mutants added for the shared guards the fixes introduced); no mutant survived, and four
listed mutants are equivalent (sections 4.10 to 4.13), so no test was added. This report and the
threat model correction `200f488` followed.

**Final read (at `2186716`).** An independent final read of the branch before its merge (run
`wf_11c43c73-89f`, claude-fable-5-2) ruled it mergeable: nothing critical or high open, and the
four "Done when" clauses of PRD v4 §5 hold. It found five low findings, F-1 to F-5, which a judge
ruled real; their fix wave changed only `e2e/phase11-record.test.ts` and documents, fixed F-1,
F-2 and F-5, closed F-4 in the documents and left F-3 unfixed under the orchestrator's stop rule
(section 2, "Findings of the final read"; sections 4.14 and 4.15).

| run | at | units, as served | result |
|---|---|---|---|
| Phase 12 audit | `8cdf4a0` | security, correctness, test quality and mutation probes: claude-opus-5-5; security second voice: gpt-6.1-sol, stopped early with a partial result, redone on claude-opus-5-5; arbiter: claude-fable-5-2 | 20 accepted (3 high, 12 medium, 5 low), 2 rejected |
| fix wave 1 | `8cdf4a0..89654de` | three fix units: claude-opus-5-5; gates: grok-4.7 | N-1 to N-20 fixed; `check` red |
| gate repair and verification of wave 1 | `89654de..6216cab` | GATE-1: gpt-6.1-sol; gates: grok-4.7; verification: claude-opus-5-5; arbiter: claude-fable-5-2 | gates green; O-1, O-2 accepted, one rejected |
| fix wave 2 | `6216cab..8ceda3d` | fix: claude-opus-5-5; gates: grok-4.7; verification: claude-opus-5-5; arbiter: claude-fable-5-2 | gates green; Q-1, Q-2, Q-3 accepted |
| fix wave 3 | `8ceda3d..2cb7bbd` | fix: claude-opus-5-5; gates: grok-4.7 | Q-1 to Q-3 and D-1 fixed; `check` red |
| gate repair and verification of wave 3 | `2cb7bbd..75d406c` | GATE-2: gpt-6.1-sol; gates: grok-4.7; verification: claude-opus-5-5; arbiter: claude-fable-5-2 | gates green; S-1, S-2 accepted, one rejected |
| closure | `75d406c..1a3f9c2`, then `200f488` and this report | S-1, S-2, the mutation probes and kill tests: gpt-6.1-sol; this report and the threat model check: claude-opus-5-5; final gates: the first run (at `6cd22d1`) a grok-4.7 unit, the later runs started by the gate scripts without a model | S-1, S-2 fixed; 86 killed, 4 equivalent, 0 survived |
| final read | `2186716` | final read: claude-fable-5-2 (run `wf_11c43c73-89f`) | mergeable = yes; no critical or high; five low findings F-1 to F-5 |
| fix wave of the final read | after `2186716` | fix: claude-opus-5-5; gates: the first run a grok-4.7 unit, the green `check` started by the gate scripts without a model; no verification unit ran, the orchestrator (claude-fable-5-2) read the test change | F-1, F-2, F-5 fixed; F-4 documented; F-3 pending (4.14) |

## 2. Findings

Status values: `fixed` means a commit closed the finding and the next verification confirmed it
with the fix taken out (section 5.3); `fixed, remainder in X` means the verification found the fix
partial and finding X carried the rest; `fixed in the closure` means a commit of this closure
closed it with no verification unit after it (section 4.8); `needs owner` and `listed` point to
the subsection of section 4 that holds the decision for the owner's acceptance. No finding of
this table is open; the findings of the final read have a table of their own below it. Commits
and test files refer to the tree at `1a3f9c2`.

| id | severity | area | status | fix commit | regression test file |
|---|---|---|---|---|---|
| N-1 | high | approval binding (owner CLI) | fixed | `0285644`, `ddf25de` | `apps/cli/src/release-commands.test.ts` |
| N-2 | high | transactions: approve and collect decide on facts read before or without locks | fixed; bounded proof listed (4.5) | `94ce507` | `adapters/db/release-transactions.postgres.test.ts` |
| N-3 | high | leases: upper bound | fixed, remainder in O-1 | `1a6d1d0` | `adapters/db/release-lease-bound.test.ts`, `core/domain/release.test.ts`, `core/server/usecases/doctor.test.ts`, `adapters/db/migration-backfill-suite.ts` |
| N-4 | medium | server switch scope | fixed | `53ea7a1` | `apps/server/src/release-lifecycle.test.ts` |
| N-5 | medium | retention of claim and report | fixed | `d5bcc35` | `adapters/db/release-repository-suite.ts` (through `adapters/db/repositories.test.ts` and `adapters/db/repositories.postgres.test.ts`) |
| N-6 | medium | G17 invariant, lease half (M26) | fixed | `3e417a0` | `adapters/db/seed.test.ts` |
| N-7 | medium | approved release survives a grant removal | fixed | `b433869`, `fdb91b2` | `adapters/db/release-repository-suite.ts`, `adapters/db/seed.test.ts` |
| N-8 | medium | approval binding: labels shown but not bound | fixed (option B), remainder in O-1; needs owner (4.1) | `eb1bf3f` | `apps/cli/src/release-commands.test.ts`, `apps/web/src/releases-page.test.tsx` |
| N-9 | medium | agent discovery: `releaseMode` in `GET /api/registry/secrets` | fixed (option 1); needs owner (4.2) | `4485fe5`, `8f526d5` | `apps/server/src/release-mode.test.ts`, `apps/cli/src/release-commands.test.ts`, `e2e/release-docs.test.ts` |
| N-10 | medium | existence hiding: agent view of a release | fixed | `70d7816` | `apps/server/src/release-lifecycle.test.ts`, `core/contract/release-lifecycle.test.ts`, `apps/cli/src/release-run.test.ts` |
| N-11 | medium | CLI `insecure_server` on owner release commands | fixed | `ee0a098` | `apps/cli/src/release-commands.test.ts` |
| N-12 | medium | G18 planted-value test: server log surface | fixed | `5a33eb5` | `apps/server/src/release-lifecycle.test.ts` |
| N-13 | medium | `insecure_server`: loopback predicate | fixed (test only) | `7af1d77` | `apps/cli/src/release-run.test.ts` |
| N-14 | medium | executable re-check after the wait | fixed (test only) | `133b438` | `apps/cli/src/release-run.test.ts` |
| N-15 | medium | M28 record (US-080) | fixed (PRD amendment); needs owner (4.3) | `1f53166` | `e2e/phase11-record.test.ts` |
| N-16 | low | existence hiding: request timing | fixed | `6ecd4af` | `adapters/db/release-lease-bound.test.ts` |
| N-17 | low | spec consistency: PRD §3.47 row 1 | fixed (PRD amendment, no code change); needs owner (4.4) | `05a0d16` | `e2e/release-docs.test.ts` |
| N-18 | low | threat model §13 row 1 and its test | fixed | `89654de` | `e2e/release-docs.test.ts` |
| N-19 | low | collect output: version fallback | fixed | `0201bb7` | `core/server/usecases/release-lifecycle.test.ts` |
| N-20 | low | M28 record test (US-080) | fixed | `17e0840` | `e2e/phase11-record.test.ts` |
| GATE-1 | medium | gate repair: the G8 principal matrix ran with the release switch off after N-4 (source: the gate run at `89654de`) | fixed | `6216cab` | `apps/server/src/app.test.ts` |
| O-1 | medium | the lease length shown is not bound against a bound change between render and approve | fixed, remainder in Q-1; listed (4.6) | `766d51c` | `adapters/db/release-lease-bound.test.ts`, `apps/cli/src/release-commands.test.ts`, `apps/web/src/releases-page.test.tsx` |
| O-2 | low | US-075 decision 6 stale after N-1 | fixed (documentation) | `8ceda3d` | none: documentation only |
| Q-1 | medium | after a change between request and render the card shows trusted labels the stored hash does not bind | fixed; listed (4.6) | `01a3918` | `adapters/db/release-lease-bound.test.ts`, `apps/web/src/releases-page.test.tsx`, `apps/cli/src/release-commands.test.ts` |
| Q-2 | low | decisions entries 1 and 7 overstate what rendering again does | fixed (documentation), remainder in S-1 | `c84fa44` | none: documentation; the behaviour is pinned by `adapters/db/release-lease-bound.test.ts` |
| Q-3 | low | the N-8 suites model the binding in the test | fixed | `b2d6ab9` | `core/domain/release.test.ts`, `apps/cli/src/release-commands.test.ts`, `apps/web/src/releases-page.test.tsx` |
| D-1 | low | the test cluster manifest does not set the release switch (source: orchestrator) | fixed; listed (4.9) | `2cb7bbd` | `scripts/deploy-test-cluster.test.ts` |
| GATE-2 | low | gate repair: the M28 record test red after D-1 (source: the gate run at `2cb7bbd`) | fixed; listed (4.9) | `75d406c` | `e2e/phase11-record.test.ts` |
| S-1 | low | decisions entry 6 stale after Q-1 | fixed in the closure (documentation; 4.8) | `4b4d824` | none: documentation; the behaviour is pinned by `apps/cli/src/release-commands.test.ts` |
| S-2 | low | the reason `release_binding_changed` is asserted nowhere | fixed in the closure (test only; 4.8) | `1a3f9c2` | `apps/cli/src/release-commands.test.ts` |

The table has 30 rows: N-1 to N-20, the two gate repairs GATE-1 and GATE-2, the orchestrator's
item D-1, and the seven findings the verifications accepted (O-1, O-2, Q-1, Q-2, Q-3, S-1, S-2).
By severity: 0 critical, 3 high (N-1, N-2, N-3), 15 medium and 12 low. No row is open.

### Findings of the final read

The final read at `2186716` (section 1) found five low findings; the judge accepted all five and
rejected none. Status values: `fixed` means a commit of its fix wave closed it, `documented` that
the documents now say what the code does and the code stays, `pending` that it waits for the
owner's acceptance in the named subsection of section 4.

| id | severity | area | status | commit | where |
|---|---|---|---|---|---|
| F-1 | low | the two diff cases of the M28 record test had no end condition and would turn `check` red after the merge | fixed | `f9586cb` | `e2e/phase11-record.test.ts`; decisions Phase 12 audit entry 30 |
| F-2 | low | the final gate row of section 7 and the runs table misstated the closure's gate runs | fixed | `93e0988` | sections 1 and 7 of this report |
| F-3 | low | the agent views of a release carry `bindingHash`, so a device can print a ready approve command | pending (4.14) | `e59187b` (report and decisions entry 6 only) | follow-up K-4 |
| F-4 | low | the per-grant daily bucket bounds collects, not requests that are never collected | documented; pending (4.15) | `4a679f6`, `f6cf74c` | `docs/threat-model.md` §13 and residual 18, PRD v4 §3.47; follow-up K-5 |
| F-5 | low | sections 4.10 to 4.13 had no revert phrase | fixed | `34eac9e` | section 4 of this report |

### High findings

- **N-1 (high).** `ztab release approve <id>` fetched the release and at once posted that
  response's `bindingHash`, so the hash bound whatever the server held at that instant, not
  anything the owner saw, and for a lease grant the same call opened the lease unseen; `ztab
  release pending` printed summaries only. Now the CLI sends an approval only with `--hash` of a
  reviewed binding (one request; a stale hash is `approval_invalid`, exit 22) or, on a terminal,
  after it printed the banner and the full binding and the owner answered `y`; a `--json` or
  non-terminal call without `--hash` is refused locally with `hash_required` before any request,
  and `ztab release pending` prints every binding in full.
- **N-2 (high).** Approve locked only the release row and read profile, grant and secret with
  plain selects, and its lease update did not depend on the grant's state, so on the Postgres
  driver an owner change committing in between was overwritten: a lease longer than the grant now
  allowed, a lease surviving a lowered mode, or a grant row that no longer parsed and broke every
  later grant write. Collect and the owner writes also took their locks in opposite orders
  (deadlocks) and read the clock before waiting. Now every release transaction locks profile,
  credential, secret, grant and release in one global order and only then the audit lock, reads
  the clock after its locks, builds its view from the locked rows, and opens a lease with a
  conditional update that must change exactly one row.
- **N-3 (high).** `ZTAB_RELEASE_MAX_LEASE_SECONDS` was checked only when a grant was written;
  an approval opened the grant's stored length, so after the operator lowered the bound the next
  approval still opened the longer lease and a running lease was not cut. Now an approval opens
  `min(grant.leaseSeconds, bound)`, a lease counts as live only while less than the current bound
  has passed since its opening (new column `release_grants.lease_opened_at`, migration `0021`
  with a backfill), and doctor names lease grants longer than the bound. O-1 and Q-1 then bound
  the length shown on the card to the one the hash covers (section 4.6).

No path was found, by the audit or by any of its verifications, on which a secret value leaves
the bridge without the server switch, the secret's release mode, a grant of the profile and the
owner's approval or a lease an approval opened: the arbiter of the audit states it, and none of
the three verifications accepted a finding on which a value leaves (the arbiter of wave 2 notes
that on a stale binding no lease opens and no value leaves).

## 3. Rejected

| id | stage | reason |
|---|---|---|
| Q50 (with T-7) | audit | A false survivor: `core/server/usecases/release-profiles.test.ts` calls `releaseHealthFacts` with an `arg` profile and asserts its lists with `toEqual`, which fails under the mutation, and the auditor had not run that file (the closure probe confirms the kill, section 5.2). |
| V-4, the remaining claims (partial cross-family unit) | audit | By the PRD and a recorded decision, not a defect: §3.49 binds the grant mode only, §3.51 lists no other grant change among the lease-ending causes, the code already ends a lease on a mode or length change, an approval after a re-grant is a fresh owner act on an identical binding, and collect re-checks that the grant is present and its mode admitted; the part that stands is N-7. |
| V-2 | verification of wave 1 | The GATE-1 line is a pure addition to the setup of the v3 G8 matrix, read only by the release routes this branch added, changes no v3 expectation and is recorded in decisions entry 23, so it is not a second exception to G19. |
| V-1 | verification of wave 3 | The live test cluster ConfigMap indeed lacks the switch, but the live instance runs an image of `main` with no release code, and a deployment of this branch applies the ConfigMap in the same step, as decisions entry 29 and `docs/ops/test-server.md` already say. |

## 4. Pending owner acceptance

The owner's standing instruction of 2026-11-20 is that where a document recommends an answer, the
recommendation is taken as the decision, recorded with a phrase that reverts it, and listed for
his acceptance afterwards. Every entry from 4.1 to 4.9 is such a decision, and 4.10 to 4.13 rest
on the orchestrator's ruling that the four mutants are equivalent; the revert phrase is printed
verbatim, in Polish (one phrase for 4.10 to 4.13). Subsections 4.1 to 4.4 are also the four
findings the arbiter marked needs owner (N-8, N-9, N-15, N-17). Subsections 4.10 to 4.13 are the
four listed mutants that are not killed at `1a3f9c2`. No finding of the table of section 2 is
open, so none of them is listed on that ground. Subsection 4.14 is F-3, a low finding of
the final read left unfixed under the orchestrator's stop rule, and 4.15 is F-4, a low finding of
the final read closed in the documents only; both are pending the owner's acceptance.
Only the owner fills the acceptance lines.

### 4.1 N-8: a release gives the value current at its collect; version and pool are shown outside the trusted lane

- **What was done.** Option B of the audit. The approval card's trusted lane shows only what the
  binding hash covers (device credential, profile, secret name, target, executable, fixed
  arguments, effective mode, the lease, the hash). The secret's pool and current version, and the
  request and expiry times, sit in a separate group "Shown for information, not part of the
  approval", whose version line says the device receives the version current at its collect; the
  CLI detail prints them as `not approved: pool` and `not approved: version`. Nothing new joins
  the binding, so a rotation, rollback or pool move between render and approve leaves the
  approval valid and the collect returns the version current then.
- **Why.** The arbiter's recommendation: only the owner can rotate or move a secret, so binding
  them stops no attacker of the threat model and costs a stored request-time version plus a new
  failure for `kubectl` and `git` flows after every rotation; the card becomes honest at once.
- **Alternative.** Option A: bind the secret version (and pool) into the approval, so a rotation
  between approval and collect invalidates the approval.
- **Where.** `apps/web/src/releases-page.tsx`, `apps/cli/src/release-input.ts`,
  `core/contract/routes.ts`, PRD v4 §3.55; `docs/secret-release-decisions.md` Phase 12 audit
  entry 7; commit `eb1bf3f`.

Accepted by: ____ on ____

### 4.2 N-9: an agent sees releaseMode of a releasable secret in secrets available

- **What was done.** Option 1 of the audit. `secretsAvailableOutputSchema` gains an optional
  `releaseMode`, written only for a secret whose mode is not `off`, so an `off` secret serializes
  exactly as in v3; `ztab secrets available` appends `release: <mode>` to a releasable secret's
  line. The allowed field set of the v3 test `core/contract/routes.test.ts` is widened by exactly
  `releaseMode`, recorded as the single exception to G19.
- **Why.** PRD v4 §3.53 asks for the field so that an agent using a secret over HTTP knows that
  devices may hold its value; the change to the v3 test is one word.
- **Alternative.** Keep the v3 field set and leave agents untold that devices may hold the value.
- **Where.** `core/server/usecases/secrets.ts`, `core/contract/routes.ts`,
  `core/contract/routes.test.ts`, `apps/cli/src/secret-input.ts`, `docs/agents/README.md`;
  decisions entry 10; commits `4485fe5`, `8f526d5`.

Accepted by: ____ on ____

### 4.3 N-15: PRD v4 §3.61 amended with E rows for the shared files changed outside it, M28 = 0

- **What was done.** Option 1 of the audit. PRD v4 §3.61 gains rows E48 to E53 for the eleven
  shared files that `docs/phase11-m28-record.md` listed outside every E row and for
  `eslint.config.js`, which N-12 changed; the record moves them inside the E rows and states
  M28 = 0, which `e2e/phase11-record.test.ts` pins. This is an edit of the owner's document made
  without him (E54 is section 4.9).
- **Why.** Every one of those files has a stated reason that follows from an accepted story, as
  v3 §3.45 gained rows in Phase 9.
- **Alternative.** Leave §3.61 as written and record M28 = 11 as a missed target.
- **Where.** `tasks/prd-zero-trust-ai-bridge-v4.md` §3.61 and US-080,
  `docs/phase11-m28-record.md`, `e2e/phase11-record.test.ts`; decisions entry 20; commit
  `1f53166`.

Accepted by: ____ on ____

### 4.4 N-17: PRD v4 §3.47 row 1 amended to the order of checks the code runs

- **What was done.** The row said release mode `off` refuses "before any other check". It now
  names the checks the code runs first, in their order: at request the kill switch, the server
  switch, the grant check (one answer for an unknown and an ungranted name) and the `clientRef`
  replay; at collect the switches, the release status, the credential, the grant, the lease of a
  lease release, the profile and the secret's revocation. No code changed; `e2e/release-docs.test.ts`
  pins both sequences, and threat model §13 row 1 carries the same text (N-18).
- **Why.** All four auditors found the code's order the safer one: checking the mode first needs
  the profile resolved before the grant and would tell an ungranted credential which profile names
  exist.
- **Alternative.** Change the code to check the release mode first, which would reveal profile
  names to an ungranted credential.
- **Where.** `tasks/prd-zero-trust-ai-bridge-v4.md` §3.47; decisions entry 21; commit `05a0d16`.

Accepted by: ____ on ____

### 4.5 N-2: the interleaving proof is a bounded generated test on the Postgres lane, not an exhaustive one

- **What was done.** `adapters/db/release-transactions.postgres.test.ts` plays each of approve,
  collect and request against each of the 15 owner writes the arbiter named, three ways: the write
  committing while the transaction waits on its first lock (both shown to be queued), the write
  first, and the transaction first. Results and final rows must equal one of the two serial
  orders, nothing may throw or end `internal`, and every `release_grants` row must parse; two more
  cases show that approve and collect read the clock after their locks. With the N-2 production
  files put back, 46 of the lane's 133 tests failed.
- **What was left.** The arbiter's property asked for a pause at every statement boundary of the
  transaction. The test does not pause there; decisions entry 4 argues that once a transaction
  holds every row it decides on, in the global order, no later statement of it can observe a
  concurrent write.
- **Alternative.** An exhaustive interleaving test of every pair of transaction and owner write at
  every lock point, at the cost of a much longer `test:postgres` gate.
- **Where.** `adapters/db/release-transactions.postgres.test.ts`, `adapters/db/release-repository.ts`
  `lockInOrder`; decisions entries 3 and 4; commit `94ce507`.

Accepted by: ____ on ____

### 4.6 O-1 and Q-1: the approval binds the clamped lease length; a pending release whose binding moved after the request cannot be approved and the device requests again

- **What was done.** The binding hash covers `releaseLeaseLength(grant, limits)`, the lease length
  clamped to `ZTAB_RELEASE_MAX_LEASE_SECONDS`, at the request and at the recomputation of the
  approval, through one `core/domain` function, `releaseBindingOf`; the lease the approval opens
  comes from the same call. The owner's release detail carries `bindingCurrent`; when a grant
  write, a release mode change or a restart with another bound moved the binding after the
  request, the web card says so, disables Approve and shows no lease, `ztab release pending`
  prints no approve command for it, and the terminal path of `ztab release approve` refuses it
  locally with `approval_invalid` (`release_binding_changed`, exit 22). The server refuses such an
  approval with `approval_invalid` (`release_hash_mismatch`), the release stays pending and no
  lease opens; it stays unapprovable until it expires or the bound returns, and the device
  requests again. There is no migration, so a release left pending across such a change is
  refused with `approval_invalid`.
- **Why.** PRD v4 §3.55 lists the length of the lease the approval would open among the trusted
  labels bound by the hash; before O-1 a raised bound between render and approve opened a longer
  lease than the card showed, and before Q-1 the card offered an approval that could never
  succeed.
- **Alternative.** Bind the stored grant length and accept that a changed
  `ZTAB_RELEASE_MAX_LEASE_SECONDS` alters the lease an already rendered approval opens.
- **Where.** `core/server/usecases/release-lifecycle.ts` `releaseBindingHash`, `boundGrant`,
  `releaseDetail`; `core/domain/release.ts` `releaseBindingOf`; `apps/web/src/releases-page.tsx`;
  `apps/cli/src/release-approve.ts`, `apps/cli/src/release-input.ts`, `apps/cli/src/cli.ts`;
  decisions entries 24, 26, 27 and 28; commits `766d51c`, `b2d6ab9`, `01a3918`, `c84fa44`.

Accepted by: ____ on ____

### 4.7 The second security auditor of another model family did not take part in the audit itself

- **What was left.** PRD v4 §5 asks for two security auditors of different model families. The
  gpt-6.1-sol security unit returned nothing usable as a full pass: it stopped early on a failing
  probe of its own and returned a partial result of eight findings, which the arbiter judged; an
  Opus unit redid its part (section 1). The stronger cross-family model was not available to this
  host. Another model family did take part in the gate repairs GATE-1 and GATE-2 and in the
  mutation probes and kill tests of this closure; every verification and ruling of the
  remediation ran on Claude models.
- **Alternative.** Repeat the security audit with a cross-family auditor once one is available,
  before release is switched on for any instance other than the test cluster.
- **Where.** The runs table of section 1; PRD v4 §5.

Accepted by: ____ on ____

### 4.8 The fix waves ended after the third; its two low findings S-1 and S-2 were closed at the start of the closure without a verification unit of their own

- **What was done.** The orchestrator's stop rule ended the fix waves after the third, whose
  verification accepted only two low findings. S-1 (`4b4d824`) rewrites decisions entry 6 in
  place to the behaviour of entry 27 (no approve command and no prompt for a release whose
  binding moved); S-2 (`1a3f9c2`) collects the CLI's stderr lines in
  `apps/cli/src/release-commands.test.ts` and asserts `error(approval_invalid)` with
  `reason: release_binding_changed`. The S-2 fixer saw the new assertion fail with the reason
  mutated to `release_hash_mismatch` (1 test failed, 66 passed) and pass with the file restored
  (67 of 67). No verifier took either fix out; the final gates and the final read cover both.
- **Alternative.** A further fix wave with its own gates and independent verification.
- **Where.** `.claude/state.md` (the stop rule), `docs/secret-release-decisions.md` Phase 12 audit
  entry 6, `apps/cli/src/release-commands.test.ts`; commits `4b4d824`, `1a3f9c2`.

Accepted by: ____ on ____

### 4.9 D-1 and GATE-2: the test cluster manifest switches release on for that instance, and PRD §3.61 gained row E54 for it

- **What was done.** The ConfigMap `ztab-server-config` of `ops/k8s/test-cluster/server.yaml` sets
  `ZTAB_RELEASE_ENABLED: "true"`, so a deployment of this branch to the test cluster runs with
  release on, following owner answer 35 (a) of PRD v4 §12 and OA-19. Nothing else switches it on:
  `.env.example` keeps `false`, and the `Dockerfile`, the env schema, the other test cluster
  manifests and the launchd and systemd templates leave it unset, which
  `scripts/deploy-test-cluster.test.ts` checks. GATE-2 added row E54 to PRD v4 §3.61 for the
  manifest under the N-15 decision, keeping M28 = 0. PRD v4 §10 marks OA-19 as done by the
  manifest; the live instance gets the switch at the next deployment of this branch (section 3,
  V-1). On the test cluster agents are owner-equivalent (threat model §1, recorded exception;
  residual 17), so an approval there is not an owner check.
- **Alternative.** Leave the switch off in the manifest and let the owner set it by hand.
- **Where.** `ops/k8s/test-cluster/server.yaml`, `scripts/deploy-test-cluster.test.ts`,
  `docs/ops/test-server.md`, PRD v4 §10 OA-19 and §3.61 E54, `docs/phase11-m28-record.md`;
  decisions entry 29; commits `2cb7bbd`, `75d406c`.

Accepted by: ____ on ____

### 4.10 Mutant P12b is equivalent: the run call site of the insecure_server check

- **What was left.** With the call to `insecureServerRefusal` removed from `runRelease`
  (`apps/cli/src/release-run.ts:367`) every test stays green: `withClient` refuses the same server
  for every `release` command (`apps/cli/src/cli.ts:1320`) before the command runs, and the only
  production caller passes that server on unchanged (`apps/cli/src/cli.ts:3654`). The closure
  counted the mutant equivalent and added no test. At `8cdf4a0`, before N-11 moved the check into
  `withClient`, the same mutant was killed.
- **Why.** The reachable CLI behaviour does not change; the shared check itself is the listed
  mutant P12i, which `apps/cli/src/release-run.test.ts:711` kills. Decisions entry 13 keeps the
  call-site copy because the function is callable on its own.
- **Alternative.** A test that calls `runRelease` directly with a non-loopback `http:` server
  (outside the production entry graph), or removing the call-site copy so the one check in
  `withClient` is the only one.
- **Where.** `apps/cli/src/release-run.ts:367`, `apps/cli/src/cli.ts:1320`; the closure mutation
  table; decisions entry 13.

Accepted by: ____ on ____

### 4.11 Mutant P12c is equivalent: the print call site of the insecure_server check

- **What was left.** With the check removed from the `print` helper
  (`apps/cli/src/release-helpers.ts:165`) every test stays green, because `withClient`
  (`apps/cli/src/cli.ts:1320`) refuses the same server first and the only production caller
  forwards it unchanged (`apps/cli/src/cli.ts:3700`). Counted equivalent, no test added; killed at
  `8cdf4a0`.
- **Why.** As in 4.10; P12i kills the shared check.
- **Alternative.** A test that calls the helper directly with a non-loopback `http:` server, or
  removing the call-site copy.
- **Where.** `apps/cli/src/release-helpers.ts:165`, `apps/cli/src/cli.ts:1320`; the closure
  mutation table; decisions entry 13.

Accepted by: ____ on ____

### 4.12 Mutant P12d is equivalent: the exec-credential call site of the insecure_server check

- **What was left.** With the check removed from the `kubectl` exec credential helper
  (`apps/cli/src/release-helpers.ts:102`) every test stays green, because `withClient`
  (`apps/cli/src/cli.ts:1320`) refuses the same server first and the only production caller
  forwards it unchanged (`apps/cli/src/cli.ts:3700`). Counted equivalent, no test added; killed at
  `8cdf4a0`.
- **Why.** As in 4.10; P12i kills the shared check.
- **Alternative.** A test that calls the helper directly with a non-loopback `http:` server, or
  removing the call-site copy.
- **Where.** `apps/cli/src/release-helpers.ts:102`, `apps/cli/src/cli.ts:1320`; the closure
  mutation table; decisions entry 13.

Accepted by: ____ on ____

### 4.13 Mutant P12e is equivalent: the git-credential call site of the insecure_server check

- **What was left.** With the check removed from the `git` credential helper
  (`apps/cli/src/release-helpers.ts:150`) every test stays green, because `withClient`
  (`apps/cli/src/cli.ts:1320`) refuses the same server first and the only production caller
  forwards it unchanged (`apps/cli/src/cli.ts:3700`). Counted equivalent, no test added; killed at
  `8cdf4a0`.
- **Why.** As in 4.10; P12i kills the shared check.
- **Alternative.** A test that calls the helper directly with a non-loopback `http:` server, or
  removing the call-site copy.
- **Where.** `apps/cli/src/release-helpers.ts:150`, `apps/cli/src/cli.ts:1320`; the closure
  mutation table; decisions entry 13.

Accepted by: ____ on ____

### 4.14 F-3: the agent views of a release carry bindingHash, so a device can print a ready approve command

- **What was found.** The final read: every agent response about its own release (request,
  list, status, collect) carries `bindingHash` (`releasePublic` of
  `core/server/usecases/release-lifecycle.ts`, `releasePublicSchema` of `core/contract/routes.ts`),
  `ztab release status` prints it on the device (`apps/cli/src/release-input.ts`), and
  `ztab release approve <id> --hash <hash>` then approves in one request with no owner rendering.
  An injected agent can print a ready approve line; an owner who pastes it approves a binding
  nobody rendered to him and, for a lease grant, opens the lease by default. The final read
  reproduced it: an owner approval with the hash from the agent's own request response and no
  owner read of the release was approved.
- **Why it was left.** Low: it is no bypass of the owner act, which the owner still performs; it
  weakens SR-46 (the approval carries the hash of what was shown) for an owner who pastes a line
  a device printed. PRD v4 §3.51 puts `releasePublicSchema` into the agent outputs, and removing
  the field is a contract change across server, CLI, web and the documents. The stop rule of
  this audit gives a low finding no code wave.
- **What follows.** Follow-up K-4 after the merge: drop `bindingHash` from the agent views and
  extend the N-10 agent-view test. Until it lands, approve a release only from
  `ztab release pending`, `ztab release status <id> --as-owner` or the web card, never from a line
  a device printed.
- **Alternative.** Fix it before the merge, in one more wave.
- **Where.** `core/server/usecases/release-lifecycle.ts` `releasePublic`,
  `core/contract/routes.ts` `releasePublicSchema`, `apps/cli/src/release-input.ts`; decisions
  Phase 12 audit entry 6.

Accepted by: ____ on ____

### 4.15 F-4: the daily bucket of a grant bounds collects, so a request-and-cancel loop reaches the owner

- **What was found.** The final read: the row "Flood the owner's approvals or the ledger" of
  threat model §13 and PRD v4 §3.47 named the per-grant daily bucket as a bound on requests, but
  the bucket is consumed only at collect and a cancel frees a place under the pending cap, so
  neither bounds requests that are never collected; only the credential's inbound bucket does.
  The final read reproduced it: with a grant of one release a day, twelve rounds of request and
  cancel were all accepted and sent the owner twelve notifications, and only after a collect was
  the next request refused with `release_daily_bucket`. Each round adds a ledger row, two audit
  events and one `release.awaiting_approval` notification; no value leaves.
- **What was done.** Documents only, no code change: the row of threat model §13 and of PRD v4
  §3.47 now says that the daily bucket bounds collects, that the pending cap bounds what waits at
  one time and is freed by a cancel, and that only the inbound bucket bounds requests that are
  never collected, at one owner notification per round; threat model §13 residual 18 states the
  cost.
- **Alternative.** Count the releases a grant created that day against it at request time, so a
  request-and-cancel loop empties the bucket (follow-up K-5).
- **Where.** `docs/threat-model.md` §13 (attacker table and residual 18),
  `tasks/prd-zero-trust-ai-bridge-v4.md` §3.47; `core/server/usecases/release-lifecycle.ts`
  `requestPlan`, `adapters/db/release-repository.ts` (the bucket consumed at collect).

Accepted by: ____ on ____

## 5. Mutation kill matrix

### 5.1 The probes of PRD §5

Results from the offline audit mutation tables at `8cdf4a0` and `1a3f9c2`.
The killing test is the one the final run names. P1g, P7d and P12i were added at the closure for
the shared guards the fixes introduced (`agentSwitchRefusal`, `boundGrant`, the check in
`withClient`).

| # | PRD §5 probe | mutants | at `8cdf4a0` | at `1a3f9c2` | killing test at `1a3f9c2` |
|---|---|---|---|---|---|
| 1 | skip the server switch | P1a to P1f; P1g | P1a to P1f killed | all 7 killed | `apps/server/src/release-lifecycle.test.ts:292` (P1a, P1b), `:459` (P1c, P1g), `:411` (P1e); `apps/server/src/release-mode.test.ts:255` (P1d, P1f) |
| 2 | skip the secret mode check at collect | P2a, P2b | killed | killed | `core/server/usecases/release-lifecycle.test.ts:244` (P2a); `adapters/db/release-repository-suite.ts:688` (P2b) |
| 3 | let a lease survive a profile change | P3a, P3b | killed | killed | `adapters/db/release-repository-suite.ts:409` (P3a); `core/domain/release.test.ts:334` (P3b) |
| 4 | admit `openLease` on an `approval` grant | P4a | killed | killed | `core/server/usecases/release-lifecycle.test.ts:312` |
| 5 | allow a second collect | P5a, P5b | killed | killed | `apps/server/src/release-lifecycle.test.ts:216` (P5a), `:215` (P5b) |
| 6 | let another credential collect | P6a | killed | killed | `apps/server/src/release-lifecycle.test.ts:207` |
| 7 | skip the `expectedReleaseHash` check | P7a, P7b, P7c; P7d | P7a to P7c killed | all 4 killed | `apps/server/src/release-lifecycle.test.ts:515` (P7a), `:522` (P7b, P7d); `apps/web/src/releases-page.test.tsx:237` (P7c) |
| 8 | log the collect body | P8a, P8b, P8c | P8a killed; P8b and P8c survived vitest (P8b caught by lint `no-console`; P8c by smoke's server-log grep, by reading only) | all 3 killed | `apps/server/src/release-lifecycle.test.ts:826` |
| 9 | leave `ZTAB_TOKEN` in the child's environment | P9a, P9b | killed | killed | `apps/cli/src/release-run.test.ts:312` |
| 10 | leave the temporary file after exit | P10a, P10b, P10c | killed | killed | `apps/cli/src/release-run.test.ts:340` (P10a), `:394` (P10b); `apps/cli/src/release-run.process.test.ts:189` (P10c) |
| 11 | print the value on the CLI's stdout for a child target | P11a, P11b | killed | killed | `apps/cli/src/release-run.process.test.ts:194` (P11a); `apps/cli/src/release-run.test.ts:665` (P11b) |
| 12 | accept a non-loopback `http:` server | P12a, P12b, P12c, P12d, P12e, P12g, P12h; P12i | all 7 killed | P12a, P12g, P12h, P12i killed; P12b to P12e equivalent | `apps/cli/src/release-run.test.ts:511` (P12a), `:711` (P12g, P12h, P12i); P12b to P12e: sections 4.10 to 4.13 |

**M29 (Phase 12 mutation probes killed).** The twelve probes are 37 listed mutants at `1a3f9c2`
(34 at `8cdf4a0` plus P1g, P7d and P12i): 33 are killed, 4 are equivalent (P12b to P12e) and none
survived. Every one of the twelve probes has killed mutants and no surviving one. All 33 kills
come from vitest; no listed mutant at `1a3f9c2` is caught only by a gate other than vitest. At
`8cdf4a0` 32 of 34 were killed by vitest, and P8b and P8c survived it: the lint rule `no-console`
of `pnpm run check` caught P8b, and smoke's grep of the server log would have caught P8c by
reading, not by a run; N-12 brought both into vitest.

### 5.2 The audit's own mutants

53 rows, all killed at `1a3f9c2`. At `8cdf4a0` 48 were killed, 4 survived (P12f, Q25, Q44, Q50)
and 1 was not applicable (Q30, whose snippet did not parse; the closure ran it as a valid deletion
of the whole audit append). N-13 closed P12f, N-14 closed Q25 and N-6 closed Q44; Q50 was a false
survivor (section 3).

| id | mutation | at `8cdf4a0` | killing test at `1a3f9c2` |
|---|---|---|---|
| P12f | loopbackHost regex weakened to /^127/ (admits 127.x DNS names) | survived | `apps/cli/src/release-run.test.ts:537` |
| Q01 | collect credential lapsed re-check removed | killed | `apps/server/src/release-lifecycle.test.ts:612` |
| Q02 | collect admits a missing grant | killed | `core/server/usecases/release-lifecycle.test.ts:243` |
| Q03 | collect admits a lease release after its lease ended | killed | `core/server/usecases/release-lifecycle.test.ts:244` |
| Q04 | collect profile changed re-check removed | killed | `core/server/usecases/release-lifecycle.test.ts:244` |
| Q05 | collect secret revoked re-check removed | killed | `core/server/usecases/release-lifecycle.test.ts:244` |
| Q06 | collect lease release on non-lease secret re-check removed | killed | `core/server/usecases/release-lifecycle.test.ts:244` |
| Q07 | collect usable version re-check removed | killed | `core/server/usecases/release-lifecycle.test.ts:244` |
| Q08 | collect daily bucket off by one (> instead of >=) | killed | `core/server/usecases/release-lifecycle.test.ts:243` |
| Q09 | kill switch removed | killed | `apps/server/src/release-lifecycle.test.ts:294` |
| Q10 | pending cap off by one | killed | `apps/server/src/release-lifecycle.test.ts:314` |
| Q11 | request daily bucket off by one | killed | `apps/server/src/release-lifecycle.test.ts:317` |
| Q12 | clientRef replay ignores the claim | killed | `apps/server/src/release-lifecycle.test.ts:277` |
| Q13 | clientRef lookup not scoped to the credential | killed | `apps/server/src/release-lifecycle.test.ts:280` |
| Q14 | unknown profile name answers not_found (existence leak) | killed | `adapters/db/release-lease-bound.test.ts:494` |
| Q15 | getRelease shows another credential's release | killed | `apps/server/src/release-lifecycle.test.ts:329` |
| Q16 | grant removal does not end the lease | killed | `apps/server/src/release-lifecycle.test.ts:718` |
| Q17 | rotation does not end leases | killed | `apps/server/src/release-lifecycle.test.ts:747` |
| Q18 | credential revocation ends no lease | killed | `apps/server/src/release-lifecycle.test.ts:775` |
| Q19 | lowering the secret mode ends no lease | killed | `apps/server/src/release-lifecycle.test.ts:739` |
| Q20 | grant mode/length change does not audit the lease end | killed | `adapters/db/release-repository-suite.ts:337` |
| Q21 | profile delete does not end the lease | killed | `apps/server/src/release-lifecycle.test.ts:732` |
| Q22 | arg target admitted without argvAcknowledged | killed | `core/domain/release.test.ts:257` |
| Q23 | stdout_read warning never emitted | killed | `apps/server/src/release-profiles.test.ts:158` |
| Q24 | pinned executable digest not compared | killed | `apps/cli/src/release-run.test.ts:572` |
| Q25 | executable re-check after the collect removed | survived | `apps/cli/src/release-run.test.ts:586` |
| Q26 | ZTAB_TOKEN_FILE left in the child env | killed | `apps/cli/src/release-run.test.ts:312` |
| Q27 | ZTAB_OWNER_TOKEN_FILE left in the child env | killed | `apps/cli/src/release-run.test.ts:312` |
| Q28 | value file created 0644 | killed | `apps/cli/src/release-run.test.ts:338` |
| Q29 | value directory chmod 0755 | killed | `apps/cli/src/release-run.test.ts:338` |
| Q30 | collect audit event removed (first form) | not applicable | `apps/server/src/release-lifecycle.test.ts:225` |
| Q30b | collect audit event not appended | killed | `apps/server/src/release-lifecycle.test.ts:225` |
| Q31 | secret.release_mode_changed not appended | killed | `apps/server/src/release-mode.test.ts:179` |
| Q32 | doctor release.lease never warns | killed | `apps/server/src/release-mode.test.ts:271` |
| Q33 | doctor release.overdue never warns | killed | `core/server/usecases/doctor.test.ts:551` |
| Q34 | doctor release.argv never warns | killed | `core/server/usecases/doctor.test.ts:551` |
| Q35 | bundle of another commit served | killed | `apps/server/src/cli-bundle.test.ts:98` |
| Q36 | bundle digest not checked against manifest | killed | `apps/server/src/cli-bundle.test.ts:99` |
| Q37 | collect window never settles (collectOverdue false) | killed | `apps/server/src/release-lifecycle.test.ts:262` |
| Q38 | grantLeaseSeconds dropped from the binding | killed | `apps/server/src/release-lifecycle.test.ts:542` |
| Q39 | post-collect profile comparison removed | killed | `apps/cli/src/release-run.test.ts:638` |
| Q40 | second report admitted | killed | `apps/server/src/release-lifecycle.test.ts:221` |
| Q41 | ZTAB_ env names admitted | killed | `apps/server/src/release-profiles.test.ts:191` |
| Q42 | git host not compared | killed | `apps/cli/src/release-helpers.process.test.ts:186` |
| Q43 | ExecCredential expiry not cut to the lease end | killed | `apps/cli/src/release-helpers.test.ts:195` |
| Q44 | G17: a lease release passes without any lease_opened check | survived | `adapters/db/seed.test.ts:111` |
| Q45 | --token-out opens with 'w' (overwrites existing path) | killed | `apps/cli/src/token-out.test.ts:124` |
| Q46 | --token-out file chmod 0644 | killed | `apps/cli/src/token-out.test.ts:96` |
| Q47 | agent may cancel another credential's release | killed | `apps/server/src/release-lifecycle.test.ts:360` |
| Q48 | pending expiry never settles | killed | `apps/server/src/release-lifecycle.test.ts:249` |
| Q49 | countCollectOverdue always 0 | killed | `adapters/db/release-repository-suite.ts:660` |
| Q50 | releaseHealthFacts never lists arg profiles | survived (false survivor, section 3) | `core/server/usecases/release-profiles.test.ts:203` |
| Q52 | setReleaseMode bumps configVersion | killed | `apps/server/src/release-mode.test.ts:172` |

In all, 90 mutants at `1a3f9c2` (37 listed, 53 the audit's own): 86 killed, 4 equivalent, none
survived.

### 5.3 Fix-removal checks of the verifications

Each verification took the fix out (a revert or a hand mutant) and ran the regression test.
"closed" is the verifier's verdict; "fails without fix" says whether the test failed with the fix
taken out. 28 checks in all; a `partly` row names its remainder in section 2.

| id | checked at | closed | fails without fix |
|---|---|---|---|
| N-1 | `6216cab` | yes | yes |
| N-2 | `6216cab` | yes | yes |
| N-3 | `6216cab` | partly (O-1) | yes |
| N-4 | `6216cab` | yes | yes |
| N-5 | `6216cab` | yes | yes |
| N-6 | `6216cab` | yes | yes |
| N-7 | `6216cab` | yes | yes |
| N-8 | `6216cab` | partly (O-1) | yes |
| N-9 | `6216cab` | yes | yes |
| N-10 | `6216cab` | yes | yes |
| N-11 | `6216cab` | yes | yes |
| N-12 | `6216cab` | yes | yes |
| N-13 | `6216cab` | yes | yes |
| N-14 | `6216cab` | yes | yes |
| N-15 | `6216cab` | yes | yes |
| N-16 | `6216cab` | yes | yes |
| N-17 | `6216cab` | yes | yes |
| N-18 | `6216cab` | yes | yes |
| N-19 | `6216cab` | yes | yes |
| N-20 | `6216cab` | yes | yes |
| GATE-1 | `6216cab` | yes | yes |
| O-1 | `8ceda3d` | partly (Q-1) | yes |
| O-2 | `8ceda3d` | yes | not applicable (documentation) |
| Q-3 | `75d406c` | yes | yes |
| Q-1 | `75d406c` | yes | yes |
| Q-2 | `75d406c` | partly (S-1) | not applicable (documentation) |
| D-1 | `75d406c` | yes | yes |
| GATE-2 | `75d406c` | yes | yes |

S-1 and S-2 have no row: no verification ran after them (section 4.8). For S-2 the fixer's own
mutation of the reason made the new assertion fail; S-1 changes a decisions entry only.

## 6. Residual risks

The residual risks of `docs/threat-model.md` §13 ("Secret release (PRD v4)"), numbered after the
ten of §12; they are the seven of PRD v4 §3.47, all present.

11. **A released value is held by every agent of the granted device**; the bridge cannot hide it
    from a same-uid process or stop it from being copied or kept. Threat model §13 residual 11.
12. **The command profile binds nothing on a hostile device**: an agent with the device token can
    collect without starting the command, read the child's environment or file, or swap the
    executable. Threat model §13 residual 12.
13. **A lease is a window of unattended releases**; bounded by `ZTAB_RELEASE_MAX_LEASE_SECONDS`
    (now enforced at opening and at every decision, N-3) and ended by every configuration change.
    Threat model §13 residual 13.
14. **Copies outlive revocation in the bridge**; only revoking at the provider ends them, and the
    ledger names the devices and versions. Threat model §13 residual 14.
15. **The `arg` target is visible to every local user** through the process list; it needs an
    owner acknowledgement and makes doctor warn. Threat model §13 residual 15.
16. **Approval of untrusted claims**: free arguments, host name and working directory are what
    the device says. Threat model §13 residual 16.
17. **Owner-equivalent agents approve their own releases** where agents hold the owner token, as
    on the test cluster, where this branch's manifest switches release on (section 4.9). Threat
    model §13 residual 17.

Further residuals this audit added:

- **A release gives the value current at its collect**; the secret's version and pool are shown
  but not bound (section 4.1).
- **Agents learn which secrets are releasable** from `releaseMode` in their secret discovery
  (section 4.2).
- **The proof of the lock order is bounded**, not an exhaustive interleaving test (section 4.5).
- **A pending release whose binding moved after the request cannot be approved**; the device has
  to request again, including releases left pending across the O-1 change (section 4.6).
- **No complete security pass of another model family** over the audited commit or the
  remediation (section 4.7).
- **S-1 and S-2 were not independently verified** (section 4.8).
- **The four call-site `insecure_server` checks are untested copies** of the one check in
  `withClient` (sections 4.10 to 4.13).
- **A device can print a ready approve command**: the agent views of a release carry
  `bindingHash`, so an owner who pastes a line a device printed approves a binding nobody rendered
  to him (section 4.14, follow-up K-4).
- **A request-and-cancel loop reaches the owner** at one notification per round, bounded only
  by the credential's inbound bucket (threat model §13 residual 18, section 4.15).

## 7. Gate results

`pnpm run check` covers the HTTP API doc check, typecheck, ESLint, lock-lint, dependency-cruiser,
knip, vitest with coverage, the Playwright web e2e and `pnpm audit --prod --audit-level=high`.
Each row is one run of the three gates on that head (at `f72e571` and `3146e72`, the green `check` after one
stopped run), read from the offline gate logs across the remediation waves (`audit-fix1`, `audit-fix1b`, `audit-fix2`, `audit-fix3`, `audit-fix3b`, `audit-close`, `audit-close2`, and `audit-fix4`). Coverage is
statements / branches / functions / lines.

| head | check | smoke | test:postgres | figures |
|---|---|---|---|---|
| `89654de` (fix wave 1) | FAIL: one test, `apps/server/src/app.test.ts` "buildApp > covers the G8 owner-capability route principal matrix" (expected 200 for `releasesList` as the agent, received 403) | PASS | PASS | vitest 184 files, 1 failed / 3271 tests, 1 failed; coverage, Playwright and audit not reached; Postgres lane 3 files / 133 tests |
| `6216cab` (GATE-1) | PASS | PASS | PASS | vitest 184 / 3271; coverage 99.1 / 97.4 / 99.38 / 99.1; Playwright 12 passed; audit 10 advisories (1 low, 9 moderate), none high; Postgres 3 / 133 |
| `8ceda3d` (fix wave 2) | PASS | PASS | PASS | vitest 184 / 3278; coverage 99.1 / 97.4 / 99.38 / 99.1; Playwright 12; audit 1 low, 9 moderate; Postgres 3 / 133 |
| `2cb7bbd` (fix wave 3) | FAIL: one test, `e2e/phase11-record.test.ts` "lists every file the branch changed since its merge base with origin/main in one of its tables" (`ops/k8s/test-cluster/server.yaml` and `scripts/deploy-test-cluster.test.ts` unlisted) | PASS | PASS | vitest 184 files, 1 failed / 3290 tests, 1 failed; coverage, Playwright and audit not reached; Postgres 3 / 133 |
| `75d406c` (GATE-2) | PASS | PASS | PASS | vitest 184 / 3290; coverage 99.1 / 97.39 / 99.38 / 99.1; Playwright 12; audit 1 low, 9 moderate; Postgres 3 / 133 |
| `6cd22d1` (closure, the report added) | FAIL: one test, `e2e/phase11-record.test.ts` "lists every file the branch changed since its merge base with origin/main in one of its tables" (one file unlisted: the report, which `f72e571` then listed in the record), then the run was stopped by the host's memory killer (exit 143) | PASS | PASS | vitest stopped before its summary; coverage, Playwright and audit not reached; Postgres 3 / 133; gate unit on grok-4.7 (`audit-close`) |
| `f72e571` (closure, final) | PASS | PASS | PASS | vitest 184 / 3290; coverage 99.1 / 97.39 / 99.38 / 99.1; Playwright 12; audit 1 low, 9 moderate; Postgres 3 / 133; the first `check` run on this head was stopped by the host's memory killer (exit 143) with no failed test (`audit-close2/prev/`), the next one was green (`audit-close2/check.log`); smoke and test:postgres are from the first run |
| `3146e72` (fix wave of the final read) | PASS | PASS | PASS | vitest 184 / 3292; coverage 99.1 / 97.39 / 99.38 / 99.1; Playwright 12; audit 1 low, 9 moderate; Postgres 3 / 133; the first `check` run on this head was stopped by the host's memory killer four minutes in (exit 143) with no failed test (`audit-fix4/prev/`), the next one was green (`audit-fix4/check.log`) with the gate's temporary directory on disk instead of the memory-backed `/tmp`; smoke and test:postgres are from the first run |

Gate repairs:

- `6216cab` "🐛 Audit GATE-1: Enable release in the G8 principal matrix". The N-4 fix (`53ea7a1`)
  made every agent release route answer `release_disabled_server` while the server switch is off,
  and the v3 G8 principal matrix of `apps/server/src/app.test.ts` built its app with the switch
  off. The matrix now enables release in its dependencies; the switch-off behaviour stays covered
  by the N-4 route matrix of `apps/server/src/release-lifecycle.test.ts`, and both enumerate
  `API_ROUTE_DOCS` (decisions entry 23).
- `75d406c` "📝 Audit GATE-2: Cover the test cluster release switch with E54 and keep M28 at
  zero". D-1 (`2cb7bbd`) changed `ops/k8s/test-cluster/server.yaml` and
  `scripts/deploy-test-cluster.test.ts` without listing them in `docs/phase11-m28-record.md`. PRD
  v4 §3.61 gained E54 for the manifest, the record lists it inside E54 and the test under its
  tests, and the record test reads the seventeen rows E38 to E54 (decisions entry 29).

No lint rule, gate or coverage threshold was weakened in `8cdf4a0..1a3f9c2`: `eslint.config.js`
changed only to extend `no-console` to `adapters/**` and `core/**` (N-12), and no test-runner or
coverage configuration changed.

## 8. Owner actions

The owner actions of PRD v4 §10, as they stand there. None is performed by an agent.

| # | Action | Command / place |
|---|---|---|
| OA-18 | Answer the open questions of §12 | chat |
| OA-19 | After Phase 11, switch release on for the test cluster instance only | done by the manifest: `ZTAB_RELEASE_ENABLED: "true"` in ConfigMap `ztab-server-config` of `ops/k8s/test-cluster/server.yaml`; removing the line and redeploying switches it off (§3.60) |
| OA-20 | Store one test secret, set its release mode, create a `kubectl` profile and approve the first release from the web UI | §3.54 Example 1 |
| OA-21 | Review the Phase 12 report's pending items | `docs/audits/secret-release-audit.md` |
| OA-22 | Decide release on the back office vault (§12 question 35) | — |

In OA-18 to OA-22, "§" refers to sections of the PRD; OA-21 refers to section 4 of this report.

The "Done when" clauses of PRD v4 §5:

1. **Zero open critical or high findings that are neither fixed nor accepted by the owner in
   writing.** No critical finding was accepted. The three high findings N-1, N-2 and N-3 are
   fixed; the remainder of N-3 was carried by O-1 and Q-1 (medium), both fixed (section 2), each
   fix seen failing without it (section 5.3). No verification accepted a critical or high finding.
   No finding of section 2 is open; F-3 and F-4 of the final read are pending owner acceptance
   (sections 4.14 and 4.15), and the decisions in section 4 wait for the owner's acceptance.
2. **Every probe killed.** Each of the twelve probes has killed mutants and none surviving: 33 of
   the 37 listed mutants are killed by vitest, and P12b to P12e are equivalent, listed in sections
   4.10 to 4.13 (section 5.1).
3. **`pnpm run check`, `pnpm run smoke` and `pnpm run test:postgres` green.** Section 7 records
   the gate runs; after `f72e571` the commit the final read judged (`2186716`) changed this report
   only, and the fix wave of the final read changed documents and `e2e/phase11-record.test.ts`
   only and ran the three gates green again on its head `3146e72`; the commit after that head adds
   its gate row to this report and nothing else.
4. **Threat model current.** Section 13 of `docs/threat-model.md` was read against the code at
   `1a3f9c2` for what the fixes touched and against the rows of PRD v4 §3.47. One statement was
   corrected in `200f488`: the request order of the "Three owner switches and an owner act"
   control left out the `clientRef` replay, which the code runs after the grant check and before
   the release mode, and which answers an earlier release or `client_ref_reused` there. The
   attacker table matches PRD §3.47 row for row, as `e2e/release-docs.test.ts` checks.
