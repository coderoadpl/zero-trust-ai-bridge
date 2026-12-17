# Live-account test kit

Status: implemented kit; the empirical live run remains the owner's action. This guide describes one owner command,
`pnpm run live:check`, that turns the empirical owner actions of PRD v2 §11 (OA-2 … OA-9) and
the empirical open questions of PRD v1 §10 / PRD v2 §12 into a guided, reversible, recorded
run against the owner's real personal Google account.

The kit **observes**. The companion Drive same-name query change uses Google's documented
[`name contains` prefix matching](https://developers.google.com/workspace/drive/api/guides/ref-search-terms)
with the full name and refuses incomplete listings instead of treating a partial page
as complete; this can make create/copy previews refuse in unusually large same-name sets.
The kit never fills a `Decision:` line in
`docs/owner-decisions.md`, and never implements an option listed there (C-4 in particular:
the kit measures how Drive reports sharing so the owner can decide C-4; it does not change the
resolver).

## 1. What the run answers

| # | Question | Source | Experiment | Default |
|---|---|---|---|---|
| Q1 | Scope per operation (Gmail and Drive tables) | v1 OQ6, OA-3, OA-4 probe half | P: `ztab google probe` for every catalog operation | on |
| Q2 | Gmail message and thread id stability across label, archive, trash, untrash | v1 OQ3, OA-8 | G2–G5 | on (full answer needs the self-send step) |
| Q3 | `historyId` behaviour, and whether it could anchor the staleness check | v1 OQ5, v2 OQ4 | G6, G7 | on |
| Q4 | Drive file id stability across rename, move, trash, untrash; implicit trash | OA-8 Drive half | D2, D3 | on |
| Q5 | Markdown → Doc conversion on create; `text/markdown` export | OA-5 | D5 | on |
| Q6 | `revisions.update keepForever` pin and pinned-revision undo on a binary file | OA-6 (the 200-pin limit is not exercised) | D4 | on |
| Q7 | Does `files.update` with a `text/markdown` media upload replace a Doc? | OA-4 | D6 | `--with-doc-replace` |
| Q8 | How Drive reports `shared` below a shared folder (input for C-4) | owner-decisions #3 | D7 | `--with-sharing` |
| Q9 | `drive.file` semantics for Docs/Sheets and for folders the same client created | v1 OQ2, v2 OQ7 and OQ12 | F1–F4 | `--with-drive-file` |
| Q10 | Testing-status refresh-token expiry: does it die on day 7, and does doctor warn in time? | v1 OQ1, OA-2 | E: expiry watch | set up on; observed by later `--phase expiry` runs |
| Q11 | Revoking one connection of an account: does the other survive? | v2 OQ9, OA-7 | R | `--with-revocation` |
| Q12 | Consent-screen behaviour for the restricted scopes on the unverified app | OA-9 | owner answers prompts after each consent | on |

Out of scope: OA-1 (owner init, a prerequisite), OA-10 and OA-11 (owner decisions), the
200-pinned-revisions limit (would need 200 revisions on one file), and anything that would
need a second human or a second Google account.

## 2. Owner steps before the command

Do these once, in order. Steps 1–3 follow `docs/oauth-setup.md` §1–§3.

1. **Cloud project.** Create a project with the personal account. Enable **Gmail API** and
   **Google Drive API**. Only for `--with-drive-file`: also enable **Google Docs API** and
   **Google Sheets API**.
2. **Consent screen (Google Auth Platform).** Audience **External**; publishing status
   **Testing**; add the personal account as the only **test user**. Write down the date and
   time you set Testing; the kit asks for it (Q10). Stay in Testing for the first run: the
   expiry watch needs it. Publishing (OA-2) is decided after the watch has its answer.
3. **Desktop OAuth client.** Create an OAuth client of type **Desktop app**. Put
   `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` into the **server** environment only. For
   `--with-drive-file`, the kit additionally needs both values in the environment of the
   machine that runs the kit (see §6.9 for why and what it does with them).
4. **Server.** Run the bridge with `ZTAB_GMAIL_ADAPTER=real`, `ZTAB_DRIVE_ADAPTER=real`,
   `ZTAB_OAUTH_APP_STATUS=testing`, `ZTAB_KILL_SWITCH=off`, `ZTAB_BACKUP_DIR` set, and
   `ZTAB_DRIVE_ENABLE_DOC_REPLACE=true` **only** for a `--with-doc-replace` run (unset it and
   restart afterwards). If the server is remote (Tailscale), set
   `ZTAB_OWNER_ALLOW_REMOTE=true` with a peer allowlist for the review machine, as for any
   remote owner use.
5. **Owner token (OA-1).** `ztab owner init` done; the owner token file lives on the review
   machine (`chmod 600`), and `ZTAB_OWNER_TOKEN_FILE` points at it. `ZTAB_TOKEN` must be unset
   in that shell (the kit uses its own agent token file).
6. **Review machine.** Run the kit from a clean checkout of this repo on the machine whose
   browser is signed into the personal account (the consent redirect lands on its loopback).
   Set `ZTAB_SERVER` if the bridge is remote.
7. **Names are free.** There is no Gmail label and no My Drive folder named `ztab-live-test`.
   The kit refuses to adopt one it did not create.
8. **Quiet bridge.** No other agent is using the bridge during the run (not required for
   safety, but it keeps the audit-containment check in §5 unambiguous).

## 3. The command

```
pnpm run live:check                       # dry run: print the plan, touch nothing
pnpm run live:check -- --execute          # run the default phases, prompting per step
pnpm run live:check -- --execute --with-doc-replace --with-sharing
pnpm run live:check -- --phase expiry     # later: one expiry observation (Q10)
pnpm run live:check -- --teardown         # undo and clean up from the state file, any time
pnpm run live:check -- --report           # regenerate the report from the state file
pnpm run live:check -- --execute --new-run # archive a completed run and start another
```

`package.json` gains `"live:check": "tsx --env-file-if-exists=.env scripts/live-check.ts"`.

- **Dry run is the default.** Without `--execute` the kit makes no network call, prints the
  phase list, every step, the bridge command each step would run, the Google-visible effect
  of each step and its compensation, and exits 0. It reads the state file if present and
  shows which steps a resumed run would still perform.
- **Per-step confirmation.** Every step that causes a Google-side effect prints what it will
  do and asks `[y/N]` (default No). Approval steps print the bridge's own preview
  (`ztab project preview <id> --all`, re-fetched from Google) before asking. Two steps need a
  typed confirmation instead of `y`: the self-addressed send (type the account address shown)
  and the Doc replacement (type `REPLACE`). There is no `--yes` flag.
- **No to a step** stops the run after saving state (exit 1). The owner can resume, skip the
  step with `--skip <stepId>` (recorded as `skipped`, its questions become `not answered`), or
  tear down.
- **Resumable.** State lives in `.live-check/state.json` (§4). A rerun of the same command
  continues at the first step that is not `done`. Explicit flags must match the saved run.
  After teardown, `--new-run` archives the prior state in `.live-check/`.
- **Exit codes.** 0 complete or dry run; 1 stopped by the owner; 2 a restoration check failed
  (manual remedy printed, run halted); 3 preflight failed; 4 an unexpected bridge error
  (mapped error code and message printed, never a stack or a raw body).

## 4. Architecture

All bridge interaction goes through the CLI (`ztab --json …`), parsed with the
`core/contract` output schemas, exactly as `scripts/smoke.ts` does. The kit never reads the
database, never holds a Google token (except the separate, opt-in §6.9 module), and never
imports `core/server` or `adapters/**`.

```
scripts/live-check.ts            entry: argv → main(deps)
scripts/live/plan.ts             flags + state → ordered steps (pure)
scripts/live/state.ts            zod schema, load/save (atomic rename, 0600), step transitions
scripts/live/ztab.ts              ZtabRunner: spawn the CLI, parse the envelope, redact diagnostics
scripts/live/prompt.ts           Prompt port: confirm, typed confirm, free answer
scripts/live/grants.ts           per-phase credential specs → `ztab cred create` argv (pure)
scripts/live/engine.ts           preflight, connect, probe, gmail, drive, sharing, doc-replace,
                                 drive-file, expiry, revocation, teardown
scripts/live/scope-matrix.ts     rewrite the "Observed" rows of docs/scope-matrix.md (pure)
scripts/live/audit-check.ts      audit events + created set → out-of-set writes (pure)
scripts/live/verdicts.ts         observations → answers (pure)
scripts/live/report.ts           state → docs/live-results-<date>.md (pure, redacted)
```

`main(argv, deps)` takes `{ ztab, prompt, repoRoot, now, allowFake?, env? }` so the same code runs live
and in the tests of §7. The secret-redaction patterns in `scripts/server-harness.ts`
(`redactSmokeDiagnostic`) move to a small shared module both scripts import.

**State file.** `.live-check/` (added to `.gitignore`, directory 0700, files 0600) holds:

- `state.json`: schema version, `runId`, `startedAt`, flags, the account email (needed to
  constrain the send; never copied into the report), connection ids, every created resource
  (label id, draft ids, message and thread ids, folder and file ids), every project,
  operation and credential id, credential expiry, each step's status (`pending | in_progress | done | skipped |
  failed`) and its observations.
- `agent-token`: the current agent credential secret, written straight from the
  `ztab cred create` envelope, passed to the CLI with `--token-file`, deleted at teardown.
  Never in `state.json`, never printed.

**Resume rules.** A step is marked `in_progress` before its first side effect. Every
proposal carries `--client-ref live-<runId>-<stepId>-a<attempt>` so a repeated proposal returns the
existing operation instead of a second one. On resume, an `in_progress` step is reconciled
from the ledger (`ztab project show`, `ztab op show`) before anything is re-run; a
non-idempotent step (send, create, replace) whose operation reached `executing` or a
terminal status is **never** proposed again. A project that expired
(`ZTAB_PROJECT_TTL_HOURS`), was rejected or was cancelled before execution, or whose
credential was replaced, gets a new project and client ref, then is previewed and asked
again. An expired preview (`ZTAB_PREVIEW_TTL_MINUTES`) on a still-submitted project is
refreshed before approval. The approval TTL applies after approval.

**Credentials.** The kit acts as an agent through short-lived, phase-scoped credentials and
approves as the owner. Every credential is `approval` mode (the one exception is the
sub-check in §6.7), has low limits (`--google-calls-per-minute 60`, `--expires` two hours
ahead), is revoked at the end of its phase, and is constrained so that the only things it can
touch are things the kit created. Because ids are only known after creation, a phase that
needs new ids revokes its credential and issues the next one. The fake harness uses a
1200/minute limit so its full-run test can complete quickly.

## 5. Safety invariants (checklist)

Each item is enforced by code and covered by a test in §7, not by convention.

- [ ] Dry run by default; `--execute` is required for any network call; no `--yes`.
- [ ] Every Google-side effect is preceded by a per-step `[y/N]` (default No); approvals show
      the bridge preview first; send and Doc replace need a typed confirmation. Project A in
      G7 also gets its own confirmation.
- [ ] Every agent credential is `approval` mode, expires within two hours, and is revoked when
      its phase ends; teardown revokes any left over and deletes `agent-token`.
- [ ] Gmail write grants name only kit-created ids: `id` and `threadId` are `one_of` the ids in
      state; `addLabelIds` is `exact` the `ztab-live-test` label id; `removeLabelIds` is
      `one_of` that id and `INBOX`; there is no grant at all for `TRASH`/`SPAM` modify (the
      descriptor refuses them anyway).
- [ ] Mail goes only to the owner: `to` is `exact` the connected account's own address, `cc`
      and `bcc` are left unconstrained so closed-world refuses any input carrying them, and
      `subject` matches `^\[ztab-live-test\] .+`. The send step re-reads the address from
      `ztab google list` and makes the owner type it.
- [ ] Drive grants carry `within=<ztab-live-test folder id>` on every containment path, with
      `required`; `includeTrashed` is `exact false` for listing. The only grants without
      `within` are the bootstrap grant that creates the folder itself (`--whole-drive`,
      `approval`, `drive.files.create` only, `name` `exact ztab-live-test`, `mimeType` `exact
      application/vnd.google-apps.folder`, no `parentId` for My Drive root), revoked right
      after, and the teardown fallback grant (`--whole-drive`, `approval`,
      `drive.files.trash` only, `fileId` `exact <ztab-live-test id>`), issued only after a
      version/modifiedTime-guarded D0 undo and revoked right after.
- [ ] The kit refuses to adopt a pre-existing `ztab-live-test` label (`labels.create` answers
      `conflict`) or folder (the create preview lists a same-name sibling, `sameNameIds`); it
      rejects that project and stops.
- [ ] No permanent delete and no sharing call is ever made through the bridge, which cannot
      make them (SR-13, SR-28, §3.20 denylist). The only deletions are the bridge's own
      compensations on kit-created items: undo of `labels.create` (`labels.delete`, guarded
      on an empty label) and undo of `drafts.create` (`drafts.delete`, guarded on an unchanged
      draft). The sharing experiment's share and unshare are manual owner actions in the
      Drive UI on a kit-created folder holding only kit-written dummy text.
- [ ] Every reversible change is undone through the bridge (`ztab op undo` / `ztab project
      undo`), in reverse order, and each undo is followed by a re-read that compares the item
      with the snapshot taken before the change (Gmail: `labelIds` as a set and `threadId`;
      Drive: `name`, `parents` as a set, `trashed`). A mismatch halts the run with exit 2 and
      prints a step-specific manual remedy; later phases do not start. A guarded D0 creation
      undo gets an explicit, approved workspace trash fallback.
- [ ] Irreversible results end in the provider's trash, never deleted: the self-sent message
      is trashed (Gmail purges it after 30 days); the workspace folder, with everything below
      it including a replaced Doc, is trashed as the last Drive step (Drive purges after 30
      days). `--keep-workspace` leaves the folder for a later run instead.
- [ ] Before `--execute` starts work, the kit runs `ztab backup create` and records the
      manifest id, so the ledger state before the run is restorable.
- [ ] After teardown, the audit-containment check reads `ztab audit list --since <startedAt>`
      and fails the run (exit 2, red section in the report) if any `google.call` event with
      `callKind` `execute` or `undo` and a write method targets an id outside the created set,
      or if any call came from a connection the kit did not use. `ztab audit verify` must pass.
- [ ] Committed artefacts carry no secrets and no personal data: the report and the scope
      matrix never contain the account address, a token-shaped string, a message subject or
      body other than the kit's fixed texts, or a raw id (ids are omitted). A redaction test
      runs over the rendered report.
- [ ] The kit never commits, pushes or edits any file other than `docs/scope-matrix.md` (the
      two "Observed" tables only) and `docs/live-results-<date>.md`. The owner reviews the
      diff and commits.
- [ ] Probes that rely on Google refusing a write (`gmail.drafts.create`,
      `gmail.labels.create`, `drive.files.create`, `drive.files.copy`) are followed by a
      check: a probe outcome that is not an error triggers an owner prompt ("look in Drafts /
      the label list / My Drive for an item created just now"), and the answer is recorded.
- [ ] Any unexpected envelope error stops the run with the mapped code and message; the kit
      never retries a non-idempotent step on its own.
- [ ] The owner can stop everything at any time with `ZTAB_KILL_SWITCH=all` on the server;
      the kit treats the resulting `forbidden` as a stop and saves state.

## 6. Phases and steps

Labels such as G3 are step ids (used by `--skip`, `--client-ref` and the report).

### 6.1 Preflight (no side effects)

1. `ztab --json owner health` (`GET /api/owner/health`): `providerAdapters` reports `real`; `killSwitch` is `off`.
2. `ztab doctor --json`: any `fail` stops the run, except `refresh_token.age` on a resumed run.
   `owner.token_isolation` must not warn about `ZTAB_TOKEN`.
3. `ztab ops catalog --json`: the probe list and the experiment list come from the catalog,
   so `drive.files.replaceDocContent` is probed only when the server registers it, and
   `--with-doc-replace` stops here when it is absent.
4. Ask the owner: current publishing status (must match doctor's `refresh_token.age`
   wording), and when Testing was set (Q10).
5. `ztab backup create` (only with `--execute`).

### 6.2 Connect

1. Reuse an active connection labelled `ztab-live-gmail` / `ztab-live-drive` from state or
   from `ztab google list`; otherwise run `ztab google connect --label ztab-live-gmail` and
   `ztab google connect --label ztab-live-drive --provider drive` with inherited stdio, so the
   existing loopback flow prints the URL and waits for the browser.
2. After each consent, ask the Q12 questions (unverified-app interstitial shown? which scope
   descriptions were listed? any "restricted" wording?) and record the answers.
3. Record `refreshTokenIssuedAt` per connection from `ztab google list --json` (Q10 set-up).

### 6.3 Probes (Q1)

For every operation in the catalog: `ztab google probe --operation <id> --connection <id>
--json` against the matching connection. Record `outcome`, `status`, `errorCode`, time.
Then rewrite the two "Observed" tables of `docs/scope-matrix.md` (rows keyed by operation id;
nothing else in the file changes) and append to the report the answers to the two Gmail
questions under that table (`labels.create` with only `gmail.modify`; `messages.send` scope).
Probes add no project and no ledger record; they are audited as `callKind: 'probe'`.

### 6.4 Gmail (Q2, Q3)

Credential `gmail-1`: `gmail.labels.create` (`name` exact `ztab-live-test`),
`gmail.drafts.create` and `gmail.messages.send` (owner-only `to`, subject pattern).

- **G1 label.** Create the `ztab-live-test` label (approval). A `conflict` stops the run.
- **G2 message.** Explain the choice, then ask for the typed address:
  - *self-send* (recommended): `gmail.messages.send` to the owner's own address, subject
    `[ztab-live-test] id stability <runId>`, fixed body. Approval-only by construction.
  - *draft only*: `gmail.drafts.create` to the owner's address; nothing leaves the mailbox.
    Q2's archive, trash and untrash rows are then answered for a draft message only and are
    marked `partial`.
- Credential `gmail-2` (after `gmail-1` is revoked): `messages.get`, `threads.get` and
  `messages.list` on the kit's ids only (`messages.list` with `labelIds` exact the kit label,
  required, and `includeSpamTrash` exact false); `messages.modify`, `threads.modify`,
  `messages.trash`, `messages.untrash` on the kit's ids; `drafts.create` with `threadId`
  exact the kit thread.
- **G3 shape.** `threads.get` on the thread: how many messages does a self-send produce, and
  with which labels? Snapshot `{ id, threadId, labelIds, historyId }` for each.
- **G4 label and archive.** Add the kit label; `messages.list` under the kit label returns the
  same id; remove `INBOX` (archive). After each step, `messages.get` by the original id.
- **G5 trash and untrash.** `messages.trash`, then `messages.get` by id (does it still resolve,
  same `threadId`, `TRASH` present?), then `messages.untrash` (which labels come back?).
  Then undo G5, G4 in reverse through the bridge and verify each restoration against its
  snapshot. Also run `threads.modify` add/remove of the kit label and its undo.
- **G6 historyId.** Recorded around every step above, plus: a plain `messages.get` (does a
  read bump it?), a no-op modify (add the kit label twice), a draft reply in the same thread
  (`drafts.create` with `threadId`: does the *original* message's `historyId` change?) and
  the deletion of that draft by undo.
- **G7 staleness, live.** Propose "add kit label" in project A and preview it; change the
  message out of band through a separately approved project B (remove `INBOX`); approve A.
  Expected: A's item fails `stale_target`. Recorded next to whether `historyId` changed, so
  the report can say whether a `historyId` comparison would have given the same verdict
  (and whether the G6 no-op/read cases would have produced false positives). Undo A if
  unexpectedly executed, then undo B.
- **G8 teardown.** Remove the kit label from the message (verify), trash the self-sent
  message (or undo the draft), undo the label creation (`labels.delete`, guarded on empty),
  revoke `gmail-2`.

### 6.5 Drive (Q4, Q5, Q6)

- **D0 workspace.** Bootstrap credential (§5) creates My Drive `/ztab-live-test`; revoked.
  Credential `drive-1`: every Drive operation the phase needs, `within` the folder.
- **D1 fixtures.** Folders `A`, `B` in the workspace; `A/f.txt` (`text/plain`, fixed text);
  `A/g.txt`.
- **D2 id stability.** On `f.txt`: rename, move `A → B`, trash, untrash; after each,
  `drive get` by the original id (`name`, `parents`, `trashed`, `explicitlyTrashed`,
  `version`). Undo in reverse and verify each restoration.
- **D3 implicit trash.** Trash folder `A`; `g.txt` reports `trashed && !explicitlyTrashed`?
  Proposing `untrash` on `g.txt` is refused (`wrong_target_kind`)? Undo the folder trash and
  verify `g.txt` is back.
- **D4 pinned revision (OA-6).** `drive update-content` on `f.txt` with a second fixed text:
  record `pinnedRevisionId`, new head, md5. Read back. Undo: content and md5 equal the
  original. Record whether undo pinned the overwritten head.
- **D5 conversion (OA-5).** `drive create --convert document` from a fixed markdown sample
  (headings, list, link, table, code span); record the resulting `mimeType`; `drive read
  --export-as text/markdown` and `text/plain`; store a normalised diff against the source.

### 6.6 Doc replace (Q7, `--with-doc-replace`)

- **D6.** On the D5 Doc only: propose `drive.files.replaceDocContent` with a second fixed
  markdown text; the preview is irreversible, so the owner types `REPLACE`. Record
  `version`/`modifiedTime` before and after, then export and compare with the new text. The
  answer goes into the Drive "live questions" and decides whether US-051 stays enabled — a
  decision the owner records; the kit only states the observation. The Doc is not
  restorable by design (§3.20); it is trashed with the workspace.

### 6.7 Sharing (Q8, `--with-sharing`)

- **D7a.** Create `S/C/h.txt` in the workspace. Prompt the owner to share **only `S`** in the
  Drive UI (link sharing, Viewer); poll `drive get S` until `shared: true` (timeout prompt).
- **D7b.** Record `shared` on `S`, `C` and `h.txt`: is sharing reported on descendants?
- **D7c.** Issue an `approval` credential `within=C` and record the issuance warnings
  (`shared_root`, `shared_ancestor` or none); propose `create` into `C` and record the preview's shared-folder
  warning; reject the project.
- **D7d.** Issue an `auto` credential `within=C` with only `drive.files.create`, `name`
  exact `ztab-live-test-c4.txt`, `mimeType` exact `text/plain`, and propose once. Record the
  refusal reason (today's code is expected to answer `shared_destination`). If it is not
  refused, the created dummy file is undone immediately and the report flags it. Revoke.
- **D7e.** Prompt the owner to remove the sharing; poll until `S`, `C` and `h.txt` all report
  `shared: false`; record how long that took. The run does not continue while anything under
  the workspace is still shared.

### 6.8 Teardown (Drive)

Undo whatever is still undoable in reverse order, then trash the workspace folder (approval)
unless `--keep-workspace`, and verify `trashed: true`. Revoke every credential, delete
`agent-token`, run the audit-containment check and `ztab audit verify`, write the report.

### 6.9 `drive.file` semantics (Q9, `--with-drive-file`)

The bridge can only hold the broad `drive` scope (§3.18), so this one module talks to Google
directly. It runs its own PKCE loopback consent with the **same Desktop client**, requesting
only `drive.file`, requests a one-shot access token, keeps it in memory, never writes it
anywhere, and does not revoke it (revoking a token of the same client may cascade into the
bridge's grants — that is Q11's question, not this one's). The consent grant can remain
visible under the account's third-party access. After Q11, the owner can remove that grant
there. It uses `fetch` with zod-parsed responses, never the
`googleapis` Drive factory (the `drive-client-only` boundary stays intact).

- **F1.** `files.get` on the workspace folder and on `A/f.txt`, both created by the bridge
  through the same client: visible under `drive.file`?
- **F2.** Ask the owner to drop one file of their own into the workspace through the Drive UI
  (optional): visible under `drive.file`? (expected no).
- **F3.** If F1 says the workspace is visible: create a Doc and a Sheet inside it with this
  token; call Docs `documents.get` and Sheets `spreadsheets.get` on them, and on the D5 Doc
  (created by the bridge through the same client).
- **F4.** Nothing is created outside the workspace. If the workspace is not visible, F3 is
  skipped and Q9 is answered from F1 alone. Everything F3 created is trashed with the
  workspace by the bridge in §6.8.

### 6.10 Expiry watch (Q10)

At connect time the kit records each connection's `refreshTokenIssuedAt` and the predicted
expiry (+7 days) and prints when to come back. `--phase expiry` is safe to run any day: it
runs `ztab google probe --operation gmail.labels.list` and `drive.files.list` (each forces a
refresh once the hour-long access token is gone), `ztab google list` and `ztab doctor`, and
appends `{ at, ageHours, connectionStatus, probeOutcome, doctorRefreshCheck }` to the state.
The report shows the observations and brackets the death time once a probe answers
`reauth_required`. Recommended runs: days 5, 6, 7 (several times) and 8. In production status
the phase records `not applicable`. After the answer, the owner decides OA-2.

### 6.11 Revocation coupling (Q11, `--with-revocation`, last)

Connect a third, throwaway Gmail connection `ztab-live-revoke`, then `ztab google disconnect`
it (the bridge calls Google's revoke endpoint). Probe both survivors and record whether they
still refresh. If they died, the kit walks the owner through `ztab google reconnect <id>` for
each and records that the coupling exists (input for v2 OQ9 and the US-047 warning). The
owner is warned up front that this step may end the session's connections.

## 7. What is tested without a live account

The answers themselves can only come from Google. Everything else is tested before the
first live run, inside the existing `pnpm run check` lanes.

**Pure units (`scripts/live/*.test.ts`, node project):**

- `plan`: flags and state produce the expected ordered steps; dry run lists every effect and
  compensation; resumed state skips `done` steps; optional phases appear only with flags.
- `state`: schema round trip; refuses an unknown schema version; atomic save; `in_progress`
  reconciliation decisions for idempotent vs non-idempotent steps; 0600/0700 modes.
- `grants`: every credential spec produces the constraint expressions of §5 (ids `one_of`
  created ids, owner-only `to`, subject pattern, `within` on every containment path,
  bootstrap grant shape, and the exact workspace-id trash fallback grant); a table test
  asserts no spec is `auto` except D7d.
- `scope-matrix`: rewrites only the "Observed" rows of the current `docs/scope-matrix.md`
  (golden test); unknown operation ids are reported, not appended silently.
- `verdicts`: id stability, `historyId` behaviour, restoration equality, sharing inheritance
  and expiry bracketing from observation tables, including inconclusive cases.
- `audit-check`: out-of-set write targets, foreign connection ids, probe calls ignored.
- `report`: renders every question with answered / partial / not answered / failed; the
  redaction test feeds a state containing an address, token-shaped strings (the
  `server-harness` patterns) and raw ids and asserts none reaches the output.
- `prompt` and the confirmation gates: default No, typed confirmations, no bypass flag.

**Integration against the fakes (`e2e/live-kit.test.ts`, e2e project):** the e2e `Bridge`
harness already runs the server with the fake Gmail, fake Drive and fake OAuth and can
complete a consent by fetching the loopback redirect (as `e2e/connect.test.ts` does). The
test runs `main` with a scripted `Prompt`, the harness's CLI runner and a temp repo root
holding a copy of `docs/scope-matrix.md`, and asserts:

- the full default run plus `--with-doc-replace` and `--with-sharing` completes (the sharing
  prompts flip `shared` in the fake Drive state);
- the fake mailbox's labels and the fake Drive tree equal their initial state except for the
  trashed workspace and the trashed self-sent message;
- every credential is revoked, `agent-token` is gone, `ztab audit verify` passes, and the
  audit-containment check is clean;
- answering No at a step, then resuming, completes with no duplicate operation (client refs)
  and never re-proposes the send;
- a restoration mismatch injected into the fake halts with exit 2 and the remedy text;
- a pre-existing `ztab-live-test` label or folder is refused;
- dry run makes zero CLI calls.

**Stub OAuth and Google HTTP server (§6.9 only):** the `drive.file` module talks REST
directly, so it is tested against a local stub in the style of
`adapters/google/fake/stub-server.ts`: token endpoint (PKCE verifier checked), Drive
`files.get`/`files.create`, Docs `documents.get`, Sheets `spreadsheets.get`, with recorded
response shapes. Tests cover the visible/invisible workspace branches, and that tokens never
reach disk, logs or the report.

## 8. Report

`docs/live-results-<YYYY-MM-DD>.md` (date of the first `--execute`), regenerated from state
after every step and by `--report`. Sections: run metadata (kit version, bridge version and
sha, flags, publishing status; no address), one section per question Q1–Q12 with the
answer, the evidence table (step ids, timestamps, observed fields) and a status
(`answered`, `partial`, `not answered`, `failed`), the restoration checks, the audit
containment result, the consent-screen answers, and a "feeds into" list naming the spec items
each answer informs (v1 OQ1/2/3/5/6, v2 OQ4/9/12, OA-2…OA-9, owner decision #3). Updating
those spec items is the owner's call, after reading the report.

## 9. Implementation slices

- **Session 1:** `plan`, `state`, `ztab`, `prompt`, `grants`, preflight, connect, probes and
  the scope-matrix writer, the Gmail phase, the Drive phase D0–D5, teardown, audit check,
  report, the pure tests and `e2e/live-kit.test.ts` for the default run.
- **Session 2:** `--with-doc-replace`, `--with-sharing`, `--phase expiry`,
  `--with-revocation`, the `drive.file` module with its stub server, and the e2e additions.

Done for each session = `pnpm run check`, `pnpm run smoke` and `pnpm run test:postgres`
green; the live run itself is the owner's.
