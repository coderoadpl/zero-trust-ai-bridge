# Gmail scope matrix

Google's configuration page and its tool reference disagree about which scope each Gmail
call needs, so this table is **not** filled from documentation. Each row is filled from
what a real personal account answers when `ztab google probe` issues the minimal harmless
call for that operation — a 403 is the evidence, a 404/400/409 is the evidence that the
scope was enough.

The bridge asks for the minimal covering set over the registry (expected
`gmail.modify` + `gmail.send`); the per-operation scopes below are what
`scope_missing` is checked against, not what is requested.

## How the owner fills it

1. Connect the account once: `ztab google connect --label personal`.
2. For each operation id in the table:
   `ztab google probe --operation <id> --json` (add `--connection <id>` when more than one
   connection is active).
3. Copy `outcome`, `status` and `errorCode` into the row and date it.
4. Re-run after every consent change; a scope revoked in the Google account page shows up
   as `scope_missing` here before it shows up as a failed project.

The probe never writes an `OperationRecord`. Every probe call is audited as `google.call`
with `callKind: 'probe'`, so `ztab audit list` is the record of what was asked and when.

## What each probe actually sends

| Operation id | Declared scope | Probe call | Harmless because |
|---|---|---|---|
| `gmail.labels.list` | `gmail.readonly` | `labels.list` | read-only |
| `gmail.messages.list` | `gmail.readonly` | `messages.list maxResults=1` | read-only |
| `gmail.messages.get` | `gmail.readonly` | `messages.get id=0000000000000000` | the id does not exist |
| `gmail.threads.get` | `gmail.readonly` | `threads.get id=0000000000000001` | the id does not exist |
| `gmail.messages.modify` | `gmail.modify` | `messages.modify` on the absent id with empty label sets | the id does not exist |
| `gmail.threads.modify` | `gmail.modify` | `threads.modify` on the absent id with empty label sets | the id does not exist |
| `gmail.labels.create` | `gmail.modify` | `labels.create name=INBOX` | the system label name is always rejected |
| `gmail.drafts.create` | `gmail.modify` | `drafts.create` into the absent thread id | the thread id does not exist |
| `gmail.messages.send` | `gmail.send` **(verify)** | `messages.send` with no recipient | Google rejects a message without a recipient |
| `gmail.messages.trash` | `gmail.modify` | `messages.trash` on the absent id | the id does not exist |
| `gmail.messages.untrash` | `gmail.modify` | `messages.untrash` on the absent id | the id does not exist |

The two probes worth watching on the first live run are `gmail.drafts.create` and
`gmail.labels.create`: both rely on Google refusing the request before it creates
anything. If a draft or a label does appear, delete it and record that here. Because these
three probes are write-shaped, `ZTAB_KILL_SWITCH=all` refuses the probe route outright
(`forbidden`); `agent-writes` leaves it available, since a probe is owner-initiated.

## Observed matrix

To be filled from live 403s. Until an owner runs the probes against a real personal
account every row stays `not probed`; nothing in the bridge reads this file.

| Operation id | Declared scope | Outcome | HTTP status | Error code | Probed at |
|---|---|---|---|---|---|
| `gmail.labels.list` | `gmail.readonly` | not probed | — | — | — |
| `gmail.messages.list` | `gmail.readonly` | not probed | — | — | — |
| `gmail.messages.get` | `gmail.readonly` | not probed | — | — | — |
| `gmail.threads.get` | `gmail.readonly` | not probed | — | — | — |
| `gmail.messages.modify` | `gmail.modify` | not probed | — | — | — |
| `gmail.threads.modify` | `gmail.modify` | not probed | — | — | — |
| `gmail.labels.create` | `gmail.modify` | not probed | — | — | — |
| `gmail.drafts.create` | `gmail.modify` | not probed | — | — | — |
| `gmail.messages.send` | `gmail.send` | not probed | — | — | — |
| `gmail.messages.trash` | `gmail.modify` | not probed | — | — | — |
| `gmail.messages.untrash` | `gmail.modify` | not probed | — | — | — |

Open questions this table is expected to settle:

- does `labels.create` need `gmail.labels` on top of `gmail.modify` on a personal account?
- does `messages.send` accept `gmail.compose`, or is `gmail.send` required?
- `https://mail.google.com/` is never requested and never probed (SR-13).

# Drive scope matrix

Drive support uses the broad `drive` scope for writes and `drive.readonly` for reads, then
narrows inside the bridge. These rows stay `not probed` until the owner performs OA-4
against a live personal account.

`drive.files.replaceDocContent` is registered only for `ZTAB_DRIVE_ADAPTER=fake` or when
`ZTAB_DRIVE_ENABLE_DOC_REPLACE=true`, because OA-4 still has to confirm the live Docs
replacement mechanism.

## What each Drive probe actually sends

| Operation id | Declared scope | Probe call | Harmless because |
|---|---|---|---|
| `drive.files.list` | `drive.readonly` | `files.list pageSize=1` under an absent parent id | read-only |
| `drive.files.get` | `drive.readonly` | `files.get` on an absent id | the id does not exist |
| `drive.files.readContent` | `drive.readonly` | `files.get alt=media` on an absent id | the id does not exist |
| `drive.files.create` | `drive` | `files.create` under an absent parent id | the parent id does not exist |
| `drive.files.copy` | `drive` | `files.copy` from an absent id | the source id does not exist |
| `drive.files.updateContent` | `drive` | `files.update` media upload to an absent id | the id does not exist |
| `drive.files.replaceDocContent` | `drive` **(verify)** | `files.update` media upload to an absent id | the id does not exist |
| `drive.files.rename` | `drive` | `files.update` metadata on an absent id | the id does not exist |
| `drive.files.move` | `drive` | `files.update addParents` on an absent id | the id does not exist |
| `drive.files.trash` | `drive` | `files.update trashed=true` on an absent id | the id does not exist |
| `drive.files.untrash` | `drive` | `files.update trashed=false` on an absent id | the id does not exist |

## Observed Drive matrix

| Operation id | Declared scope | Outcome | HTTP status | Error code | Probed at |
|---|---|---|---|---|---|
| `drive.files.list` | `drive.readonly` | not probed | — | — | — |
| `drive.files.get` | `drive.readonly` | not probed | — | — | — |
| `drive.files.readContent` | `drive.readonly` | not probed | — | — | — |
| `drive.files.create` | `drive` | not probed | — | — | — |
| `drive.files.copy` | `drive` | not probed | — | — | — |
| `drive.files.updateContent` | `drive` | not probed | — | — | — |
| `drive.files.replaceDocContent` | `drive` | not probed | — | — | — |
| `drive.files.rename` | `drive` | not probed | — | — | — |
| `drive.files.move` | `drive` | not probed | — | — | — |
| `drive.files.trash` | `drive` | not probed | — | — | — |
| `drive.files.untrash` | `drive` | not probed | — | — | — |
