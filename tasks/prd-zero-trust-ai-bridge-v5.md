# PRD v5: zero-trust-ai-bridge live approval

Status: requested by the owner on 2026-11-20 (four wishes, quoted in §1) and accepted with the
server-sent event stream as his transport choice; every other open question is answered by its
recommendation (§12), as his standing instruction asks. Addendum to v1, v2, v3 and
[`tasks/prd-zero-trust-ai-bridge-v4.md`](prd-zero-trust-ai-bridge-v4.md) (*v4*). Security basis
[`docs/threat-model.md`](../docs/threat-model.md) (*TM §n*).

**Recommendation in brief.** Add one event port with an in-process adapter and two read-only
server-sent event (SSE) routes, one for an agent credential and one for the owner. An event
says only that a project or a release changed status, with its id, its credential id and the new
status; the client then reads the detail through the GET routes it already uses, so nothing an
agent writes travels on the stream and trusted and untrusted rendering stays where it is.
Polling stays, as the fallback and as the only path when `ZTAB_EVENTS=false`. `ztab call --note`
fills the existing untrusted project note, the panel updates live and may raise a browser
notification built from trusted fields only, and `ztab secrets available` says for each secret
whether this credential's call runs by itself, waits for the owner, or is refused.

---

## 0. How to read this addendum

v1 to v4 stay normative for everything this document does not change. Numbering continues
v4's: architecture sections from §3.62, goals from G20, requirements from FR-100 and SR-51,
stories from US-081, metrics from M30, owner actions from OA-23, file rows from E55, design
choices from D17, residual risks from 19, open questions from 36. Phases continue at Phase 13.
Stories are also called by their build letter: **US-A** = US-081, **US-B** = US-082,
**US-C** = US-083, **US-D** = US-084. File names, env names, routes and error codes follow the
code on branch `live-approval` at `6cd22d1`.

| Earlier text | Status in v5 | Replaced by |
|---|---|---|
| v4 §3.53 `secretsAvailableOutputSchema` (pool, name, placement, hosts, approvalPolicy, releaseMode) | **extended** | `effectiveApproval` per item (§3.68) |
| v1 "the agent polls `GET /api/projects/:id`" for a decision | **kept as fallback** | the agent stream first, polling when the stream is unavailable (§3.65) |

No v1 to v4 guarantee is narrowed: no exception row (X) is added.

---

## 1. Overview

**The request (owner, 2026-11-20, translated).** (1) The agent is told it waits and learns the
decision live; (2) the owner sees which agent asks, for what, and the reason the agent gave;
(3) the panel updates live and can raise a browser notification; (4) a machine that presents its
credential learns what it may use and whether each use waits for him or runs by itself.

**Today.** A call that needs the owner returns `awaiting: 'owner'`; `ztab call --wait` polls
`GET /api/projects/:id` (1 s growing to 5 s); the panel shows credential, operations and an
"Untrusted Project Note" when one was sent, but reloads only on navigation; a webhook may
announce a new request (`ZTAB_NOTIFY_WEBHOOK_URL`). There is no event stream, `ztab call` sends
no note, and `ztab secrets available` gives the secret's `approvalPolicy`, not whether this
credential's call will wait.

**v5** adds the agent and owner streams (§3.64), the client rule (§3.65), `--note` (§3.67),
`effectiveApproval` (§3.68) and the live panel with an opt-in notification (§3.69).

---

## 2. Goals and non-goals

### 2.1 Goals

- **G20 — A waiting client learns a decision within one second in one process.** Measured by:
  a server test from the committed status change to the frame on an open stream, and an
  integration run of `ztab call --wait` (§4, after the merge).
- **G21 — A stream tells nobody more than the GET routes it may call.** Measured by: the
  payload property-name test (§3.63), the two-credential scoping test and the planted-text test
  over the raw stream bytes (US-B).
- **G22 — Discovery and submit never disagree.** Measured by: a table test over every
  combination of `executionMode`, `allowHighRiskAuto` and `approvalPolicy` that compares
  `effectiveApproval` with the outcome of a real submit (US-B).

### 2.2 Non-goals

- A WebSocket, a push service or any channel from the client to the server over the stream.
- Replay: no event ids, no `Last-Event-ID`; a reconnect reads the state again.
- Events as an audit source: a stream writes no audit event, no ledger row and no table row.
- Several server replicas sharing events (residual 19; a later Postgres `LISTEN/NOTIFY` adapter).
- Effective approval on `GET /api/registry/releases`: `grantMode` and `leaseUntil` already say
  whether a release waits (§12 question 40).

---

## 3. Architecture additions (normative)

### 3.62 Threat model delta

**New assets.** A9: open event streams (in-process subscriptions and their sockets). A10: the
event bus contents (ids, credential ids, statuses, held only in memory, never persisted).

**Attacker goals and mitigations.** The attacker is an agent holding its own credential, or a
page in the owner's browser, unless stated otherwise.

| Goal | Path | Mitigation |
|---|---|---|
| Learn about another credential's projects or releases | open `GET /api/events` | an agent stream carries only events whose `credentialId` is the caller's (`statusEventVisibleTo`); test with two credentials |
| Read operation inputs, notes, results, claims or values | read event payloads | the payload schemas are strict and hold ids, `credentialId` and `status` only; a property-name test refuses any other field; a planted-text test over the raw bytes |
| Learn release statuses while releases are off | agent stream with `ZTAB_RELEASE_ENABLED=false` | agents get `release.status` only while the release switch is on, as the agent release routes refuse otherwise |
| Exhaust sockets or memory | open many streams, read none | per-credential and server caps (`429`), a write buffer bound that drops a slow reader, the idle limit, the global request limit and the credential's inbound bucket at open |
| Keep listening after revocation | hold the stream | the principal is re-checked at every heartbeat and the stream ends with `revoked`; a revocation inside this process may end it at once |
| Keep an owner session alive | hold or reopen the owner stream | the open and the re-check read the session and never touch it; idle and absolute session expiry end the stream (`revoked`); a hidden panel reads only for a notification (§3.69) |
| Read the owner stream cross-site | a page in the owner's browser fetches `/api/owner/events` with the cookie | the same checks as every owner route: `SameSite=Strict` cookie, host, `sec-fetch-site` and origin checks, no CORS headers, the owner peer guard |
| Make the panel or a notification speak for the product | text in a note, a project name or a release claim | the notification is built only from trusted fields (§3.69); the note stays in the untrusted lane; planted-text test over every notification |
| Spoof a decision to a waiting agent | forge or alter a frame | a client acts only on what the GET routes return; an event only triggers a read (§3.65) |
| Fill the audit chain or the database | open and close streams in a loop | a stream writes nothing; the inbound bucket bounds the opens |

**Residual risks** (stated in `docs/threat-model.md` by US-B, numbered after TM §13's eighteen):

19. **Several replicas.** The in-process adapter reaches only the streams of the process that
    changed the status. With more than one server replica, set `ZTAB_EVENTS=false` (polling stays
    correct) until a `LISTEN/NOTIFY` adapter exists; with events on, a waiting client on another
    replica learns the decision only at its next read, at the latest after the idle limit.
20. **Panel reads keep a session warm.** A visible panel reads every 15 s while polling and once
    after each stream reopen (§3.65), so a visible tab keeps its session until the absolute limit
    (`ZTAB_SESSION_ABSOLUTE_HOURS`). A hidden tab reads nothing on its own: `ready` and status
    events only mark it stale, and it reads once when it becomes visible. Only with notifications
    on does a hidden panel read, for the notification of a submitted project or a pending release,
    which refreshes the idle timer while agents ask; the absolute limit still ends it.
21. **Timing.** An agent learns the moment the owner decided its own request, as polling already
    shows at a coarser step.
22. **Notification text on the lock screen.** A notification shows credential and profile names
    and counts on the owner's device; it is opt-in per browser.

**Controls that stay.** TM §2 (the browser as a confused deputy), §3 (prompt injection: the note
is untrusted), §10 (webhooks), §12 and §13 unchanged.

### 3.63 Event model

The **event port** carries status events inside the server. Two kinds exist; each is published
**after** the transaction that changed the status committed, never inside it, once per change of
value, whatever caused it (agent, owner, executor, sweeper, revocation). A failed publish never
fails the request that changed the status.

| Event name | Data (strict JSON object, exactly these fields) | Published when |
|---|---|---|
| `project.status` | `{ "projectId": <uuid>, "credentialId": <uuid>, "status": <project status> }` | a project's `status` changes (submit, approve, partial approve, reject, cancel, executor start and finish, undo, expiry) |
| `release.status` | `{ "releaseId": <uuid>, "credentialId": <uuid>, "status": <release status> }` | a release is created (`pending`, or `approved` under a lease) or its `status` changes |

`<project status>` is `projectStatusSchema` (`core/domain/project.ts`), `<release status>` is
`ReleaseStatusSchema` (`core/domain/release.ts`). Builders: `projectStatusEvent(project)` and
`releaseStatusEvent(release)` in `core/domain/events.ts`; data schemas
`ProjectStatusEventDataSchema`, `ReleaseStatusEventDataSchema`.

**Audience** (`statusEventVisibleTo(event, audience)`): the owner stream receives every event;
an agent stream receives an event only when `event.data.credentialId` is the stream's credential
id, and a `release.status` event only while `ZTAB_RELEASE_ENABLED=true`.

**Stream frames.** On the wire a stream carries five event names; `streamEventSchema`
(`core/contract/events.ts`) is the discriminated union over `name`:

| `event:` | `data:` | Meaning |
|---|---|---|
| `ready` | `{ "scope": "agent" \| "owner", "heartbeatSeconds": <int>, "idleSeconds": <int> }` | first frame, written after the subscription is registered |
| `heartbeat` | `{}` | every `heartbeatSeconds` after `ready` |
| `project.status` | as above | a visible status event |
| `release.status` | as above | a visible status event |
| `end` | `{ "reason": "idle" \| "shutdown" \| "revoked" }` | last frame; the server closes the response after it |

Frame text, exactly: `event: <name>\ndata: <JSON.stringify(data)>\n\n` (`encodeStreamEvent`). No
`id:`, no `retry:` and no comment lines are sent. The decoder (`createStreamDecoder`) accepts
`\n`, `\r\n` and `\r` line ends, joins several `data:` lines with `\n`, ignores comments, `id:`,
`retry:` and unknown fields, skips frames whose event name it does not know, and refuses a frame
over `STREAM_MAX_FRAME_CHARS` (65 536) or a known frame whose data fails its schema.

### 3.64 Stream routes

| Method + path | Route key | Capability (callers) | Purpose |
|---|---|---|---|
| `GET /api/events` | `agentEvents` | `event:subscribe` (agent) | status events of the calling credential's projects and releases |
| `GET /api/owner/events` | `ownerEvents` | `event:watch` (owner) | status events of every project and release |

Both sit under the public base path like every route (`/ztab/api/events` on the test cluster).

**Order of checks at open**, each answering the envelope of today's error taxonomy (no new error
code, D17):

1. Authentication and principal kind, exactly as `resolveActor` does today: no or bad token
   `401 unauthorized`; a revoked or expired agent credential `401 credential_expired`; the owner
   stream runs the owner peer guard (`403 forbidden`, `owner_peer_denied`), the session checks and
   the browser source checks; the inbound bucket and the global request limit count the open as
   one request (`429 rate_limited`). The open and the re-check read the session and never touch
   it, so reopening after each `idle` end does not move the session's idle expiry.
2. Capability: an owner on `/api/events` or an agent on `/api/owner/events` is
   `403 forbidden`.
3. Switch: `ZTAB_EVENTS=false` answers `404 not_found` with `details: { "reason": "events_disabled" }`.
4. Kill switch: `ZTAB_KILL_SWITCH=all` refuses the agent stream with `403 forbidden`,
   `details: { "reason": "kill_switch" }`; the owner stream stays available.
5. Caps: `ZTAB_EVENTS_MAX_PER_CREDENTIAL` open streams of the same principal (agent
   credential id, or the owner `authId`, or `owner` when it is null) or `ZTAB_EVENTS_MAX_STREAMS`
   in the process already open answer `429 rate_limited` with
   `details: { "reason": "event_stream_cap", "scope": "credential" | "server", "limit": <int> }`.

The refusals are built by `eventsDisabled()`, `eventStreamKillSwitch()` and
`streamAdmission(counts, limits)` (which returns `eventStreamCapReached(scope, limit)` or `null`)
in `core/domain/events.ts`; clients read the reason with `eventStreamRefusalReason(error)`
(`core/contract/events.ts`), which returns `events_disabled`, `event_stream_cap`, `kill_switch`
or `null`.

**HEAD.** A `HEAD` on either route runs the same checks in the same order and answers their
refusal, or `200` with the stream headers and no body; it never subscribes, so it holds no slot of
either cap.

**Success.** `200` with headers `content-type: text/event-stream; charset=utf-8`,
`cache-control: no-store`, `x-accel-buffering: no` (`EVENT_STREAM_RESPONSE_HEADERS`); the body is
frames only, never an envelope. Clients send `accept: text/event-stream`; the server does not
require it.

**While open.** At each heartbeat tick, in this order (`streamTickOutcome(facts, limits)`):
re-check the principal (credential present, not revoked, not expired; owner token active, or
session neither revoked nor past its idle or absolute expiry) without consuming any bucket and
without touching the session, else `end` `revoked`; then, when `idleSeconds` or more passed since
the later of `ready` and the last status frame of this stream, `end` `idle`; else `heartbeat`. A revocation inside this process may end the stream at
once; the heartbeat bound is normative. On server shutdown every stream gets `end` `shutdown`
before the listener closes; a change of `ZTAB_KILL_SWITCH` needs a restart, so the shutdown end is
the kill switch's clean end. A client whose unread output exceeds 64 KiB is dropped without
`end`. Opening, closing and every frame write nothing to the audit chain or the database.

### 3.65 Client rule (CLI and web, normative)

1. **Subscribe, then read.** Open the stream; after `ready`, read the state through the GET
   routes (`GET /api/projects/:id`, `GET /api/releases/:id`, the lists). A decision committed
   after `ready` arrives as an event; one committed before it is in the read.
2. **Events trigger reads.** On a `project.status` or `release.status` for an item of interest,
   read that item. What the client prints, returns or renders comes from the read, never from
   the event alone.
3. **Fallback.** When the open answers anything but `200` with a `content-type` starting
   `text/event-stream`, when `ready` does not arrive within `readyTimeoutSeconds` (10), or when
   nothing arrives for `silenceHeartbeats` (3) × `heartbeatSeconds`, poll as today. The CLI polls
   for the rest of that wait. The web polls every 15 s while the tab is visible and tries the
   stream again after `retryAfterRefusalSeconds` (60), except after `events_disabled`, which keeps
   it on polling until the page reloads.
4. **Reconnect by end reason** (`EVENT_STREAM_RECONNECT_BY_END_REASON`): `idle` reopens at once;
   `shutdown`, or a drop without `end`, reopens after `reconnectDelayMs(attempt)` (1 s doubling
   to 30 s), polling in between; `revoked` stops streaming, and one read surfaces the auth error.
   Every reopen is rule 1 again: a reconnect needs no replay.
5. **A read that fails for a passing reason is retried.** After `ready`, after an event, after an
   end and while polling, a read answered `rate_limited` or failing in transport (the request
   threw, or a 502, 503 or 504 came without an envelope, which `core/client` marks
   `details.reason: "bridge_unreachable"`) is read again after the poll delay while the stream
   stays open; every other error is final. At `--wait-timeout` the last error is returned with
   its exit code.

The constants live in `core/contract/events.ts`: `EVENT_STREAM_CLIENT` =
`{ readyTimeoutSeconds: 10, silenceHeartbeats: 3, fallbackPollSeconds: 15,
retryAfterRefusalSeconds: 60, reconnectBaseMs: 1000, reconnectMaxMs: 30000 }` and
`EVENT_STREAM_RECONNECT_BY_END_REASON` = `{ idle: 'reopen_now', shutdown: 'reopen_after_delay',
revoked: 'stop' }`; `reconnectDelayMs(attempt)` is `min(30000, 1000 × 2^attempt)` for attempt
0, 1, 2…. The transport is
`createApiClient(…).agentEvents(signal)` and `.ownerEvents(signal)` (`core/client/events.ts`),
which return `Result<AsyncIterable<StreamEvent>, AppError>`: an error envelope becomes its
`AppError`, a non-stream answer `internal`; the iterable ends without throwing on a drop, an
abort, or a malformed frame.

### 3.66 Configuration

| Key | Default | Bounds | Meaning |
|---|---|---|---|
| `ZTAB_EVENTS` | `true` | `true`, `false` | the stream switch; `false` answers `events_disabled` and leaves polling as the only path |
| `ZTAB_EVENTS_HEARTBEAT_SECONDS` | 15 | 5..60 | heartbeat and re-check period |
| `ZTAB_EVENTS_IDLE_SECONDS` | 300 | 30..3600, at least twice the heartbeat | a stream without a status event this long ends with `idle` |
| `ZTAB_EVENTS_MAX_PER_CREDENTIAL` | 4 | 1..32 | open streams per agent credential or owner principal |
| `ZTAB_EVENTS_MAX_STREAMS` | 64 | 1..1024 | open streams per server process |

In `serverEnvSchema` (`core/server/config.ts`) and `.env.example`; read through
`eventsSwitchOn(env)` and `eventStreamLimitsFrom(env)`, which returns `EventStreamLimits`
(`core/domain/events.ts`).

### 3.67 The reason, and telling the agent it waits

`ztab call … --note <text>` sends `note` on the draft project it creates
(`POST /api/projects`, `projectCreateInputSchema.note`, at most 2000 characters, untrusted, shown
under "Untrusted Project Note"). With `--project <id>` it is refused (`validation`,
`options_conflict`), since the note belongs to the project. A release keeps its own `claim`.
When `ztab call --wait` (or any CLI wait on a project or a release) learns that the item waits
for the owner, it writes exactly one line to stderr before waiting:
`ztab: waiting for the owner to approve project <projectId>` or
`ztab: waiting for the owner to approve release <releaseId>`; stdout and the `--json` envelope
are unchanged.

### 3.68 Effective approval

`GET /api/registry/secrets` items gain `effectiveApproval`: `auto` (the call runs by itself),
`owner` (it waits for the owner) or `refused` (it is refused with `approval_required`: this
credential cannot ask). The value is `decideSecretCall(credential, secret.approvalPolicy).effectiveApproval`
(`core/domain/secret-call.ts`; the decision is `{ effectiveApproval: 'auto' | 'owner' }` or
`{ effectiveApproval: 'refused', reason }`), the same function the server calls at propose and
submit time for every secrets-custody operation, turning a refusal into its error with
`secretCallRefusal(decision)`. The schema is `EffectiveApprovalSchema`:

| `executionMode` | `allowHighRiskAuto` | `approvalPolicy` | Decision |
|---|---|---|---|
| `approval` | any | any | `owner` |
| `auto` | `false` | any | `refused`, reason `high_risk_auto_off` |
| `auto` | `true` | `auto` | `auto` |
| `auto` | `true` | `batch` | `refused`, reason `secret_policy_batch` |

At submit, `refused` keeps today's errors exactly: `high_risk_auto_off` is
`approval_required` "Operation requires owner approval" without details, `secret_policy_batch`
is `approval_required` "The secret requires owner approval" with
`details: { "reason": "secret_policy_batch" }`. The kill switch and the rate limits are outside
this field. The schema field is optional on the wire, so a client tolerates a server older than
v5; a v5 server always sends it.

### 3.69 Web panel: live, and the browser notification

- The panel opens the owner stream on sign-in and follows §3.65: an event reloads the project
  list, the pending releases and the open detail when its id matches. A small trusted indicator
  shows "Live" or "Polling".
- **Browser notification, opt-in per browser.** A toggle "Notify me in this browser" stores
  `ztab.notify=on` in `localStorage` and asks `Notification.requestPermission()`. When it is on
  and the tab is hidden, a project entering `submitted` with write items awaiting approval, or a
  release entering `pending`, raises one notification, title `ztab approval`, body
  `<credential name>: <n> operation(s) wait for approval` or
  `<credential name>: release of <profile name> waits for approval`, tag
  `ztab-project-<id>` or `ztab-release-<id>`; a click focuses the tab and opens the item.
- **Trusted fields only**: credential name, profile name, counts and the kind of item. Never the
  project name, the note, operation inputs, a claim, or anything else an agent wrote.
- **Coordinated live reads.** Status events and `ready` mark the project list, the pending
  releases and the open detail stale; the panel reads at once on the first mark and then at most
  once per 10 s window (`LIVE_RELOAD_WINDOW_MS`), with one shared `GET /api/projects` feeding the
  list and the waiting counter. A live detail reload reads `GET /api/projects/:id` only. The answer
  of the latest issued read wins, and a failed live reload keeps what is shown. The notification
  path and the pending release cards share one budget of 8 item reads a minute; a pending release
  card past it shows the trusted summary of its list row with approval disabled and loads its
  details on the owner's click. The notification path reads the credential names once a minute,
  and again for a name it does not hold only out of the 8 item reads, so the event-driven reads
  of one panel stay at about 30 a minute, well below the owner bucket
  (`ZTAB_GLOBAL_OWNER_REQUESTS_PER_MINUTE`, default 120), whatever an agent publishes.
- **A hidden tab does not read for the panel.** While the tab is hidden, `ready`, an end and a
  status event only mark the panel stale; when the tab becomes visible it reads once. The only
  reads of a hidden tab are the notification's, and only while the toggle is on (residual 20).

### 3.70 What stays untouched, and files touched

Untouched: scrubbing, host allowlists, the approval binding (`expectedProjectHash`,
`expectedReleaseHash`), the release switches and lifecycle, the webhook notifier, the egress and
process import rules, every existing route's answer, and the polling paths.

| # | File(s) | Story | Change |
|---|---|---|---|
| E55 | `core/domain/events.ts`, `core/domain/secret-call.ts`, `core/domain/actor.ts`, `core/domain/index.ts` | US-A | event data, builders, audience, tick and admission rules; `decideSecretCall`; capabilities `event:subscribe`, `event:watch` |
| E56 | `core/contract/events.ts`, `core/contract/routes.ts`, `core/contract/index.ts`, `docs/http-api.md` | US-A | frames, encoder, decoder, client constants, routes, docs, `effectiveApproval` |
| E57 | `core/server/config.ts`, `.env.example` | US-A | §3.66 keys and readers |
| E58 | `core/client/events.ts`, `core/client/http.ts` | US-A | the stream transport both clients call |
| E59 | `apps/server/src/app.ts`, `apps/server/src/app.test.ts` | US-A then US-B | US-A mounts both routes answering `events_disabled`; US-B replaces them |
| E60 | `core/server/**`, `adapters/events/**` (new), `apps/server/src/**`, `docs/threat-model.md` | US-B | port, adapter, publishing, stream use case, effective approval at submit and discovery, TM §14 |
| E61 | `apps/cli/src/**`, `core/client/**` beyond E58, `docs/agents/README.md`, `docs/agents/skill/SKILL.md` | US-C | `--note`, stream-first waits, the stderr line, `ztab events`, `effectiveApproval` output, agent guide |
| E62 | `apps/web/src/**`, `e2e-web/**` | US-D | live panel, indicator, notification |

---

## 4. User Stories

The v1 to v4 §4 rules apply: `pnpm run check` and `pnpm run smoke` green, smoke only grows, zero
code comments except `// why:`. US-B, US-C and US-D are built at the same time in separate
worktrees from the US-A commit; each touches only its own rows of §3.70, so they merge without
conflict. A story that cannot pass a gate before the others land (an e2e that needs the real
server) uses the fakes its layer already uses, and the integration step below closes the loop.

### Phase 13 — Live approval

### US-081 (US-A): Contract and domain
**Description:** As the three implementers, we want one fixed contract, so we build in parallel
and meet at merge.

**Acceptance Criteria:**
- [ ] §3.63 schemas, builders and audience rule; §3.64 routes, capabilities and `API_ROUTE_DOCS`; §3.65 constants, `encodeStreamEvent`, `createStreamDecoder`, `reconnectDelayMs`; §3.66 keys and readers; §3.68 `decideSecretCall` and the optional field
- [ ] Both routes mounted in `apps/server/src/app.ts`, authenticated and authorised, answering `404 not_found` `events_disabled`; the route principal matrix covers `ownerEvents`
- [ ] `core/client` `agentEvents`, `ownerEvents` per §3.65
- [ ] Tests: frame round trip for every event name; decoder on split chunks, `\r\n`, comments, unknown names, oversize and bad data; a property-name test that no event data schema holds anything beyond ids, `credentialId`, `status`, `scope`, `heartbeatSeconds`, `idleSeconds`, `reason`; audience table; tick order (revoked before idle); admission caps; the §3.68 table; env defaults, bounds and `.env.example`; client transport on a stream, an error envelope, a non-stream answer and a drop
- [ ] `docs/http-api.md` regenerated; typecheck, lint, knip and the touched vitest files green

### US-082 (US-B): The server
**Description:** As an agent and as the owner, I want the server to push status changes over a
bounded stream, so we learn decisions at once without reading more than our GET routes give.

**Acceptance Criteria:**
- [ ] Event port in `core/server/ports.ts`, in-process adapter in `adapters/events/`, wired in `composition.ts`; publish after commit at every status change of §3.63 (test: a rolled-back transaction publishes nothing)
- [ ] Stream use case and the two routes per §3.64, replacing the US-A handlers, frames written only through `encodeStreamEvent`, headers `EVENT_STREAM_RESPONSE_HEADERS`
- [ ] Tests: check order and every error answer of §3.64; `ready` before any status frame; scoping with two credentials; release events withheld from agents while releases are off; caps per principal and per server; revoked credential, revoked session, expired session and rotated owner token each end with `revoked` within one heartbeat (injected clock and timer); idle end; shutdown end; slow reader dropped; heartbeats consume no bucket and do not touch the session; audit and table row counts unchanged by streams; planted text in a note, a project name and a claim absent from the raw stream bytes
- [ ] `availableSecrets` fills `effectiveApproval` from `decideSecretCall`; propose and submit route secrets-custody operations through the same call; the G22 table test runs a real submit per combination and compares
- [ ] `docs/threat-model.md` §14 "Live approval (PRD v5)" with §3.62's rows and residuals 19-22
- [ ] Route principal matrix in `app.test.ts` updated for the real routes; `pnpm run check` and `pnpm run smoke` pass

### US-083 (US-C): The CLI and core/client
**Description:** As an agent, I want `ztab` to send my reason, tell me I wait and return the
decision as soon as it is taken, so my user knows what happens.

**Acceptance Criteria:**
- [ ] `ztab call --note <text>` per §3.67, refused with `--project`; a note over 2000 characters exits 2 and creates no project
- [ ] Every CLI wait (`call --wait`, `project submit --wait`, `project approve --wait`, `release run`, `release exec-credential`, `release git-credential get`, `release print`) follows §3.65 with the stream of its principal (agent or owner), falls back to the existing polling, keeps `--wait-timeout` and its exit codes
- [ ] The one stderr line of §3.67 when an item waits for the owner
- [ ] `ztab events` prints each frame as one JSON line `{"name":…,"data":…}` until `end` or Ctrl-C (`--json` unchanged otherwise)
- [ ] `ztab secrets available` shows `effectiveApproval` (human: `runs by itself`, `waits for the owner`, `refused`; absent: `unknown`)
- [ ] `docs/agents/README.md` and `skill/SKILL.md`: send `--note` with the user's reason, tell the user the project id while waiting; examples in `e2e/agent-guide.test.ts` stay green
- [ ] Tests against a fake API: stream path, each fallback trigger, each end reason, the stderr line, `--note`
- [ ] `pnpm run check` and `pnpm run smoke` pass

### US-084 (US-D): The web panel
**Description:** As the owner, I want the panel to update by itself and, if I opt in, to notify
me, so I answer an agent without watching the page.

**Acceptance Criteria:**
- [ ] §3.69: owner stream with the §3.65 rule, the indicator, the 15 s visible-tab fallback poll, the toggle, permission request, notification text, tag and click
- [ ] Tests (fake client): events reload the right lists and the open detail; fallback on `events_disabled`, `event_stream_cap` and a drop; reconnect on `idle`; no notification while visible or while the toggle is off; planted agent text (project name, note, claim) never reaches the `Notification` constructor
- [ ] `e2e-web/*.spec.ts` screenshot: the indicator and the toggle
- [ ] `pnpm run check` and `pnpm run smoke` pass

**Integration after the merge (orchestrator, no story).** Merge US-B, US-C and US-D in any
order, then add to smoke: an agent `ztab call --wait` on a `batch` secret waits, its stderr
carries the waiting line, the owner approves, and the call returns `executed` with the stream
log showing `ready`, `project.status` `approved` or `executing`, then `executed`; with
`ZTAB_EVENTS=false` the same run passes by polling.

---

## 5. Review instead of an audit phase

No audit phase like v3 §5 or v4 §5: v5 moves no value and narrows no guarantee. After the
integration step, one code review pairs a Claude and a GPT finder (security pair for US-B) over
the merged diff, with focus on the scoping rule, the re-check at heartbeat, the caps, and the
notification's fields.

---

## 6. Functional Requirements

- FR-100: An agent credential can open a stream of status events of its own projects and releases.
- FR-101: The owner can open a stream of status events of every project and release.
- FR-102: Clients learn decisions from the stream when it is available and by polling otherwise.
- FR-103: `ztab call --note` records the agent's reason on the project, shown as untrusted.
- FR-104: CLI waits announce on stderr that the owner is awaited.
- FR-105: The web panel updates without navigation and, opted in per browser, raises a notification.
- FR-106: Secret discovery tells each credential whether its call runs by itself, waits, or is refused.

## 7. Security Requirements

- SR-51: **A stream carries ids, statuses and stream control only**, and an agent stream only its own credential's items, and releases only while releases are on.
- SR-52: **Streams are bounded**: caps per principal and per process, heartbeat re-check, idle end, slow-reader drop.
- SR-53: **A stream ends when its principal ends**, within one heartbeat.
- SR-54: **Nothing an agent writes speaks as the product**: notifications from trusted fields only, the note in the untrusted lane.
- SR-55: **Effective approval and submit share one function.**

## 8. Technical considerations

**Layering.** Event data, the audience, tick and admission rules and `decideSecretCall` are pure
in `core/domain`; the frame grammar and client constants are in `core/contract`; the transport is
in `core/client` and uses `fetch` with a streamed body, so `apps/web` keeps its ban on direct
`fetch` and `EventSource`. The server needs a timer for heartbeats; it is injected, so tests run
on a fake clock. The in-process adapter keeps subscriptions in memory and never awaits a
subscriber inside a publish.

**Testing.** Streams are tested through `app.request` with a reader on the response body and an
injected clock; no test sleeps on wall time.

## 9. Success Metrics

| # | Metric | Target | How measured |
|---|---|---|---|
| M30 | Fields in event data beyond §3.63 | 0 | property-name test |
| M31 | Status change to frame, one process | < 1 s | US-B test |
| M32 | Combinations where discovery and submit disagree | 0 | G22 table test |

## 10. Owner actions

| # | Action | Command / place |
|---|---|---|
| OA-23 | Turn browser notifications on in the panel, if wanted | panel toggle "Notify me in this browser" |
| OA-24 | Before running several server replicas, set `ZTAB_EVENTS=false` | server environment (residual 19) |

## 11. Prior art

- **Server-sent events** (WHATWG HTML, "Server-sent events"): the frame grammar of §3.63; the
  browser's `EventSource` is not used, since `apps/web` talks HTTP only through `core/client`.
- **The GitHub and Kubernetes watch pattern**: a watch tells that something changed and the
  client re-reads, which is §3.65's subscribe-then-read.

## 12. Questions answered by the recommendation

Each entry gives the answer taken and, in one line, the alternative.

36. **Transport.** SSE, the owner's choice (2026-11-20). *Alternative:* a WebSocket, two-way, which the bridge does not need and an ingress handles less plainly.
37. **Default of `ZTAB_EVENTS`.** `true`: the stream carries nothing a GET does not. *Alternative:* `false` like the release switch, at the cost of the owner's wish working only after a config change.
38. **No lost decision.** Subscribe, then read (§3.65). *Alternative:* `ready` carries the current state, which duplicates every GET's visibility rule on the stream.
39. **Event payload.** Ids and status only. *Alternative:* names and counts in the event, saving reads but widening the stream surface.
40. **Releases in effective approval.** Not added. *Alternative:* `effectiveApproval` on `GET /api/registry/releases` too, from `releaseEffectiveMode` and `releaseLeaseLive`.
41. **Owner cap.** Per owner `authId`, like a credential. *Alternative:* the server cap only, which lets one tab storm starve agents.
42. **A credential that cannot call a secret.** Listed with `refused`. *Alternative:* hidden from discovery, leaving the agent unable to tell why.
43. **When a notification fires.** Only while the tab is hidden. *Alternative:* always, which duplicates what the visible panel already shows.
44. **Where the stream transport is built.** In US-A, since US-C and US-D both call it at the same time. *Alternative:* in US-C, with US-D waiting for it.
45. **`effectiveApproval` on the wire.** Optional, always sent by a v5 server. *Alternative:* required, which makes a v5 client fail against an older server.
46. **Does opening the owner stream count as owner activity?** No: the open and the re-check read the session without touching it, and a hidden panel defers its reads until it is visible, so a forgotten tab still meets the 30-minute idle expiry. *Alternative:* the open touches like every owner GET, which keeps a background tab's session alive until the absolute limit by idle reopens alone.
47. **HEAD on a stream route.** The open checks and the stream headers, with no subscription. *Alternative:* refuse `HEAD` with 405, which breaks the HTTP rule that `HEAD` mirrors `GET` and leaves Hono's implicit `HEAD` handling to be disabled route by route.
48. **Which read errors a wait outlives.** `rate_limited` and a transport failure marked `bridge_unreachable`, so a wait survives the restart of the single process (§3.65 rule 4) and a rate-limited read; every other error stays final. *Alternative:* every error final, as v4 polling, which ends a wait on the first refused connection after `end shutdown`.
49. **How fast the panel follows events.** Read at once, then at most once per 10 s window, with one budget of 8 item reads a minute shared by the notification and the pending release cards (a card past it loads its details on the owner's click) and one name read a minute, a further name read for a name the panel does not hold coming out of the 8 item reads, so a panel spends about 30 owner requests a minute at most and an agent cannot empty the owner bucket through it (v2 SR-25a). *Alternative:* a read per event, which lets any agent lock the owner out by creating drafts.

**Design choices of this draft** (the owner may reverse any):

| # | Choice | Where |
|---|---|---|
| D17 | No new error code; `details.reason` on existing codes (`events_disabled`, `event_stream_cap`, `kill_switch`) | §3.64 |
| D18 | Two routes and two capabilities, not one route that branches on the principal | §3.64 |
| D19 | No event ids and no replay | §2.2, §3.65 |
| D20 | A named `heartbeat` event, not an SSE comment, so every client sees liveness through one parser | §3.63 |
| D21 | US-A mounts both routes answering `events_disabled`, so the clients' fallback works before US-B lands | §3.70 E59 |

## 13. Open items after the review (for the owner)

The review of this phase closed L-1 to L-6, G-1, N-1 and N-2 with a test each. Its last
verification (at `5222e37`, by Claude Opus, judged by Claude Fable) accepted
four more findings, none critical or high. They are recorded as follow-up work rather than prerequisites of that phase;
follow-up K-8 takes them on a branch of its own with the three gates.

| # | Severity | What is open | What closes it |
|---|---|---|---|
| P-1 | medium | No test pins that the notification path and the pending release cards draw on ONE item budget (§3.69). The behaviour is right today; giving the notification path a budget of its own would leave every existing test green. | The test "spends one item budget for the hidden notifications and the pending release cards" in `apps/web/src/App.test.tsx`; the verification wrote it and saw it pass on the code and fail under that change. |
| P-2 | low | Moving between `/releases` and the project list remounts the pending release cards, and each mount takes an item read. After the owner's own navigation some cards show the summary with "Show details", and a notification in a hidden tab can stay silent for up to a minute. Fail-closed: such a card never approves. | Remember which release ids already got a read in this panel, so only an id a live refresh brings in costs one. |
| P-3 | low | A project detail whose first read of the operations catalog failed stays on its error page: live reloads read the project only (§3.69) and no longer re-read the catalog. The owner recovers by leaving the page and coming back. | A "Retry" button on the detail's error state, an owner click outside the budget. |
| P-4 | low | Development only (React StrictMode runs effects twice): each card takes two item reads, so with five pending releases two cards show the summary. A production build is not affected. | The same remembered ids as P-2. |
