# Security audit 2026-09-24

## Scope

The audit covered the attack surfaces in `docs/threat-model.md`: SR-23
co-located agent and owner-credential trust, remote owner mode, browser confused
deputy requests, prompt-injection preview rendering, confused-deputy credential
issuance, ledger exfiltration, preview/approval/execution TOCTOU, audit-anchor
tamper evidence, retention, undo safety and trash recovery.

The first scoped PoC gap was SR-21: with no owner authentication, an agent
process on the same host that omitted its bearer satisfied the owner check. It
could mint an `auto` credential with `allowHighRiskAuto`, perform zero-approval
trash writes and rotate the master key. Phase 5 replaces that model with SR-23:
owner capability requires an owner token or owner session plus the peer guard.
The remaining boundary is the owner credential and the OS users that can read
it.

PoC-specific gaps also included stale-preview approval evidence, trusted
preview injection, anchor truncate-and-regrow detection, key-rotation audit,
retention coverage, kill-switch observability, failed-auth throttling, remote
owner peer allowlisting, advisory `q` constraints, plaintext audit export,
denied consent scopes, production dependency audit policy, and explicit
documentation of fixed-window request limiting.

## Method

Two independent auditors reviewed the Phase 4 tree against PRD §3, SR-1..SR-22,
§8, the threat model, and the US-033 checklist. An arbiter reconciled duplicate
findings, severity, and disposition. This document records the accepted
findings supplied to the implementing agent; the implementing agent performed
remediation and regression-test updates only.

## Findings

| id | severity | area | status | fix | regression test file |
|---|---|---|---|---|---|
| A-1 | high | owner loopback trust | fixed for agents under a uid separate from both the bridge and the owner CLI user | Owner authentication added through setup-code bootstrap, explicit owner token files, server-side web sessions, removal of loopback-as-owner, token rotation and session revocation. An agent that can read the owner token file remains owner-equivalent. | `apps/server/src/app.test.ts`, `core/server/usecases/owner-auth.test.ts`, `adapters/db/repositories.test.ts`, `apps/cli/src/cli.test.ts`, `apps/web/src/App.test.tsx`, `e2e-web/owner-sessions-ui.spec.ts` |
| A-3 | high | preview approval TOCTOU | fixed | Approval accepts per-item expected pre-state evidence; previews refresh `projectHash`; CLI refreshes missing/stale previews and exits non-zero | `core/server/usecases/projects.test.ts`, `apps/cli/src/cli.test.ts` |
| A-4 | high | trusted preview injection | fixed | Send and draft previews keep subject/body/recipients in `untrusted`; trusted preview schema rejects newlines; CLI fences multiline trusted values | `adapters/google/operations/gmail/handlers.test.ts`, `core/contract/routes.test.ts`, `apps/cli/src/cli.test.ts` |
| A-6 | high | audit anchor truncate/regrow | fixed | Shared anchor contradiction predicate includes hash at anchored sequence; CLI asks server for `hashAtSeq` before appending | `core/contract/routes.test.ts`, `apps/cli/src/cli.test.ts`, `apps/server/src/anchor.test.ts` |
| A-7 | high | key rotation audit and operator safety | fixed | Non-dry-run rotation requires env-update acknowledgement, audits `keys.rotated`, warns about `ZTAB_MASTER_KEY`, and boot errors are redacted | `core/server/usecases/keys.test.ts`, `apps/server/src/composition.test.ts`, `apps/cli/src/cli.test.ts` |
| A-8 | high | retention coverage | fixed | Sweep purges previews, result previews, and old `google.call` audit payloads while preserving chain verification | `adapters/db/repositories.test.ts`, `core/server/usecases/retention.test.ts` |
| A-2 | medium | kill switch and submit/executor honesty | fixed | `submitProject` refuses under `agent-writes`; executor fails remaining approved records instead of leaving them stranded | `core/server/usecases/projects.test.ts`, `core/server/usecases/executor.test.ts` |
| A-5 | medium | agent operation detail leakage | fixed | Agent views omit preview, resultPreview and preState, and project results through a minimal result view | `core/server/usecases/projects.test.ts`, `core/contract/routes.test.ts` |
| A-9 | medium | unparsed path ids and error logging | fixed | Every `:id`/`:pendingId` route zod-parses UUIDs to `not_found`; `app.onError` and boot failures log through the redactor | `apps/server/src/app.test.ts` |
| A-10 | medium | retention sweep observability | fixed | Retention days default a sweep interval, and health reports retention and sweep state | `core/server/config.test.ts`, `core/server/usecases/health.test.ts` |
| A-11 | medium | audit anchor off by default visibility | fixed | Health and boot warn when anchor is off; `.env.example` uses a concrete anchor path | `core/server/usecases/health.test.ts`, `apps/cli/src/cli.test.ts` |
| A-14 | medium | failed-auth throttling | fixed | DB-backed failed-auth buckets by peer and credential id run before scrypt verification | `apps/server/src/app.test.ts`, `adapters/db/rate-limit.test.ts` |
| A-15 | medium | remote owner peer scope | fixed | `ZTAB_OWNER_PEER_ALLOWLIST` gates remote owner mode and health reports it | `core/server/config.test.ts`, `apps/server/src/app.test.ts` |
| A-16 | medium | advisory query constraints | fixed | `q` is advisory in the catalog and issuance emits `advisory_constraint` warnings | `core/server/usecases/credentials.test.ts`, `core/server/registry.test.ts` |
| A-17 | medium | plaintext audit export | fixed | Export uses `0600`, create-only `wx`, maps `EEXIST`, and `*.jsonl` is ignored | `apps/cli/src/cli.test.ts` |
| A-12 | low | content-type overclaim | fixed | Body-bearing write requests without JSON content type are rejected; threat model names fetch/origin checks as load-bearing | `apps/server/src/app.test.ts` |
| A-18 | low | kill-switch observability | fixed | Health reports normalized kill-switch state and human CLI prints warnings | `core/server/usecases/health.test.ts`, `apps/cli/src/cli.test.ts` |
| A-19 | low | denied scopes returned by consent | fixed | `completeConnection` rejects returned denied scopes and consumes the pending flow | `core/server/usecases/connections.test.ts` |
| A-20 | low | production dependency gate | fixed | `check` runs `pnpm audit --prod --audit-level=high`; dev-only advisories are documented | `package.json`, `docs/threat-model.md` |
| A-21 | low | MIME address invariant | fixed | Gmail client MIME builder validates recipients with `z.email()` | `adapters/google/client.test.ts` |
| A-22 | info | security headers | fixed | `X-Frame-Options` is `DENY`, matching `frame-ancestors 'none'` | `apps/server/src/app.test.ts` |
| A-23 | info | global limiter model | fixed | Threat model documents the per-process fixed-window global limiter and tolerated 2x boundary burst | `apps/server/src/app.test.ts` |

Merged findings: A-13 (CLI preview-freshness constant duplicating
`ZTAB_PREVIEW_TTL_MINUTES`) was merged into A-3; same code path, same fix.

## A-1 fix record

**Problem.** With no bearer and a loopback peer, every owner capability is
available. A co-located agent can omit its bearer, mint an auto credential with
`allowHighRiskAuto`, execute trash writes with no Approval row, and rotate the
master key.

**Fix.** US-036 added setup-code bootstrap, owner-token storage and
`owner:manage`. US-037 added `ztab owner init`, the server lock and
`owner:reset`. US-038 put owner bearer selection into the CLI and harnesses.
US-039 added server-side web sessions. US-040 removed "no bearer from loopback
= owner" and pinned the regression. US-041 added owner-token rotation, session
listing, revoke-all and this fix record.

**Regression evidence.** `apps/server/src/app.test.ts` covers no-bearer A-1
regressions, owner principal resolution, token rotation and session revocation
routes. `core/server/usecases/owner-auth.test.ts` covers owner-token,
session-list and rotation use-cases without exposing secrets. `adapters/db/repositories.test.ts`
covers atomic rotation of token and sessions. `apps/cli/src/cli.test.ts` covers
owner token-file selection, rotation replacement and session commands.
`apps/web/src/App.test.tsx` and `e2e-web/owner-sessions-ui.spec.ts` cover the
admin sessions table and "Sign out everywhere".

**Residual.** A-1 is fixed for agents under a uid separate from both the bridge
and the owner CLI user. An agent that can read `ZTAB_DB_PATH`, `.env` or the
owner token file remains owner-equivalent. A host-only HTTP session cookie can
also be sent to another service on the same host if the owner browses it in the
signed-in profile. The server now revokes session replay from a different peer,
but same-host browser traffic should use `https` with `ZTAB_PUBLIC_ORIGIN`
(Secure `__Host-` cookie), a dedicated hostname, or a signed-in profile that
does not visit other ports of the bridge host.

## Rejected findings

None.

## Residual risks

- Any process that can read the bridge data directory, `.env` with
  `ZTAB_MASTER_KEY`, or the owner token file remains owner-equivalent. Run agents
  under a uid separate from both the bridge and the owner CLI user, or on
  another host.
- A browser signed in over host-only HTTP can send `ztab_session` to other ports
  on the same host. Use `https` with `ZTAB_PUBLIC_ORIGIN`, a dedicated hostname,
  or a browser profile that does not visit other bridge-host ports.
- Dev-only dependency advisories are tolerated when production audit is clean.
- Audit anchors are only as strong as their storage; keep the anchor file away
  from the ledger and preferably append-only.
- No live Google account was available for this remediation pass; fake and
  recorded fixtures prove PoC behavior, not provider drift.
