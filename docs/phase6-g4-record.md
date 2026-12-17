# Phase 6 G4 record

Baseline: `git diff --name-only c64d3a5..HEAD` from the Phase 5 merge into the
`phase6` branch, plus US-053 changes. The two Drive provider
folders excluded from this record are `adapters/google/operations/drive/**` and
`core/domain/operations/drive/**`.

## Shared engine exceptions allowed by §3.27

| File | §3.27 check |
|---|---|
| `core/domain/constraints.ts` | E1: `within` vocabulary and containment obligations. |
| `core/server/containment.ts` | E2: provider-neutral containment resolver orchestration. |
| `core/server/ports.ts` | E2/E8: containment resolver port and `execute(ctx, input, pre)`. |
| `core/server/usecases/projects.ts` | E3: proposal and preview containment checks only; approval binding functions remain generic. |
| `core/server/usecases/read.ts` | E3: read containment check. |
| `core/server/usecases/executor.ts` | E3/E8: execution containment check and pre-state passed to handlers. |
| `core/domain/audit.ts` | E4: `callKind: 'resolve'`. |
| `adapters/db/schema.ts` | E4/E6: resolve call kind and connection provider storage. |
| `drizzle/0010_resolve_call_kind.sql` | E4 migration. |
| `drizzle/0011_connection_providers.sql` | E6 migration. |
| `drizzle/meta/_journal.json` | Migration journal for E4/E6. |
| `core/server/registry.ts` | E5: denied operation patterns and irreversible capture invariant. |
| `core/domain/connection.ts` | E6: connection provider set. |
| `adapters/db/repositories.ts` | E6: repository persistence for connection provider sets and provider-aware credential data. |
| `core/server/usecases/connections.ts` | E6: provider-scoped connection flows. |
| `core/server/usecases/credentials.ts` | E6: provider and containment issuance checks. |
| `apps/server/src/composition.ts` | E7: Drive wiring and provider client routing. |
| `core/domain/operations/index.ts` | E7: operation registry aggregation. |
| `core/server/config.ts` | E7: Drive fake/client environment. |

## Tests and harnesses for the exceptions

| File | Coverage |
|---|---|
| `adapters/db/client.test.ts` | Migration and database edge coverage. |
| `adapters/db/repositories.test.ts` | Repository coverage for encrypted operation/audit/provider fields. |
| `adapters/db/seed.ts` | Fake seeded connections and US-053 smoke invariants. |
| `adapters/google/probe.test.ts` | Probe merge coverage. |
| `adapters/google/probe.ts` | Provider probe composition. |
| `apps/server/src/app.test.ts` | HTTP route coverage for Drive and connection surfaces. |
| `apps/server/src/composition.test.ts` | Composition and adapter selection coverage. |
| `core/client/http.test.ts` | Client route coverage. |
| `core/contract/defaults.ts` | Contract defaults shared by CLI/web. |
| `core/contract/routes.test.ts` | Wire schema coverage for connection/provider/Drive fields. |
| `core/contract/routes.ts` | Wire schemas for provider sets and Drive-capable routes. |
| `core/domain/constraints.test.ts` | E1 tests. |
| `core/domain/entities.test.ts` | Entity schema coverage. |
| `core/domain/operation.ts` | `PreviewBlock` unchanged; provider remains a string field. |
| `core/domain/provider-vocabulary.test.ts` | Structural G4 guard for usecase provider words and `PreviewBlock` kinds. |
| `core/server/config.test.ts` | Drive env coverage. |
| `core/server/containment.test.ts` | E2 tests. |
| `core/server/index.ts` | Core server export surface. |
| `core/server/ports.test.ts` | Port shape coverage. |
| `core/server/provider-context.test.ts` | Provider context and audit coverage. |
| `core/server/provider-context.ts` | Provider-neutral context factory and audit sink. |
| `core/server/registry.test.ts` | E5 tests. |
| `core/server/usecases/connections.test.ts` | E6 connection tests. |
| `core/server/usecases/credentials.test.ts` | E6 credential tests. |
| `core/server/usecases/executor.test.ts` | E3/E8 execution tests, including G9 containment race coverage. |
| `core/server/usecases/probe.test.ts` | Probe usecase coverage. |
| `core/server/usecases/projects.test.ts` | E3 proposal/preview tests. |
| `core/server/usecases/read.test.ts` | E3 read tests. |
| `core/server/usecases/undo.test.ts` | Regression coverage proving undo remains provider-neutral. |
| `e2e/connect.test.ts` | Provider-scoped connection e2e coverage. |
| `e2e/drive-reads.test.ts` | Drive read e2e coverage. |
| `e2e/drive-writes.test.ts` | Drive write and undo e2e coverage. |
| `e2e/harness.ts` | Fake Drive e2e harness wiring. |
| `scripts/fake-drive-state.test.ts` | File-backed Drive fake control channel coverage. |
| `scripts/fake-drive-state.ts` | File-backed Drive fake state helper used by smoke. |
| `scripts/server-harness.ts` | Smoke server Drive fake env wiring. |
| `scripts/smoke.ts` | US-053 Drive lifecycle and ledger invariant gate. |

## Provider edge files outside the two folders

| File | Reason |
|---|---|
| `.dependency-cruiser.cjs` | Pins the real Drive client import boundary. |
| `.env.example` | Documents Drive runtime env. |
| `.gitignore` | Ignores local generated runtime artifacts. |
| `adapters/google/client.ts` | Real Google client provider selection. |
| `adapters/google/drive-api.ts` | Drive API port. |
| `adapters/google/drive-client.structure.test.ts` | Structural Drive client allowlist. |
| `adapters/google/drive-client.test.ts` | Real Drive client request mapping tests. |
| `adapters/google/drive-client.ts` | Real Drive client edge. |
| `adapters/google/fake/drive-fixtures.ts` | Fake Drive fixture tree. |
| `adapters/google/fake/drive.test.ts` | Fake Drive tests. |
| `adapters/google/fake/drive.ts` | Fake Drive provider edge. |
| `adapters/google/oauth.test.ts` | Provider-scoped OAuth coverage. |
| `adapters/google/pending-connections.test.ts` | Pending connection provider coverage. |
| `adapters/google/pending-connections.ts` | Pending connection provider storage. |

## Delivery surfaces, docs and UI

| File | Reason |
|---|---|
| `adapters/google/operations/gmail/against-fake.test.ts` | Existing provider conformance coverage adjusted for provider client routing. |
| `adapters/google/operations/gmail/drafts-create.test.ts` | Existing Gmail regression coverage. |
| `adapters/google/operations/gmail/handlers.test.ts` | Existing Gmail regression coverage. |
| `adapters/google/operations/gmail/labels-create.test.ts` | Existing Gmail regression coverage. |
| `adapters/google/operations/gmail/messages-modify.test.ts` | Existing Gmail regression coverage. |
| `adapters/google/operations/gmail/retries.test.ts` | Existing Gmail regression coverage. |
| `adapters/google/operations/gmail/threads-modify.test.ts` | Existing Gmail regression coverage. |
| `apps/cli/src/cli.test.ts` | Drive CLI and provider connection coverage. |
| `apps/cli/src/cli.ts` | Drive CLI commands and provider connection flags. |
| `apps/server/src/owner-reset.test.ts` | Owner reset regression coverage. |
| `apps/web/src/App.test.tsx` | Drive preview and credential UI coverage. |
| `apps/web/src/App.tsx` | Drive preview and credential UI. |
| `apps/web/src/style.css` | Drive UI styling. |
| `docs/oauth-setup.md` | Drive API and `--provider drive` owner instructions. |
| `docs/phase6-g4-record.md` | This record. |
| `docs/scope-matrix.md` | Drive scope/probe matrix. |
| `docs/threat-model.md` | Drive threat model section. |
| `e2e-web/admin-ui.spec.ts` | Existing admin UI coverage adjusted for providers. |
| `e2e-web/approval-ui.spec.ts` | Existing approval UI coverage adjusted for provider previews. |
| `e2e-web/drive-ui.spec.ts` | Drive UI e2e coverage. |
| `e2e-web/login-ui.spec.ts` | Existing login UI coverage. |
| `eslint.config.js` | Drive import boundary lint rule. |
| `vitest.config.ts` | Test project configuration. |

## Untouched G4 surfaces

`core/domain/state-machine.ts` and `core/server/usecases/undo.ts` were not touched for
Drive behavior. The structural test still asserts `core/server/usecases/**` contains no
provider vocabulary.

The structural test in
`core/domain/provider-vocabulary.test.ts` asserts `core/server/usecases/**` contains
no `gmail`, `drive` or `google` string and that `PreviewBlock` kinds remain exactly
`resource`, `diff`, `count`, `text`, `unavailable`, `group`.
