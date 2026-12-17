# Phase 11 M28 record

Baseline: `git diff --name-only origin/main...HEAD` on the `secret-release` branch (merge base
`2fa85dd`), US-073 to US-080 with the commits that closed their minor findings and the fix
wave of the Phase 12 audit, checked against the E rows of PRD v4 §3.61 (M28: shared files
touched that are not an E row). `e2e/phase11-record.test.ts` checks this record against those
rows and against that diff, so a file a later commit of this branch changes must be listed here;
the diff cases retire once `8cdf4a0` is in `origin/main` (decisions, Phase 12 audit entry 30). A shared file is one that
exists on `main`; a file the phase created is new and is listed only where it falls outside
every E row.

## Shared files inside an E row of §3.61

| File | §3.61 row |
|---|---|
| `core/domain/secret.ts` | E38: `releaseMode`, `secretReleaseMode`, `releaseModeField`. |
| `adapters/db/schema.ts` | E39: `secrets.release_mode`, the three release tables, the new audit actions and the release notification event. |
| `drizzle/meta/_journal.json` | E39: journal of the `0019` and `0020` migrations. |
| `core/server/ports.ts` | E40: `ReleaseRepository` and its view, fact and plan types, the lease audit factory on rotate, rollback and revoke. |
| `core/domain/actor.ts` | E41: `release:manage`, `release:approve`, `release:read`, `release:request`. |
| `core/domain/audit.ts` | E41: the `release.*` and `secret.release_mode_changed` actions, `releaseId` and `profileId` subjects. |
| `core/contract/routes.ts` | E42 / E43: release routes and schemas, `API_ROUTE_DOCS` entries and callers, the empty grant list of a connection-less credential. |
| `core/contract/notifications.ts` | E42: `release.awaiting_approval`. |
| `docs/http-api.md` | E42 (generated). |
| `core/server/usecases/credentials.ts` | E43: issuance with an empty grant list, release grants in the listing, leases ended on revoke. |
| `apps/server/src/app.ts` | E44: release routes, the bundle route, the collect response. |
| `apps/server/src/composition.ts` | E44: release store, switch, limits, bundle, doctor release facts. |
| `apps/server/src/sweeper.ts` | E44: the release expiry sweep. |
| `core/server/config.ts` | E44: the `ZTAB_RELEASE_*` keys and `CLI_DIST_DIR`. |
| `.env.example` | E44. |
| `core/client/http.ts` | E45: release, profile, grant and registry client methods. |
| `apps/cli/src/cli.ts`, `apps/cli/src/config.ts`, `apps/cli/src/output.ts`, `apps/cli/src/secret-input.ts` | E45: `ztab release …`, `ztab secret set --release`, `ZTAB_TOKEN_FILE`, `--token-out`, envelopes on stderr. |
| `apps/web/src/App.tsx`, `apps/web/src/secrets-page.tsx`, `apps/web/src/shared.tsx`, `apps/web/src/style.css` | E45: the Releases page, the release column and tab of the secrets page. |
| `core/server/usecases/doctor.ts` | E46: `release.enabled`, `release.lease`, `release.argv`, `release.stdout`, `release.overdue`. |
| `apps/server/src/restore.ts` | E46: the restored release profiles and grants. |
| `docs/threat-model.md`, `docs/agents/README.md`, `docs/agents/skill/SKILL.md`, `docs/ops/test-server.md`, `README.md` | E47. |
| `adapters/db/repositories.ts` | E48: US-073 / US-075 mount the release repository on the ledger and bind `releaseId` and `profileId` into the audit hash input; audit N-5 purges claim and report in the retention sweep. |
| `adapters/db/secret-repository.ts` | E48: US-075 ends the secret's leases inside rotation, rollback and revocation (D15); audit N-2 locks them in the global order. |
| `adapters/db/seed.ts` | E49: US-075 and audits N-6 and N-7, the G17 invariant and the G18 count of the smoke invariant query. |
| `core/domain/index.ts`, `core/server/index.ts` | E50: US-073 to US-079, barrel exports of the release modules. |
| `core/server/usecases/secrets.ts` | E51: US-073 / US-075 and audit N-9, the release mode on the owner's secret view and in agent discovery, the lease audit factory passed to rotate, rollback and revoke. |
| `core/server/usecases/health.ts` | E51: US-079, `cliBundleSha256` in `/api/health`. |
| `apps/server/src/notifier.ts` | E51: US-075, delivery of `release.awaiting_approval`. |
| `Dockerfile` | E52: US-079 builds the CLI bundle into the image (US-079 decision 3). |
| `package.json` | E52: US-079, the `build:cli` script (US-079 decision 3). |
| `scripts/generate-http-api-doc.ts` | E52: US-074, route documents that name their callers (US-074 decision 19). |
| `eslint.config.js` | E53: audit N-12 extends `no-console` from `apps/server/**` to `adapters/**` and `core/**`; the process and egress import rules are unchanged. |
| `ops/k8s/test-cluster/server.yaml` | E54: audit D-1 switches release on for the test cluster instance only, following owner answer 35 (a) and OA-19. |

## New files inside an E row of §3.61

| File | §3.61 row |
|---|---|
| `core/domain/release.ts` | E38. |
| `drizzle/0019_secret_release.sql`, `drizzle/0020_release_notification.sql`, `drizzle/0021_release_lease_opened_at.sql`, `adapters/db/release-repository.ts` | E39. |
| `core/server/usecases/releases.ts` | E40. |
| `apps/cli/src/release-approve.ts`, `apps/cli/src/release-helpers.ts`, `apps/cli/src/release-input.ts`, `apps/cli/src/release-run.ts`, `apps/cli/src/token-out.ts` | E45. |
| `apps/web/src/release-form.ts`, `apps/web/src/releases-page.tsx`, `apps/web/src/secret-release-panel.tsx` | E45. |

## New files outside every E row

| File | Reason |
|---|---|
| `core/server/usecases/release-lifecycle.ts` | The request, approval, collect and sweep use cases of E40, split from `releases.ts` (US-075). |
| `apps/server/src/cli-bundle.ts` | Loading and checking the bundle that the E44 bundle route serves (US-079). |
| `scripts/build-cli.ts` | `pnpm run build:cli` of PRD v4 §3.58 (US-079). |

## Shared files outside every E row (M28)

M28 = 0 for Phase 11: every shared file the branch changed is inside an E row of §3.61. The
first count was 11; the Phase 12 audit (finding N-15) added E48 to E53 to §3.61 for those
files and for `eslint.config.js`, which audit N-12 changed, pending the owner's acceptance, as
v3 §3.45 gained rows in Phase 9. Audit GATE-2 adds E54 for the test cluster manifest changed
by D-1 under the same N-15 decision, keeping M28 at 0.

## Tests, harnesses and records

| File | Reason |
|---|---|
| `adapters/db/migration-backfill-suite.ts`, `adapters/db/migrations.test.ts`, `adapters/db/migrations.postgres.test.ts`, `adapters/db/repositories.test.ts`, `adapters/db/repositories.postgres.test.ts`, `adapters/db/release-repository-suite.ts`, `adapters/db/release-lease-bound.test.ts`, `adapters/db/release-transactions.postgres.test.ts`, `adapters/db/seed.test.ts` | Migration, persistence and Postgres-lane coverage. |
| `apps/cli/src/*.test.ts`, `apps/server/src/*.test.ts`, `apps/web/src/*.test.tsx` | Client and server coverage. |
| `core/client/http.test.ts`, `core/contract/*.test.ts`, `core/domain/*.test.ts`, `core/server/*.test.ts`, `core/server/usecases/*.test.ts` | Unit coverage. |
| `e2e/agent-guide-examples.ts`, `e2e/agent-guide.test.ts`, `e2e/harness.ts` | The release examples of the agent guide run against the fakes with a device credential. |
| `e2e/release-docs.test.ts` | The threat model section and the agent guide rules checked against PRD v4. |
| `e2e/phase11-record.test.ts` | This record checked against the E rows of §3.61. |
| `e2e-web/release-ui.spec.ts` | Releases UI browser coverage. |
| `scripts/build-cli.test.ts`, `scripts/server-harness.ts`, `scripts/smoke.ts` | Bundle build coverage and the smoke content of US-075, US-079 and US-080. |
| `scripts/deploy-test-cluster.test.ts` | The D-1 manifest switch and release-off defaults checked by deployment tests. |
| `docs/secret-release-decisions.md` | Implementation decisions. |
| `docs/phase11-m28-record.md` | This record. |
| `tasks/prd-zero-trust-ai-bridge-v4.md` | The PRD amendments of the Phase 12 audit, pending the owner's acceptance. |
| `docs/audits/secret-release-audit.md` | The Phase 12 audit report (PRD v4 §5). |

## E-row files no story changed

None: every file an E row names changed.

## Untouched surfaces

`git diff origin/main...HEAD` is empty for the project state machine
(`core/domain/state-machine.ts`), the executor (`core/server/usecases/executor.ts`), undo
(`core/server/usecases/undo.ts`), the `http.request` operation
(`core/domain/operations/http/**`) and every file under `adapters/http/`, every Gmail and
Drive handler (`adapters/google/operations/**`), and the server-side process and egress
import rules (`.dependency-cruiser.cjs`, and the import rules of `eslint.config.js`, whose
only change is the `no-console` block of audit N-12, listed above). The record test checks
every path of this list except `eslint.config.js` against the diff.
