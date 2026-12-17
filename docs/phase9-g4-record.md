# Phase 9 G4 record

Baseline: `git diff --name-only origin/main...HEAD` on the `secret-pools` branch (merge base
`d38e00f`), US-063 to US-072 and the Phase 10 audit fixes, checked against the E rows of PRD v3
§3.45 (G4, M25). `e2e/g4-record.test.ts` checks this record against those rows. The two
provider folders of the outbound-call provider are excluded from this record:
`adapters/http/**` and `core/domain/operations/http/**`.

## Shared files inside an E row of §3.45

| File | §3.45 row |
|---|---|
| `core/domain/credential.ts` | E9: nullable `connectionId`. |
| `core/domain/project.ts` | E9: nullable `connectionId`. |
| `drizzle/0018_connectionless_credentials.sql` | E9 migration. |
| `core/server/ports.ts` | E10 / E16: `SecretsProviderCtx`, `SecretMetadataPort`, `EgressPort`, `SecretProbePort`, descriptor union, `secretValues` in `KeyRotationCounts`. |
| `core/server/provider-context.ts` | E10: `providerContextFor`, `auditedEgress`. |
| `core/server/usecases/projects.ts` | E11: `modeRouting` through `autoAllowed`, propose step 3a/6a. |
| `core/server/usecases/credentials.ts` | E9 / E11: `mixed_custody`, issuance `not_reversible` rule. |
| `core/server/usecases/executor.ts` | E11: re-check before the call, version selection, retry rule. |
| `core/domain/constraints.ts` | E12: `mustConstrain` at issuance. |
| `core/domain/audit.ts` | E13: `http.call` and `secret.*`, `subject.secretId`, `callKind`. |
| `adapters/db/schema.ts` | E9 / E13: secret tables, nullable `connection_id`, audit actions. |
| `drizzle/0017_secret_pools.sql` | E13 migration. |
| `drizzle/meta/_journal.json` | Migration journal for the E9 and E13 migrations. |
| `core/server/registry.ts` | E14: `custody` and the X2 flag in `validateRegistry`. |
| `apps/server/src/composition.ts` | E15: register `http`, egress and probe adapters, secret repository, doctor secret facts and TLS flags. |
| `core/domain/operations/index.ts` | E15: register the `http` provider. |
| `core/server/config.ts` | E15: env keys, sweep-interval default. |
| `.env.example` | E15. |
| `adapters/db/repositories.ts` | E16: `secretValues` in key rotation counts and re-encryption, `subject.secretId` in the audit hash input, the secret repository mounted, the pending-record listing a revoke reads. |
| `core/server/usecases/secrets.ts` | E17: owner secret use cases, warnings, discovery, probe route, version destruction, doctor secret facts. |
| `core/domain/actor.ts` | E18: `secret:manage`, `secret:read`, `secret:discover`. |
| `core/contract/routes.ts` | E19. |
| `core/contract/http-status.ts` | E19: `egress_refused` maps. |
| `docs/http-api.md` | E19 (generated). |
| `core/server/usecases/doctor.ts` | E20: the five §3.43 checks, fed by counts and flags. |
| `apps/server/src/sweeper.ts` | E21: calls the E17 version destruction at boot and in the sweep loop. |
| `apps/server/src/restore.ts` | E23: the §3.43 resurrection warning. |
| `apps/server/src/app.ts` | E24: routes; create and rotate bodies kept out of request logging. |
| `core/client/http.ts` | E25. |
| `apps/cli/src/call-command.ts`, `apps/cli/src/call-input.ts`, `apps/cli/src/cli.ts`, `apps/cli/src/output.ts`, `apps/cli/src/project-render.ts`, `apps/cli/src/secret-input.ts` | E25. |
| `apps/web/src/App.tsx`, `apps/web/src/secret-form.ts`, `apps/web/src/secrets-page.tsx`, `apps/web/src/shared.tsx`, `apps/web/src/style.css` | E25. |
| `.dependency-cruiser.cjs` | E26: `egress-client-only`. |
| `eslint.config.js` | E26: import restriction. |
| `core/domain/provider-vocabulary.test.ts` | E26: pattern `/gmail\|drive\|google\|http/iu`. |
| `docs/threat-model.md`, `docs/agents/README.md`, `docs/agents/skill/SKILL.md`, `README.md` | E27. |
| `core/server/usecases/undo.ts` | E28. |
| `core/domain/operation.ts` | E29: `custody` on `OperationMetaBase` and `withCustody`, `ConstrainableArg.mustConstrain`, the `resourceAutoPolicy` flag. `PreviewBlock` is unchanged. |
| `core/domain/errors.ts` | E30: `ERROR_CODES` gains `egress_refused`. |
| `core/domain/secret.ts` | E31: the pure domain model of §3.30 and the scheme-dependent helpers. |
| `core/domain/index.ts`, `core/server/index.ts` | E32: barrel exports of the new domain module and use cases. |
| `core/contract/notifications.ts`, `apps/server/src/notifier.ts` | E33: a connection-less project's webhook payload carries `connectionId: null`. |
| `core/server/usecases/read.ts`, `core/server/usecases/probe.ts` | E34: `/api/read` and the connection probe refuse a secrets-custody descriptor (`custody_mismatch`). |
| `adapters/db/client.ts`, `adapters/db/secret-repository.ts`, `adapters/db/secret-values.ts` | E35: `DbHandle.secretMaterial`, the secret repository and value encryption. |
| `adapters/db/rate-limit.ts` | E36: per-secret buckets in `rate_limit_counters`. |
| `adapters/db/seed.ts` | E37: smoke helpers: the G16 invariant, the `http.call` count and the decrypted ledger dump. |

## Shared files outside every E row (M25)

None.

## E-row files no story changed

| File | Why it needed no change |
|---|---|
| `core/contract/index.ts` | E19: it re-exports `routes.ts` and `http-status.ts` with `export *`, so the new routes and maps reach clients unchanged. |
| `core/server/usecases/keys.ts` | E22: the report passes the port's `KeyRotationCounts` through, so `secretValues` reaches it from E16 without a code change. |

## Provider-folder files of the existing providers

`core/domain/operations/gmail/index.ts`, `core/domain/operations/drive/index.ts` and every
`core/domain/operations/{gmail,drive}/*.meta.ts` changed so that custody is set once per
provider folder through `withCustody` (§3.29); the meta files only changed their
`satisfies` type. No Gmail or Drive handler file under `adapters/google/operations/**`
changed.

## Tests, harnesses and records

| File | Reason |
|---|---|
| `adapters/db/client.test.ts`, `adapters/db/migrations.test.ts`, `adapters/db/migrations.postgres.test.ts`, `adapters/db/migration-backfill-suite.ts`, `adapters/db/repositories.test.ts`, `adapters/db/repositories.postgres.test.ts`, `adapters/db/repository-suite.ts`, `adapters/db/rate-limit.test.ts`, `adapters/db/secret-values.test.ts` | Persistence, migration and Postgres-lane coverage. |
| `adapters/google/fake/drive.test.ts` | A test-only descriptor gains `custody: 'google'`. |
| `apps/cli/src/*.test.ts`, `apps/server/src/*.test.ts`, `apps/web/src/*.test.tsx` | Client and server coverage. |
| `core/client/http.test.ts`, `core/contract/*.test.ts`, `core/domain/*.test.ts`, `core/server/*.test.ts`, `core/server/usecases/*.test.ts` | Unit coverage. |
| `e2e/agent-guide-examples.ts`, `e2e/agent-guide.test.ts`, `e2e/harness.ts`, `e2e/secret-calls.test.ts`, `e2e/random-source.ts`, `e2e/scrub-oracle.ts` | Agent guide, secret-call and scrubbing e2e coverage. |
| `e2e/g4-record.test.ts` | This record checked against the E rows of §3.45. |
| `e2e/secret-docs.test.ts` | The path-prefix note of `README.md` and `docs/agents/README.md` checked against the pattern engine. |
| `e2e/live-kit.test.ts` | Test budget only (decisions file, outside the stories). |
| `e2e-web/secrets-ui.spec.ts` | Secrets UI browser coverage. |
| `scripts/server-harness.ts`, `scripts/smoke.ts` | Smoke: fake egress, call log, captured logs, the US-072 end-to-end secret flow. |
| `docs/secret-pools-decisions.md` | Implementation decisions. |
| `tasks/prd-zero-trust-ai-bridge-v3.md` | Rows E28 to E37, E16 and E21 corrected. |
| `docs/phase9-g4-record.md` | This record. |

## Untouched G4 surfaces

`git diff origin/main...HEAD` is empty for `core/domain/state-machine.ts` (with
`deriveProjectStatus`), `core/server/containment.ts`, `core/server/usecases/health.ts` and
every file under `adapters/google/operations/**`. In `core/server/usecases/projects.ts`
`validateApproval` is unchanged and `approveProject` changed only the argument it passes to
the response view (`deps` instead of `deps.previewTtlMinutes`); its binding logic is
unchanged. The `PreviewBlock` union in `core/domain/operation.ts` is unchanged, and
`core/domain/provider-vocabulary.test.ts` asserts its kinds and that
`core/server/usecases/**` names no provider.
