# zero-trust-ai-bridge — rules for agents

Self-hosted scoped-access proxy between AI agents and a personal Google account.
The skeleton is harvested from the agentproofarch foundation: pure core, adapter
edges, thin apps, machine-enforced boundaries.

## The two gates

- `pnpm run check` = generated HTTP API docs check + typecheck + ESLint
  (`eslint-plugin-boundaries` + the local `eslint-plugin-zero-trust-ai-bridge`) +
  lock-lint (`pnpm-lock.yaml` matches `package.json`) + dependency-cruiser +
  knip (dead files, dependencies and exports are errors) + vitest with coverage
  (thresholds are a ratchet floor) + Playwright web e2e + production dependency
  audit at high severity.
- `pnpm run smoke` = migrate a throwaway PGlite directory, boot the real server
  (`entry.node.ts`) on an ephemeral loopback port, drive `ztab --json health`
  through the CLI, and assert the envelope and the taxonomy exit codes.

Done = both gates green. Never weaken a lint rule to get there.

## Layer rules

- `core/**` is pure TypeScript: no hono, react, drizzle, pg, pglite, commander.
- `core/domain` depends on zod only (Result, error taxonomy).
- `core/contract` = the only bridge between server and clients (routes, zod
  schemas, envelope, HTTP status and CLI exit-code maps).
- `core/server` = use-cases + ports + the server env schema (`config.ts`).
- `core/client` = the only way any client talks HTTP.
- `adapters/**` implement ports; `apps/server/src/composition.ts` is the runtime
  composition point. `adapters/db/migrate.ts`, `adapters/db/seed.ts`, and the
  server-stopped `apps/server/src/owner-reset.ts` and `restore.ts` entry points
  are sanctioned composition points of their own.
- `apps/web` and `apps/cli` import `core/client` + `core/contract`, never
  `core/server`, never `adapters/**`.
- No `any`. No `as` (except `as const`). Parse every boundary with zod.
- Use-cases return `Result<T, AppError>`; infrastructure throws are normalized
  once at the app edge (`app.onError`). A new error kind goes into
  `ERROR_CODES` and gets an HTTP status plus an exit code in
  `core/contract/http-status.ts`.

Per-layer notes live beside the code: `core/CLAUDE.md`, `adapters/CLAUDE.md`,
`apps/CLAUDE.md` (each with an `AGENTS.md` symlink, as at the repo root).

## Local runtime

- API `47310`, Vite dev `47380`; the server binds `127.0.0.1` unless `ZTAB_HOST`
  says otherwise.
- `ZTAB_DB_DRIVER=pglite` (default) keeps the database inside `ZTAB_DB_PATH`
  (`./data`, gitignored) — no daemon, no Docker. `ZTAB_DB_DRIVER=postgres` uses
  node-postgres via `DATABASE_URL`; `pnpm run db:migrate` runs on both.
- `.env.example` lists every variable the env schemas know.
- Verify a feature through the CLI first: `pnpm run cli -- --json health`.

## Comments

Default = zero. Never comment what the code does; refactor until it is
self-describing. Narration, section headers and "what changed" notes are always
wrong and the local `no-code-comments` lint rule rejects them. Allowed: a
non-obvious reason the code cannot express, written as `// why: …`, a justified
`eslint-disable`, or a `TODO(ticket)`.
