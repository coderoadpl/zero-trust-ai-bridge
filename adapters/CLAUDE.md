# adapters — rules for agents

Adapters implement `core/server` ports and hold every replaceable piece of
infrastructure.

- `adapters/db` owns the database edge: driver choice (`client.ts`), migrations
  (`migrate.ts`), the Drizzle schema module (`schema.ts`) and the convergent
  seed entry point (`seed.ts`).
- PGlite is the default driver (`ZTAB_DB_DRIVER=pglite`, data under `ZTAB_DB_PATH`);
  `ZTAB_DB_DRIVER=postgres` keeps node-postgres via `DATABASE_URL`. Both must migrate.
- Repository behaviour tests live in `db/repository-suite.ts` so PGlite
  (`repositories.test.ts`) and real Postgres (`repositories.postgres.test.ts`,
  opt-in via `pnpm run test:postgres`) run the same assertions.
- `adapters/regex` owns the production constraint pattern engine.
- Adapters may import `core/domain`, `core/contract` and `core/server`; they
  never import apps.
- A thrown port promise is normalized at the app edge, not swallowed here.
- New tables go into `schema.ts`, then `pnpm run db:generate`.

Verify with `pnpm run depcruise`.
