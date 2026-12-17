# core — rules for agents

Pure TypeScript: domain vocabulary, wire contract, use-cases and ports, typed
HTTP client. No framework, no I/O.

- `core/domain` imports zod only (`Result`, the error taxonomy).
- `core/contract` imports `core/domain` only: routes, schemas, the envelope, and
  the HTTP-status / CLI exit-code maps.
- `core/server` imports `core/domain` + `core/contract`: use-cases, ports, and
  the server env schema (`config.ts`).
- `core/client` imports `core/domain` + `core/contract`: the only HTTP surface
  any client uses.
- Never Hono, React, Drizzle, pg, PGlite, Commander, adapters or apps.
- Parse at every boundary with zod. No `any`, no `as` (except `as const`).
- Use-cases return `Result<T, AppError>`; they never catch infrastructure
  rejections.

Verify with `pnpm run depcruise` and `pnpm run lint`.
