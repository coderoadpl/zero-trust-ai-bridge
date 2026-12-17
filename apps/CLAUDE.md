# apps — rules for agents

Delivery edges only; no domain behaviour lives here.

- `apps/server` is the composition root: `composition.ts` builds the adapters,
  `app.ts` wires routes and the single error seam, `entry.node.ts` boots the
  process (binds `ZTAB_HOST`, serves `WEB_DIST_DIR`).
- `owner-reset.ts` and `restore.ts` are server-stopped offline entry points;
  `server-lock.ts` guards against running them while the server is live.
- `apps/cli` is the agent feedback loop: `--json` prints exactly one envelope,
  exit codes come from `EXIT_CODE_BY_ERROR_CODE`.
- `apps/web` renders the status page through `core/client` (`api.ts` is the one
  client construction site).
- `apps/web` and `apps/cli` never import `core/server` or `adapters/**`.
- Routes and commands stay thin: parse the input, call one use-case or client
  method, map the `Result` to the envelope.

Verify with `pnpm run depcruise` and `pnpm run smoke`.
