# zero-trust-ai-bridge

Self-hosted scoped-access proxy between AI agents and a personal Google account,
which also lets agents call third-party APIs with secrets they never see.
The bridge holds the broad Google OAuth grant and hands agents narrower
credentials: an allowlist of operations with per-argument constraints, an
execution mode (auto or owner approval), rate limits and expiry. Every read and
write becomes a ledger record with its full payload, batches are approved as a
whole with per-item rejection, writes capture their pre-state so the owner can
undo them, and an append-only hash-chained audit log covers all of it. Gmail and
Google Drive are the providers; the operation registry is provider-modular, so a
provider plugs in without touching the ledger, approval or undo subsystems, and
one bridge can hold several Google accounts side by side.

Surfaces: the `ztab` CLI and a plain HTTP API for agents and the owner, plus a
web UI where the owner signs in, reviews and approves projects, and manages
credentials, connections and sessions. The normative specification is
`tasks/prd-zero-trust-ai-bridge.md`; prior art is in `docs/research/prior-art.md`;
the security posture is in `docs/threat-model.md`, `docs/audits/` and
`docs/security-audit-2026-09-24.md`. Connecting a real account is described in
`docs/oauth-setup.md`. Agents start with `docs/agents/README.md`; a ready-to-copy
Claude Code skill is `docs/agents/skill/SKILL.md` (copy the `skill/` folder to
`~/.claude/skills/zero-trust-ai-bridge/`). Every example in both runs in CI
(`e2e/agent-guide.test.ts`).

## Quickstart

Use Node.js 24.3.0 or later and pnpm 10. Copy `.env.example` to the gitignored
`.env` and set `ZTAB_MASTER_KEY` to a fresh 32-byte base64 key before starting the
server. Generate it locally with `openssl rand -base64 32`; transfer it directly
to the private env file, never to an issue, transcript or command argument. Keep
a protected copy for restores; losing the key makes encrypted data unrecoverable.
For a service, keep that env file outside the checkout with mode `0600`.

```bash
pnpm install
pnpm run db:migrate
pnpm run dev:server          # API on http://127.0.0.1:47310
pnpm run cli -- owner init --setup-code-file ./data/owner-setup-code --owner-token-file /path/off-agent-host/ztab-owner-token
pnpm run cli -- --json health
```

`pnpm run cli` is the `ztab` CLI: `--json` prints exactly one envelope on stdout
and the exit code comes from the error taxonomy (0 ok, 2 validation,
10 internal, 20 constraint_violation, …; the full table is in
`docs/agents/README.md`). `pnpm run dev:web` serves the approval and administration
web UI on http://127.0.0.1:47380.

### Offline v7 executor self-test

From the repository root, after installing dependencies, run the executor directly:

```bash
node apps/executor/src/main.ts self-test
```

Success prints `executor self-test: PASS` to stdout, leaves stderr empty,
and exits with code 0. An invalid invocation prints only the usage line to
stderr and exits with code 2. Run Node directly to keep package-runner output
out of the process contract. This test opens no network listener and uses
only synthetic values.

## Database

`ZTAB_DB_DRIVER=pglite` (the default) stores everything under `ZTAB_DB_PATH`
(`./data`, gitignored) — no Postgres daemon required. Set
`ZTAB_DB_DRIVER=postgres` with `DATABASE_URL` to run against node-postgres
instead; `pnpm run db:migrate` applies the same `drizzle/` migrations on either
driver. The migration ledger lives in the schema `drizzle`. A managed service that does not
let a role create schemas needs `ZTAB_DB_MIGRATIONS_SCHEMA=public`, set for the migration and
the server alike, before the first migration: changing it later makes the ledger look empty.

## Running as a service

Use `pnpm run service -- install --env-file <path>` to render a macOS
LaunchAgent or Linux systemd user unit. Dry-run is the default: it prints the
rendered service file, the diff against the installed file, and the exact reload
commands. Add `--apply` only after reviewing the output; a second identical
`--apply` is a no-op.

The env file must be outside this repository, owned by the service uid, and mode
`0600` (symlinks are resolved before the repository check). Keep
`ZTAB_MASTER_KEY` and other secrets there, never in the plist or unit. The
service runs `pnpm run start` from the repository root with `ZTAB_ENV_FILE`
pointing at that file. The checkout and `node_modules` are runtime code: install
them from a service-owned copy that agent uids cannot write, and never run the
service from an agent's working checkout. Service managers start agents with a
minimal `PATH`, so
the installer resolves `pnpm` on the `PATH` of the shell that runs it, renders
its absolute path into `ProgramArguments` / `ExecStart`, and sets the service
`PATH` to the directories of that `pnpm` and of the current `node`. Re-run the
installer after moving either binary. If a reload command fails, the previous
service file is put back so the next `--apply` retries; on macOS the initial
`launchctl bootout` may fail harmlessly when the agent is not loaded yet.

```bash
pnpm run service -- install --platform linux --env-file ~/.config/zero-trust-ai-bridge/server.env
pnpm run service -- install --platform linux --env-file ~/.config/zero-trust-ai-bridge/server.env --apply
pnpm run service -- status --platform linux
pnpm run service -- uninstall --platform linux --apply
```

On macOS, pass `--platform darwin`; logs go under
`~/Library/Logs/zero-trust-ai-bridge/`. On Linux the unit runs with
`ProtectSystem=strict`, so every path the server writes must be listed in
`ReadWritePaths`: include `ZTAB_DB_PATH`, `ZTAB_BACKUP_DIR`,
`ZTAB_AUDIT_ANCHOR_FILE` and any custom `ZTAB_OWNER_SETUP_CODE_FILE` in the env
file. The installer adds the data directory, the backup directory and the parent
directories of the anchor file and of the setup-code file.

## Published server image

When `ci` finishes for a push to `main` and its `check` and `smoke` passed,
`.github/workflows/release-image.yml` publishes that commit as
`ghcr.io/coderoadpl/ztab-server:<commit>` for `linux/amd64`, with a build provenance
attestation. A commit that was no longer the tip of `main` when its `ci` finished is skipped, so
not every commit has an image. A manual run on `main` applies the same checks to the current tip.

The workflow never overwrites an existing tag: it looks the tag up in the registry before
building, builds only when the registry answers that the tag does not exist, and otherwise
verifies the attestation of the existing image and leaves it in place, or fails. That is a check in
the workflow, not a guarantee of the registry: another writer of the package could still move a
tag. Deploy by digest, and check the attestation first:

```bash
gh attestation verify oci://ghcr.io/coderoadpl/ztab-server@sha256:<digest> \
    --repo coderoadpl/zero-trust-ai-bridge \
    --signer-workflow coderoadpl/zero-trust-ai-bridge/.github/workflows/release-image.yml \
    --source-digest <commit> \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners
```

`<commit>` is the full 40-character commit SHA, and the command needs `gh` 2.68.0 or newer.
`--source-ref` refuses an image that a modified copy of the workflow built from another branch;
`--deny-self-hosted-runners` refuses one built outside GitHub-hosted runners. The attestation
proves which commit, branch and workflow built the image, not that the commit is safe. The
separated-broker deployment in
[`docs/ops/prod-1-deployment.md`](docs/ops/prod-1-deployment.md) still promotes only images
that the owner built and signed.

The `Dockerfile` installs pnpm from a package whose SHA-512 it pins, because no lockfile covers
pnpm itself. When `packageManager` in `package.json` changes, replace the pin with the output of
`npm view pnpm@<version> dist.integrity`; a stale pin fails the image build.

## Migrating from the google-ai-bridge names

The project was renamed with no compatibility layer: the CLI is `ztab`, environment
variables use the `ZTAB_` prefix, tokens use `ztabo_` / `ztabs_` / `ztab_`, and backups use
the `ztab-backup/2` manifest format. Backups taken before the rename are not restorable, and
owner tokens and agent credentials must have their prefix rewritten (`gabo_`→`ztabo_`,
`gab_`→`ztab_`) or be re-issued. The step-by-step migration of an installed instance is in
[`docs/ops/test-server.md`](docs/ops/test-server.md); its last list covers client machines and agent environments
(`ZTAB_*` variables, the skill copy and the `ztab` bin).

## Gates

The guided owner-only live-account checks are described in
[`docs/live-test-kit.md`](docs/live-test-kit.md). `pnpm run live:check` prints a dry-run plan by
default; the automated gates use fakes and a local OAuth/Google HTTP stub.

- `pnpm run check` — the generated HTTP API doc check, typecheck, lint (layer
  boundaries and the comment rule), lock-lint, dependency-cruiser, knip, vitest
  with coverage thresholds, the headless browser gate (`pnpm run e2e:web`:
  builds the web UI and drives it with Playwright, including 390×844 mobile
  captures) and `pnpm audit --prod --audit-level=high`.
- `pnpm run smoke` — migrate a throwaway PGlite directory, boot the real server
  and drive the CLI against it.

### Real-Postgres lane

`pnpm run test:postgres` proves the `postgres` driver against a real Postgres
binary without Docker, a system install or a daemon. It is opt-in and not part
of `pnpm run check`. The script (`scripts/test-postgres.ts`) creates a temporary
data directory, starts the `embedded-postgres` binary on a free loopback port in
47400-47499 with a random password, runs `pnpm run db:migrate` against it, then
runs the `postgres` vitest project, which is every `adapters/**/*.postgres.test.ts`.
Among them, `adapters/db/repositories.postgres.test.ts` runs the shared ledger
repository suite (`adapters/db/repository-suite.ts`, also run on PGlite) on a fresh
clone of the migrated database per test, the SEC-16 contention test (two child
processes execute the same project; exactly one runs, the other gets `conflict`)
and the US-058 global limiter shared by two processes. Postgres
is always stopped and the temporary directory removed, also on failure or
Ctrl-C. The `postgres` project only exists when `ZTAB_POSTGRES_LANE=1`, which the
script sets.

The platform binaries arrive as `@embedded-postgres/<platform>` packages whose
postinstall restores library symlinks; that is the only lifecycle script allowed
by `pnpm.onlyBuiltDependencies` in `package.json`.

`CLAUDE.md` (symlinked as `AGENTS.md`) carries the rules for agents working in
this repository.

## Secret pools

The bridge can also hold third-party API secrets (a task manager token, a code host
token, an API key) and make HTTP calls with them for agents, so an agent uses a token
without ever reading it. Secrets live in named pools; the owner fixes for each secret
where the value goes (`--placement`), which exact hosts may receive it (`--host`), and
whether calls wait for owner approval (`--approval batch`, the default) or may run
unattended (`auto`, which also needs an `auto` credential issued with
`--allow-high-risk-auto`). No route, command or UI returns a stored value, to agents or
to the owner, unless the owner makes the secret releasable (see Secret release below);
the owner never reads a value back from the bridge. The design and its residual risks
are in `docs/threat-model.md` §12.

Store a secret from a password manager through stdin, never as an argument:

```bash
<password-manager command> | ztab secret create personal-apis/todoist --value-file - \
    --placement header:Authorization:bearer --host api.todoist.com
ztab secret show personal-apis/todoist
ztab secret probe personal-apis/todoist --path /api/v1/projects
```

`ztab pool create <name>` comes first. `--value-file <path>` also accepts a `0600`
regular file owned by the caller. Placements are `header:<Name>:bearer`,
`header:<Name>:token`, `header:<Name>:raw`, `header:<Name>:prefix=<text>`,
`query:<name>`, `basic` (the file holds `{"username": "…", "password": "…"}`),
`json:<key>[.<key>]…` and `cookie:<name>`. `--host <host[:port]>` repeats;
`--allow-http <host>` opts one host rule out of TLS and warns; `--allow-header <Name>`
lets agents send one extra request header, never `authorization`, the placement header,
an `x-forwarded-*`, hop-by-hop, method-override or path-override (`x-original-url`,
`x-rewrite-url`, `x-override-url`) name. `ztab secret set` changes the binding, and
an agent credential gets use of a secret through an `http.request` grant without
`--connection`:

```bash
ztab cred create --name todo-assistant --mode approval --allow http.request \
    --constrain 'http.request:pool!=personal-apis' --constrain 'http.request:secret!=todoist' \
    --constrain 'http.request:method=GET|POST' --constrain 'http.request:host=api.todoist.com' \
    --constrain 'http.request:path~=/api/v1/.+'
```

The `/api/v1/.+` prefix also admits Todoist's `/api/v1/sync` endpoint, whose body carries a
list of commands, and the `/api/v1/access_tokens` endpoints, which migrate and revoke tokens;
for such endpoints a path constraint is advisory (§3.34 of PRD v3), and issuance prints an
`advisory_constraint` warning for every `path` constraint. A narrower pattern such as
`path~=/api/v1/(tasks|projects|sections|labels|comments)(/.*)?` excludes them.

`ztab doctor` warns about `http` host rules, `query` placements, `auto` secrets an
`auto` credential can use and superseded versions the sweeper has not destroyed yet,
and fails when `NODE_TLS_REJECT_UNAUTHORIZED=0` is set. `pnpm run restore` lists the
restored secrets and warns on every restore that secrets rotated or revoked after the
backup are live again in the restored database.

### Secret release

Off by default. A tool that needs the token itself (`kubectl`, `git`, `gh`, a registry
login) can receive it on a fleet device: the bridge hands the value to `ztab release`,
which puts it into one command the owner configured. **A releasable secret is a secret the
agents of the granted devices hold**, so three owner switches must all be on, the server
(`ZTAB_RELEASE_ENABLED=true`), the secret (`ztab secret set <pool>/<name> --release
approval|lease`) and a grant of a command profile to the device credential (`ztab release
profile create`, `ztab release grant`), and every release then waits for an owner approval
(`ztab release pending`, `ztab release approve <id>` or the web UI's Releases page) unless
the owner opened a lease by approving one. Every release is recorded; revoking in the bridge
does not revoke copies already released, so revoke at the provider. `ztab doctor` warns when
release is on, per lease grant, per `arg` and `stdout` profile and about unswept overdue
releases, and `pnpm run restore` lists the profiles and grants a restore brings back. The
design, its controls and residuals 11 to 17 are in `docs/threat-model.md` §13; agents start
with the Secret release section of `docs/agents/README.md`; devices are set up as
[`docs/ops/test-server.md`](docs/ops/test-server.md) describes.

### Rotation runbook

1. Create the new token at the provider while the old one stays valid.
2. `ztab secret rotate <pool>/<name> --value-file - [--grace 1h]`.
3. `ztab secret probe <pool>/<name> --path <harmless GET>`; expect a 2xx, with
   `scrubbed` possibly non-zero.
4. On failure within the grace window: `ztab secret rollback <pool>/<name>`, then fix
   step 1.
5. Revoke the old token at the provider.
6. The sweeper destroys the superseded version when the window ends
   (`secret.version_destroyed`); with grace 0 it was destroyed in step 2.

### Leak runbook

1. Revoke the leaked token at the provider; that is the real revocation.
2. Mint a replacement with the narrowest scope.
3. `ztab secret rotate <pool>/<name> --value-file - --grace 0`: the leaked version is
   destroyed in the same transaction and every queued item uses the replacement.
4. `ztab secret probe <pool>/<name> --path <harmless GET>`.
5. Review `ztab secret show <pool>/<name> --usage` and `ztab audit list` for
   `http.call` events of that secret id.

`ztab secret revoke <pool>/<name>` retires a secret: it destroys every version, fails
queued items with `secret_revoked` (the `secret.revoked` audit event names them in
`itemsThatWillFail`) and keeps the name taken. The token stays valid at
the provider until it is revoked there.

## Live approval

When a call or a project needs the owner, `ztab call --wait` (and every other CLI wait)
prints `ztab: waiting for the owner to approve project <id>` on stderr and learns the
decision over a server-sent event stream: the agent stream `GET /api/events` carries only
its own credential's items, the owner stream `GET /api/owner/events` every item, and both
carry ids and statuses only, so a client reads the detail through the routes it already
calls. The agent sends its reason with `ztab call --note "<reason>"`; the owner sees it as
the project's untrusted note. The web panel follows the owner stream, shows "Live" or
"Polling", and raises a browser notification when "Notify me in this browser" is on and the
tab is hidden, built only from the credential name, profile name and counts.
`ztab secrets available` says per secret whether this credential's call runs by itself
(`auto`), waits for the owner (`owner`) or is refused (`refused`).

The stream is on by default (`ZTAB_EVENTS=true`); heartbeat, idle limit and the caps per
credential and per process are `ZTAB_EVENTS_HEARTBEAT_SECONDS`, `ZTAB_EVENTS_IDLE_SECONDS`,
`ZTAB_EVENTS_MAX_PER_CREDENTIAL` and `ZTAB_EVENTS_MAX_STREAMS`. With `ZTAB_EVENTS=false`
every client polls as before. Events stay inside one server process: before running several
replicas set `ZTAB_EVENTS=false` (`docs/threat-model.md` §14, residual 19).

## Notifications

Off by default. Set `ZTAB_NOTIFY_WEBHOOK_URL` (`https://`, or `http://` to a
loopback relay) and `ZTAB_NOTIFY_WEBHOOK_SECRET_FILE` (mode `0600`, at least 32
bytes) to receive a signed POST when a project awaits approval, a connection
needs reconnecting, an execution fails or the executor crashes. Verify
`X-ZTAB-Signature: v1=<hex HMAC-SHA256(secret, X-ZTAB-Timestamp + "." + body)>`
on the receiving side. `ztab notify test` enqueues a `test` delivery; the payload
schema and retry policy are in `docs/threat-model.md` §10.

## Security

`docs/threat-model.md` states what the bridge defends against — the co-located
agent, the owner's browser as a confused deputy, prompt injection reaching the
approval surface, confused-deputy credential issuance, ledger exfiltration,
TOCTOU between preview and execution, tamper evidence at rest, trashed mail
(where Gmail's own 30-day window is only the second layer of safety) and secret
pools and secret release — and which control carries each burden.

Keep `ZTAB_AUDIT_ANCHOR_FILE` on a different device from `ZTAB_DB_PATH`, ideally
append-only. `ztab audit export --out` writes plaintext JSONL with mode `0600`;
delete exports after review.

Owner capabilities require an owner token or browser session. Initialise the
token with `ztab owner init --setup-code-file <path|-> --owner-token-file
<path>`; later owner CLI commands read it from `ZTAB_OWNER_TOKEN_FILE` or
`--owner-token-file`. There is no default owner-token path, and the file must be
`0600` and owned by the CLI uid.

Commands that either principal may run (`ztab project list`, `ztab project show`,
`ztab ops catalog`, `ztab owner status`) use the agent token unless you pass
`--as-owner`; the owner runs them as `ztab --as-owner project list`. Without the
flag they fail with `unauthorized` (exit 3) and a remedy that names it.

The default setup-code file (`ZTAB_DB_PATH/owner-setup-code`) sits inside the data
directory, so a PGlite backup taken before `ztab owner init` contains it; restore
deletes it and the server lock file from the restored directory before moving it
into place.

Deployment rule: the owner token file never lives on a uid or host where agents
run, and the checkout plus `node_modules` executed by the service or owner CLI
are not writable by agent uids. Keep the token on the owner's review machine or
in a password manager, sign in to the web UI with that token, and use
`ztab owner rotate` or `pnpm run owner:reset` if the token may have leaked.

## License

Source-available under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE.md)
(`FSL-1.1-ALv2`). See the license for permitted uses, restrictions and the future
Apache License 2.0 conversion terms.
