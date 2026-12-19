# Self-hosting behind a private HTTPS endpoint

A reproducible setup for a dedicated service host. Secrets are generated per machine and never committed.

## Sandbox-only exceptions

On the test cluster the deploying agent and every holder of the cluster kubeconfig are owner-equivalent: approval mode separates nothing on this instance, so it may hold only values an agent may hold directly, and a deployment that holds real secrets must not reuse this owner bootstrap.

The deployment helper initializes the owner token in the namespace and deploying account. This requires a recorded exception to the deployment rule of threat model §1, limited to the test cluster. For real secrets, the owner initialises and holds the owner token, and agents hold no access to its namespace.

Behind the ingress the owner peer allowlist and the session peer binding admit every client of the ingress, so owner access rests on the owner token or session alone. A shared ingress is a recorded exception to threat model §1a, limited to the test cluster. A shared origin also gives every same-origin application browser authority; use a dedicated origin for real secrets.

Both sandbox exceptions require explicit operator acceptance before use; they permit only synthetic or agent-readable values and never authorize production custody.

Outside that sandbox, use separate service, agent and owner principals. Run owner initialization on the protected owner machine, using an independently authenticated route; the local first-start command below assumes that protected principal, not an agent account. A reverse proxy must not be mistaken for a client identity boundary.

## Layout

| what | where |
|---|---|
| checkout | git worktree `../zero-trust-ai-bridge--deploy` on branch `deploy`, fast-forwarded from `main` |
| server env (incl. `ZTAB_MASTER_KEY`) | `~/.config/zero-trust-ai-bridge/server.env` (0600, directory 0700) |
| owner token (also the web UI sign-in value) | `~/.config/zero-trust-ai-bridge/owner-token` (0600) |
| audit anchor | `~/.config/zero-trust-ai-bridge/audit-anchor/ztab-audit.anchor` (0600, directory 0700) |
| CLI settings (paths only, no secrets) | `<deploy>/.env` (gitignored, 0600): `ZTAB_SERVER`, `ZTAB_OWNER_TOKEN_FILE`, `ZTAB_AUDIT_ANCHOR_FILE` |
| database | PGlite in `<deploy>/data` (0700) |
| logs | `~/Library/Logs/zero-trust-ai-bridge/` (launchd) |

## Server env

Start from `.env.example` and set at least:

```sh
ZTAB_DB_DRIVER=pglite
ZTAB_DB_PATH=<deploy>/data
ZTAB_MASTER_KEY=<openssl rand -base64 32>
ZTAB_HOST=127.0.0.1
ZTAB_PORT=47310
ZTAB_OWNER_ALLOW_REMOTE=false
ZTAB_PUBLIC_ORIGIN=https://bridge.example.invalid:47443
ZTAB_AUDIT_ANCHOR_FILE=$HOME/.config/zero-trust-ai-bridge/audit-anchor/ztab-audit.anchor
ZTAB_GMAIL_ADAPTER=fake
ZTAB_DRIVE_ADAPTER=fake
ZTAB_FAKE_DRIVE_STATE_FILE=<deploy>/data/fake-drive-state.json
WEB_DIST_DIR=dist/web
APP_COMMIT_SHA=<git rev-parse --short HEAD>
```

The server stays on loopback. `tailscale serve` proxies from 127.0.0.1, so owner routes keep
`ZTAB_OWNER_ALLOW_REMOTE=false`; `ZTAB_PUBLIC_ORIGIN` adds the tailnet host to the host/origin
allowlist and switches the session cookie to `__Host-` + `Secure`. Use the MagicDNS name, not the
tailnet IP: the certificate and the allowlist cover only the name.

## First start

```sh
D=../zero-trust-ai-bridge--deploy
git worktree add -b deploy $D main
cd $D && pnpm install --frozen-lockfile && pnpm run build:web
pnpm exec tsx --env-file=$HOME/.config/zero-trust-ai-bridge/server.env adapters/db/migrate.ts
pnpm -s run service install --platform darwin --label com.example.zero-trust-ai-bridge \
  --env-file ~/.config/zero-trust-ai-bridge/server.env --apply
tailscale serve --bg --https=47443 http://127.0.0.1:47310
pnpm -s run cli owner init --setup-code-file data/owner-setup-code \
  --owner-token-file ~/.config/zero-trust-ai-bridge/owner-token
pnpm -s run cli --json health
```

On Linux use `--platform linux` (systemd user unit). Pass installer arguments without a bare
`--`. Never run `tailscale serve reset`; remove one serve with `tailscale serve --https=<port> off`.

## Update to the current main

PGlite allows one process per data directory, so stop the service before migrating:

```sh
D=../zero-trust-ai-bridge--deploy
git -C $D merge --ff-only main
cd $D && pnpm install --frozen-lockfile && pnpm run build:web
launchctl bootout gui/$(id -u)/com.example.zero-trust-ai-bridge
pnpm exec tsx --env-file=$HOME/.config/zero-trust-ai-bridge/server.env adapters/db/migrate.ts
sed -i '' "s/^APP_COMMIT_SHA=.*/APP_COMMIT_SHA=$(git -C $D rev-parse --short HEAD)/" ~/.config/zero-trust-ai-bridge/server.env
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.zero-trust-ai-bridge.plist
pnpm -s run cli --json health
```

The server refuses to boot while the ledger still holds encrypted payloads from before context
binding (threat model §5). Upgrade them once, with the service stopped and a fresh backup taken, by
appending `--upgrade-legacy-ciphertext` to the migrate command above.

A backup taken before that cutover is restored with the same flag, service stopped:

```sh
launchctl bootout gui/$(id -u)/com.example.zero-trust-ai-bridge
pnpm exec tsx --env-file=$HOME/.config/zero-trust-ai-bridge/server.env apps/server/src/restore.ts \
  --from <backup-dir> --apply --upgrade-legacy-ciphertext
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.zero-trust-ai-bridge.plist
pnpm -s run cli --json health
```

Without the flag restore exits 6 (`conflict`) and changes nothing. With it, stdout reports
`Legacy encrypted payloads upgraded: <n>` before the `Restore applied` line; any payload that fails
authentication or a broken audit chain aborts the restore and leaves the data directory as it was.

## Switch to a real Google account

After creating a Desktop OAuth client (docs/oauth-setup.md), in `server.env`: set
`ZTAB_GMAIL_ADAPTER=real` and `ZTAB_DRIVE_ADAPTER=real`, delete `ZTAB_FAKE_DRIVE_STATE_FILE`, add
`GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, then restart the service. Run
`ztab google connect` from the machine with the browser: the OAuth redirect lands on that
machine's `127.0.0.1`. Point its CLI at the instance with
`ZTAB_SERVER=https://bridge.example.invalid:47443` and a 0600 copy of the owner token.

## Agent device onboarding and CLI bundles

Build the distributable with `pnpm run build:cli` on the reviewed server revision. The instance
serves its bundle at `GET /api/cli/bundle` and its manifest at `GET /api/cli/manifest`.
Download to a new private staging directory, verify the SHA-256 against the manifest and confirm
that its commit matches the intended instance before installing a local `ztab` launcher for Node
24.3 or later. A manifest and bundle from the same server detect corruption and revision mismatch,
not a malicious server; authenticate the release digest independently for privileged installations.
Never pipe a download directly into a shell. The legacy bundle must not modify v7 custody files,
update paths, key stores or signer IPC.

From the protected owner principal, issue a separate connection-less credential for each device
using `ztab cred create --name <device> --mode approval --token-out <new-private-file>` and only
the operations it needs. Transfer that file through an authenticated private channel without
printing it; use a `0700` directory and `0600` token file owned by the device principal. Configure
`ZTAB_SERVER` and `ZTAB_TOKEN_FILE`; never transfer the owner token. Check `ztab --json health`
and the device's `ztab --json secrets available`. Revoking a device credential is not revocation
of any provider value previously released to it.

## Optional secret-release setup

Release is disabled by default. Enabling it deliberately gives selected device agents possession
of selected values, unlike scoped HTTP use. Enable `ZTAB_RELEASE_ENABLED=true` only after
reviewing threat-model §13, set an individual secret's release mode with `ztab secret set`,
create a closed command profile with `ztab release profile create`, and grant that profile to
one device credential with `ztab release grant`. Review the exact command, target and arguments;
prefer environment or protected-file delivery over argument or stdout targets. Approve an exact
pending release or a bounded lease separately; never treat enrollment as blanket approval.
The device checks `ztab --json release list`. Use the CLI's subcommand `--help` for the required
profile and grant fields; do not put a secret in arguments. Revoke at the provider if a released
copy may have escaped. Keep fake data only when using the sandbox exceptions above.

## Migration from the google-ai-bridge names

The project was renamed to zero-trust-ai-bridge with no compatibility layer. On an instance
installed under the old names, stop the old service and move its files:

```sh
launchctl bootout gui/$(id -u)/com.example.google-ai-bridge
rm ~/Library/LaunchAgents/com.example.google-ai-bridge.plist
git worktree move ../google-ai-bridge--deploy ../zero-trust-ai-bridge--deploy
D=../zero-trust-ai-bridge--deploy
mv ~/.config/google-ai-bridge ~/.config/zero-trust-ai-bridge
mv ~/.config/zero-trust-ai-bridge/audit-anchor/gab-audit.anchor \
  ~/.config/zero-trust-ai-bridge/audit-anchor/ztab-audit.anchor
sed -i '' 's/^GAB_/ZTAB_/' ~/.config/zero-trust-ai-bridge/server.env $D/.env
sed -i '' -e 's#/google-ai-bridge#/zero-trust-ai-bridge#g' -e 's#gab-audit\.anchor#ztab-audit.anchor#g' \
  ~/.config/zero-trust-ai-bridge/server.env $D/.env
grep -nE 'google-ai-bridge|gab' ~/.config/zero-trust-ai-bridge/server.env $D/.env
sed -i '' 's/^gabo_/ztabo_/' ~/.config/zero-trust-ai-bridge/owner-token
```

The last `grep` must print nothing. The path `sed` rewrites `ZTAB_DB_PATH`,
`ZTAB_AUDIT_ANCHOR_FILE`, `ZTAB_OWNER_TOKEN_FILE` and `ZTAB_FAKE_DRIVE_STATE_FILE`; an anchor
file name left at `gab-audit.anchor` would make the server start a fresh anchor and lose the
anchored-history check. Stored hashes cover only the secret part of a token, so the existing
owner token keeps working once its `gabo_` prefix is rewritten to `ztabo_`; only a lost token
needs `apps/server/src/owner-reset.ts` (service stopped) and a new `ztab owner init`. Then
install the service under the new label:

```sh
git -C $D merge --ff-only main
cd $D && pnpm install --frozen-lockfile && pnpm run build:web
pnpm exec tsx --env-file=$HOME/.config/zero-trust-ai-bridge/server.env adapters/db/migrate.ts
sed -i '' "s/^APP_COMMIT_SHA=.*/APP_COMMIT_SHA=$(git rev-parse --short HEAD)/" ~/.config/zero-trust-ai-bridge/server.env
pnpm -s run service install --platform darwin --label com.example.zero-trust-ai-bridge \
  --env-file ~/.config/zero-trust-ai-bridge/server.env --apply
pnpm -s run cli --json health
```

- Web sessions end: the cookie is now `ztab_session` / `__Host-ztab_session`.
- Agent credentials issued as `gab_<id>_<secret>` keep working once the prefix is rewritten to
  `ztab_`; rewrite the leading `gab_` of every stored agent credential.
- On every client machine and agent environment: rename `GAB_SERVER`/`GAB_TOKEN`/
  `GAB_OWNER_TOKEN_FILE`/`GAB_AUDIT_ANCHOR_FILE` to `ZTAB_*` (unset `GAB_*` names are ignored,
  the CLI then targets `127.0.0.1:47310`), rewrite the `gabo_` prefix of every owner-token
  copy, re-copy `docs/agents/skill/SKILL.md` (skill name `zero-trust-ai-bridge`), and re-link
  the `ztab` bin (`pnpm link` / PATH shim) in place of `gab`.
- Webhook receivers must read `x-ztab-delivery`, `x-ztab-timestamp` and `x-ztab-signature`.
- Backups taken before the rename (`gab-backup/1`, `gab-backup/2` manifests) are not
  restorable; take a fresh backup after migrating.
