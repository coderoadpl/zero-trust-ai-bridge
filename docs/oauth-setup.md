# Google OAuth setup for the bridge

For the guided, recorded owner experiments after setup, see
[`docs/live-test-kit.md`](live-test-kit.md). Start with `pnpm run live:check` to review
the dry-run plan before using `--execute`.

The bridge holds one broad personal-account grant; agents never see it. This page is the
owner's one-time setup for that grant, and it is the only part of the system that needs a
browser.

## 1. Google Cloud project

1. Open <https://console.cloud.google.com/> with the personal Google account whose mailbox
   the bridge will proxy, and create a project (for example `zero-trust-ai-bridge`).
2. Enable the APIs the bridge will proxy:
   **Gmail API** for Gmail operations and **Google Drive API** for Drive
   operations (APIs & Services → Library → select the API → Enable).

## 2. OAuth consent screen (Google Auth Platform)

1. Audience: **External**. A personal `@gmail.com` account cannot use Internal — that is a
   Workspace-only option.
2. Publishing status: leave it in **Testing** for the PoC (see §6 for the consequence).
3. Test users: add the personal account itself. In Testing status only listed test users can
   consent, and the list is capped at 100 accounts.
4. Scopes: nothing has to be declared here for the flow to work; Google shows whatever the
   authorization request asks for. The bridge asks for the **minimal covering set** computed
   from its own operation registry — Gmail connections request the Gmail scopes needed by
   the selected operations, Drive write connections request `drive`, and every connection
   includes `userinfo.email` so the bridge can record which account it is connected to.
   `https://mail.google.com/` (permanent delete) is on a hard-coded denylist and is never
   requested, in any configuration.

## 3. OAuth client

1. APIs & Services → Credentials → Create credentials → **OAuth client ID**.
2. Application type: **Desktop app**. Desktop clients are the loopback-redirect clients:
   Google accepts any `http://127.0.0.1:<port>/…` redirect for them, which is what lets the
   consent redirect land on the machine running the browser rather than on the server.
3. Copy the client id and client secret into the server's environment:

```
GOOGLE_CLIENT_ID=<client id>.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=<client secret>
```

Both live only in the server process. Without them `ztab google connect` fails with
`internal` and a message naming the two variables.

## 4. Owner authentication

After the server first boots with no active owner token, it writes a one-time setup code to
`ZTAB_OWNER_SETUP_CODE_FILE` or `<ZTAB_DB_PATH>/owner-setup-code`. Exchange that code for the
owner token:

```
ztab owner init --setup-code-file <path|-> --owner-token-file <token-file>
```

Set `ZTAB_OWNER_TOKEN_FILE=<token-file>` for later owner CLI commands. There is no default
owner-token path. The CLI refuses files that are not owned by the CLI uid or are accessible
to group or other users; use `chmod 600 <token-file>`.

Deployment rule: never place the owner token file on a uid or host where agents run. The
preferred setup keeps the token on the owner's review machine or in a password manager,
uses it to sign in to the web UI, and leaves the agent host without a readable owner token.
Use `ztab owner rotate` to replace a possibly leaked token and sign out every web session.
Use `pnpm run owner:reset` only with the server stopped to revoke owner tokens and sessions
and return to setup-code bootstrap.

## 5. Connecting

```
ztab google connect --label personal
```

Use `--provider` to choose the provider set for a connection. Omitting it keeps the
default Gmail-only connection. Drive should usually be connected separately:

```
ztab google connect --label personal-drive --provider drive
```

Use repeated flags only when one connection should hold both provider grants:

```
ztab google connect --label personal --provider gmail --provider drive
```

What happens, in order:

1. The CLI asks the server for a flow. The **server** mints the PKCE code verifier and the
   `state` nonce, picks an ephemeral loopback port in the 47xxx range, builds the
   authorization URL with `redirect_uri=http://127.0.0.1:<port>/callback`, and returns only
   `{ pendingId, authUrl, port }`.
2. The CLI prints the URL and listens on that port **on the machine where the browser runs**.
   Open the URL there — including the case where the bridge is a headless server reached over
   Tailscale and the browser is on a laptop: run `ztab` on the laptop with
   `ZTAB_SERVER=http://<tailscale-ip>:47310`.
3. Google redirects back to the loopback listener with `code` and `state`. The CLI forwards
   both to `POST /api/connections/:pendingId/complete`.
4. The **server** exchanges the code with the verifier it kept, reads the account email, and
   stores the refresh and access tokens encrypted under `ZTAB_MASTER_KEY`. It stores
   `grantedScopes` exactly as Google returned them.

The CLI never receives a token, a refresh token, the code verifier or the client secret; the
pending flow is single-use and expires 10 minutes after it is started.

`ztab google reconnect <id>` runs the identical pair against an existing connection and keeps
its id, so credentials issued against that connection keep working. The consent must be given
by the account already bound to that connection: a grant whose `accountEmail` differs is
refused with `validation` and nothing is written, so a browser signed into a second Google
account cannot rebind credentials, approvals or undo targets. A connection the owner revoked
is never revived by a reconnect — it answers `conflict`; connect a new one instead.

## 6. The 7-day refresh token in Testing status

While the consent screen is in **Testing**, Google expires refresh tokens after **7 days**.
When that happens the next refresh fails with `invalid_grant`, the bridge flips the
connection to `needs_reconnect`, and every operation on it returns `reauth_required`
(CLI exit code 27) until the owner runs:

```
ztab google reconnect <connection id>
```

To stop re-consenting weekly, publish the app: Google Auth Platform → Audience →
**Publish app**. A personal-account project that only requests Gmail scopes moves to
**In production** immediately and its refresh tokens stop expiring on a timer; because the
Gmail scopes are *restricted*, the app stays **unverified** until it goes through Google's
verification (which is not required for personal use). An unverified app shows the
"Google hasn't verified this app" interstitial at consent — click *Advanced* → *Go to …
(unsafe)* — and is limited to 100 users. Both are acceptable for a single-owner bridge.

## 7. Revoking

Removing the grant entirely is done at Google:
<https://myaccount.google.com/permissions> → the app → *Remove access*. The next refresh
then fails with `invalid_grant` and the connection lands in `needs_reconnect`, exactly like
the 7-day expiry.
