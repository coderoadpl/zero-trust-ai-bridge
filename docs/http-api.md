# HTTP API

Generated from `core/contract/routes.ts`.

Leave `ZTAB_LISTENERS` unset for the combined local/test socket. In production set it to:

```json
[{"name":"agent","host":"0.0.0.0","port":47310,"roles":["agent"]},{"name":"owner","host":"127.0.0.1","port":47311,"roles":["owner"]}]
```

The bound socket selects the listener. Owner credentials and sessions never authenticate on the agent listener. In the split deployment, use the `ztab` executable in the server image for owner actions via `kubectl exec`; this executable only calls `http://127.0.0.1:47311`.

| Route | Capability | Callers | Split Listeners | Purpose | Notable Errors |
|---|---|---|---|---|---|
| `GET /api/health` | `public` | public | agent, owner | ZTAB and broker commits, verified migrations head, database and broker readiness, and last verified backup time | - |
| `GET /api/health/live` | `public` | public | agent, owner | process liveness | - |
| `GET /api/health/ready` | `public` | public | agent, owner | database readiness | internal |
| `GET /api/registry/operations` | `registry:read` | agent, owner, system | agent, owner | operation catalog with descriptor metadata | - |
| `POST /api/read` | `read:execute` | agent | agent | execute a granted read operation immediately | forbidden, constraint_violation, rate_limited |
| `GET /api/websocket` | `project:create` | agent | agent | authorize one Home Assistant WebSocket upgrade; retry with projectId after approval | unauthorized, approval_required, approval_invalid, egress_refused, forbidden, provider_error, rate_limited |
| `GET /api/projects` | `project:read` | agent, owner | agent, owner | list visible projects | - |
| `POST /api/projects` | `project:create` | agent | agent | create a draft project | unauthorized, rate_limited |
| `GET /api/projects/:id` | `project:read` | agent, owner | agent, owner | return a project and its operations | not_found |
| `POST /api/projects/:id/operations` | `project:propose` | agent | agent | propose one or more write operations | constraint_violation, forbidden, validation, conflict |
| `POST /api/projects/:id/submit` | `project:submit` | agent | agent | freeze and submit a project | approval_required, conflict |
| `GET /api/projects/:id/preview` | `project:preview` | owner | owner | store Google-refetched previews for submitted items | provider_error |
| `POST /api/projects/:id/approve` | `project:approve` | owner | owner | mint approvals and enqueue execution | approval_invalid, conflict |
| `POST /api/projects/:id/reject` | `project:reject` | owner | owner | reject a submitted project | conflict |
| `POST /api/projects/:id/cancel` | `project:cancel` | agent, owner | agent, owner | cancel a draft, submitted or executing project | conflict |
| `POST /api/projects/:id/undo` | `project:undo` | owner | owner | undo executed write items in LIFO order | not_reversible |
| `GET /api/operations/:id` | `project:read` | agent, owner | agent, owner | return one visible operation record | not_found |
| `POST /api/operations/:id/undo` | `project:undo` | owner | owner | undo one operation record | not_reversible, undo_failed |
| `POST /api/operations/:id/retry` | `project:approve` | owner | owner | retry a failed or interrupted operation record | conflict, approval_invalid |
| `GET /api/credentials` | `credential:read` | owner | owner | list credentials without secrets | - |
| `POST /api/credentials` | `credential:issue` | owner | owner | issue a credential and return its token once | not_reversible, validation |
| `POST /api/credentials/:id/revoke` | `credential:revoke` | owner | owner | revoke a credential | not_found |
| `GET /api/connections` | `connection:read` | owner | owner | list Google connections | - |
| `POST /api/connections/start` | `connection:manage` | owner | owner | start Google OAuth connection | conflict |
| `POST /api/connections/:pendingId/complete` | `connection:manage` | owner | owner | complete Google OAuth connection | validation, provider_error |
| `POST /api/connections/:id/reconnect` | `connection:manage` | owner | owner | start Google OAuth reconnection | not_found |
| `DELETE /api/connections/:id` | `connection:manage` | owner | owner | revoke a Google connection and clear tokens | not_found, provider_error |
| `POST /api/connections/probe` | `connection:manage` | owner | owner | probe whether a connection has an operation scope | scope_missing, provider_error |
| `GET /api/audit` | `audit:read` | owner | owner | list audit events | - |
| `POST /api/audit/verify` | `audit:read` | owner | owner | verify the audit hash chain | internal |
| `POST /api/keys/rotate` | `keys:manage` | owner | owner | rotate encrypted ledger payloads to a new key | validation, internal |
| `POST /api/owner/init` | `public` | public | owner | exchange the one-time setup code for the owner token | conflict, unauthorized |
| `GET /api/owner/sessions` | `owner:manage` | owner | owner | list active browser owner sessions | unauthorized |
| `POST /api/owner/sessions` | `public` | public | owner | create a browser owner session | unauthorized, rate_limited |
| `DELETE /api/owner/sessions/current` | `owner:manage` | owner | owner | revoke the current browser owner session | unauthorized |
| `POST /api/owner/sessions/revoke-all` | `owner:manage` | owner | owner | revoke every browser owner session | unauthorized |
| `POST /api/owner/token/rotate` | `owner:manage` | owner | owner | rotate the owner token and revoke every session | unauthorized, forbidden, conflict |
| `GET /api/owner/whoami` | `public` | public | owner | report the resolved caller and owner-auth status | - |
| `GET /api/owner/health` | `ops:manage` | owner | owner | owner-only detailed runtime diagnostics | - |
| `GET /api/owner/doctor` | `ops:manage` | owner | owner | server-side preflight checks | - |
| `POST /api/owner/backup/checkpoint` | `ops:manage` | owner | owner | export the audit checkpoint of a verified backup | validation, not_found |
| `POST /api/owner/drill/check` | `ops:manage` | owner | owner | compare the decrypted restore control with its expected SHA-256, without revealing the control | validation, conflict |
| `POST /api/owner/audit/checkpoint/verify` | `ops:manage` | owner | owner | verify the restored audit chain and key against an owner checkpoint, without an anchor volume | validation, conflict, internal |
| `POST /api/owner/backups` | `ops:manage` | owner | owner | create a verified PGlite backup | validation, conflict, internal |
| `GET /api/owner/backups` | `ops:manage` | owner | owner | list verified PGlite backup manifests | validation |
| `POST /api/owner/notifications/test` | `ops:manage` | owner | owner | enqueue a test webhook delivery | validation |
| `GET /api/secret-pools` | `secret:read` | owner | owner | list secret pools with secret counts | - |
| `POST /api/secret-pools` | `secret:manage` | owner | owner | create a secret pool | validation, conflict |
| `DELETE /api/secret-pools/:id` | `secret:manage` | owner | owner | delete an empty secret pool | not_found, conflict |
| `GET /api/secrets` | `secret:read` | owner | owner | list secret metadata, never values | - |
| `POST /api/secrets` | `secret:manage` | owner | owner | store a secret; returns metadata and warnings | validation, conflict |
| `GET /api/secrets/:id` | `secret:read` | owner | owner | return secret metadata and versions, never values | not_found |
| `PATCH /api/secrets/:id` | `secret:manage` | owner | owner | change a secret binding, which bumps configVersion, or on its own the release mode, which does not | validation, not_found, conflict |
| `POST /api/secrets/:id/rotate` | `secret:manage` | owner | owner | store a new secret version | validation, not_found, conflict |
| `POST /api/secrets/:id/rollback` | `secret:manage` | owner | owner | restore the previous version within its grace window | not_found, conflict |
| `POST /api/secrets/:id/revoke` | `secret:manage` | owner | owner | revoke a secret and destroy every version | not_found, conflict |
| `GET /api/secrets/:id/usage` | `secret:read` | owner | owner | recent calls, credentials able to use the secret and bucket state | not_found |
| `POST /api/secrets/:id/probe` | `secret:manage` | owner | owner | owner GET or HEAD to an allowlisted host, scrubbed and audited as a probe | not_found, egress_refused, provider_error, validation |
| `GET /api/registry/secrets` | `secret:discover` | agent | agent | secrets the calling credential may use, including granted WebSocket origin and path pairs when available | - |
| `GET /api/release-profiles` | `release:read` | owner | owner | owner: list command profiles with their grants and lease state | - |
| `POST /api/release-profiles` | `release:manage` | owner | owner | create a command profile; returns warnings | validation, conflict, not_found |
| `GET /api/release-profiles/:id` | `release:read` | owner | owner | owner: one command profile, its grants and recent releases | not_found |
| `PATCH /api/release-profiles/:id` | `release:manage` | owner | owner | change a profile target, command or acknowledgement; bumps configVersion and ends leases | validation, not_found |
| `DELETE /api/release-profiles/:id` | `release:manage` | owner | owner | soft-delete a profile; removes its grants and ends leases | not_found |
| `PUT /api/release-profiles/:id/grants/:credentialId` | `release:manage` | owner | owner | add or change the grant of a profile to a connection-less credential | validation, not_found |
| `DELETE /api/release-profiles/:id/grants/:credentialId` | `release:manage` | owner | owner | remove a grant; ends its lease | not_found |
| `POST /api/release-profiles/:id/grants/:credentialId/end-lease` | `release:manage` | owner | owner | end the lease of a grant now | not_found |
| `GET /api/releases` | `release:read` | agent, owner | agent, owner | list releases with status, profile and credential filters; an agent sees its own | - |
| `GET /api/releases/:id` | `release:read` | agent, owner | agent, owner | one release with its binding and the lease an approval would open; an agent sees its own release with the profile only while the registry lists it | not_found |
| `POST /api/releases/:id/approve` | `release:approve` | owner | owner | approve a pending release bound to expectedReleaseHash; may open a lease of a lease grant | approval_invalid, conflict, not_found, validation |
| `POST /api/releases/:id/reject` | `release:approve` | owner | owner | reject a pending release | conflict, not_found |
| `POST /api/releases/:id/cancel` | `release:read` | agent, owner | agent, owner | cancel a pending release (agent: its own) | conflict, not_found |
| `GET /api/registry/releases` | `release:request` | agent | agent | command profiles granted to the calling credential, with grant mode and lease end | - |
| `POST /api/releases` | `release:request` | agent | agent | request the release of a granted profile; pending, or approved under a live lease | forbidden, validation, rate_limited, conflict |
| `POST /api/releases/:id/collect` | `release:request` | agent | agent | the value, once, to the requesting credential, after every condition is checked again; never logged | forbidden, conflict, not_found, credential_expired, rate_limited |
| `POST /api/releases/:id/report` | `release:request` | agent | agent | exit code, signal and duration of the command, once, after the collect | conflict, not_found |
| `GET /api/cli/bundle` | `public` | public | agent, owner | the self-contained CLI bundle of the running commit as JavaScript, not an envelope; its digest is attested at /api/cli/manifest | not_found |
| `GET /api/cli/manifest` | `public` | public | agent, owner | attest the served CLI bundle commit and SHA-256 | not_found |
| `GET /api/events` | `event:subscribe` | agent | agent | server-sent status events of the calling credential projects and releases: ids and statuses only, not an envelope; read the detail through the GET routes | unauthorized, credential_expired, forbidden, not_found, rate_limited |
| `GET /api/owner/events` | `event:watch` | owner | owner | owner: server-sent status events of every project and release: ids and statuses only, not an envelope; read the detail through the GET routes | unauthorized, forbidden, not_found, rate_limited |

## Home Assistant WebSocket

Use `GET /api/websocket?pool=…&secret=…&origin=…&path=…` on the agent listener, also available below the configured mount path. Never pass a credential in the query string. An authenticated and authorized upgrade returns HTTP 101.

`ZTAB_WS_AGENT_AUTH` defaults to `device-proof`, which refuses upgrades until the shared device signing scheme is wired. The `bearer` opt-in gives the upgrade the same authentication strength as the HTTP agent routes: a valid agent Bearer credential is sufficient for authentication, but grants and approvals still apply.

On `approval_required`, use `error.details.projectId` to wait on the agent event stream, then retry the same destination with `projectId`. When device proof is available and required, the retry needs a fresh proof that binds the project reference. A pending executor can also return a project reference (`awaiting: execution`). An executed authorization is single-use and expires after two minutes.

An `http.websocket` grant must constrain `pool`, `secret` and canonical `origin` (for example `wss://ha.example.org`). The matching secret host rule may specify `websocketPath`; the default is `/api/websocket`. Optional grant `messageTypes` matches exactly except for the `config/` prefix. Omission allows ordinary commands by default; an empty list denies all. The profile always blocks `auth/long_lived_access_token` and `auth/sign_path`, even when explicitly granted: these create new credentials or signed access that a token scrubber cannot recognize. Refused types return a Home Assistant `ztab_forbidden` result without closing the session.

Secret discovery returns the granted origin/path pairs as `websocketTargets`; the CLI selects a sole pair automatically or accepts `--origin` and `--path` to disambiguate. The server independently revalidates the target.

`ztab ws send` takes one JSON command object with an integer `id`. A Home Assistant result with `success: false`, including an error reply with `id: null`, is printed as a reply.

The `home-assistant-ws` injection profile authenticates to the upstream inside the egress adapter and then presents the Home Assistant handshake to the client, which uses a dummy token. Only text is allowed. The adapter scrubs every forwarded upstream message and closes if a client tries to authenticate again, including inside an array.

```sh
ztab ws send --secret fleet/home-assistant --message '{"id":1,"type":"get_states"}' --count 1 --timeout 30
ztab --json ws proxy --secret fleet/home-assistant --listen 127.0.0.1:0
```

The proxy prints a private loopback URL containing a random access key; share it only with the intended local client. Browser origins are rejected by default. For a trusted browser client, pass `--allow-origin https://ha-ui.example.org` with its exact Origin and still use the full private URL. Wildcards and `null` are not accepted.

The bridge requires `ZTAB_RELEASE_ENABLED=true`, real HTTP egress and an inactive agent-write kill switch. The other `ZTAB_WS_*` variables control handshake, frame, concurrency and session bounds. The ledger contains metadata and at most 64 named type counters per direction, not frame bodies. It names recognized protocol commands and exact types explicitly listed in the grant; unknown and overflow types count as `other`. See the [agent CLI guide](agents/skill/SKILL.md#home-assistant-over-websocket).

## V7 ciphertext control plane (separate HTTPS origin and image)

| Route | Access |
|---|---|
| `GET /v7/health` | public |
| `PUT /v7/objects/:id` | writer |
| `GET /v7/objects/:id` | reader |
| `POST /v7/inbox/:inbox` | designated sender |
| `GET /v7/inbox/:inbox` | designated receiver |
| `POST /v7/inbox/:inbox/ack` | designated receiver |

The object ID is the unpadded base64url SHA-256 digest of the complete canonical signed record. PUT requires `application/vnd.ztab.v7.stored-version+json` and returns `{format: 7, id}`; authenticated GET returns those exact bytes with the same media type. Repeating an identical PUT does not reserve more space.
The per-object limit is 65536 bytes. The instance stores at most 256 objects and 4194304 total object bytes. A full store returns 429.
Use distinct reader and writer bearer credentials. The plane pins one tenant and public signer. Errors only contain `{format: 7, error}`. There are no web assets, upgrades or provider routes.
Mailbox sends and ACKs use canonical JSON with `application/vnd.ztab.v7.mailbox+json`. Separate transport credentials for agent, owner and executor enable the trial inboxes. ACK requires the record ID and its delivery nonce from polling. An ACK cannot apply to a later reuse of the same record ID.
A receipt POST requires `{format: 7, receipt, deadline}`. The deadline is the absolute receipt recovery cutoff in Unix milliseconds; the relay rejects admission at or after the cutoff with `credential_expired`. The first accepted cutoff and the ordinary TTL determine the deduplication deadline. Exact retries cannot shorten or extend it, including after ACK or restart. Polling still returns the opaque receipt record.
At most 32 records and 262144 charged bytes per inbox; 128 records and 1048576 charged bytes per instance. Records and deduplication expire within 15 minutes of enqueue; saturation returns 429 `queue_full`. A relay restart can lose queued records. Transport responses never authorize execution.
