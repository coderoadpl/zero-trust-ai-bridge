import { readFileSync, writeFileSync } from 'node:fs';

import { API_ROUTE_DOCS, API_ROUTES, apiRouteCallers, apiRouteListeners } from '#core/contract/index.js';

import { v7MailboxLimits, v7MailboxMediaType } from '#core/contract/v7-mailbox.ts';
import { v7ObjectLimits, v7RelayMediaType, v7RelayRoutes } from '#core/contract/v7-relay.ts';

const target = new URL('../docs/http-api.md', import.meta.url);
const routeLine = (doc: (typeof API_ROUTE_DOCS)[number]): string => {
  const route = API_ROUTES[doc.route];
  const capability = doc.capability ?? 'public';
  const callerKinds = apiRouteCallers(doc);
  const callers = callerKinds === 'public' ? 'public' : callerKinds.join(', ');
  const listeners = apiRouteListeners(doc).join(', ');
  const notableErrors = doc.notableErrors.length === 0 ? '-' : doc.notableErrors.join(', ');
  return `| \`${route.method} ${route.path}\` | \`${capability}\` | ${callers} | ${listeners} | ${doc.purpose} | ${notableErrors} |`;
};

const content = [
  '# HTTP API',
  '',
  'Generated from `core/contract/routes.ts`.',
  '',
  'Leave `ZTAB_LISTENERS` unset for the combined local/test socket. In production set it to:',
  '',
  '```json',
  '[{"name":"agent","host":"0.0.0.0","port":47310,"roles":["agent"]},{"name":"owner","host":"127.0.0.1","port":47311,"roles":["owner"]}]',
  '```',
  '',
  'The bound socket selects the listener. Owner credentials and sessions never authenticate on the agent listener. In the split deployment, use the `ztab` executable in the server image for owner actions via `kubectl exec`; this executable only calls `http://127.0.0.1:47311`.',
  '',
  '| Route | Capability | Callers | Split Listeners | Purpose | Notable Errors |',
  '|---|---|---|---|---|---|',
  ...API_ROUTE_DOCS.map(routeLine),
  '',
  '## Home Assistant WebSocket',
  '',
  'Use `GET /api/websocket?pool=…&secret=…&origin=…&path=…` on the agent listener, also available below the configured mount path. Never pass a credential in the query string. An authenticated and authorized upgrade returns HTTP 101.',
  '',
  '`ZTAB_WS_AGENT_AUTH` defaults to `device-proof`, which refuses upgrades until the shared device signing scheme is wired. The `bearer` opt-in gives the upgrade the same authentication strength as the HTTP agent routes: a valid agent Bearer credential is sufficient for authentication, but grants and approvals still apply.',
  '',
  'On `approval_required`, use `error.details.projectId` to wait on the agent event stream, then retry the same destination with `projectId`. When device proof is available and required, the retry needs a fresh proof that binds the project reference. A pending executor can also return a project reference (`awaiting: execution`). An executed authorization is single-use and expires after two minutes.',
  '',
  'An `http.websocket` grant must constrain `pool`, `secret` and canonical `origin` (for example `wss://ha.example.org`). The matching secret host rule may specify `websocketPath`; the default is `/api/websocket`. Optional grant `messageTypes` matches exactly except for the `config/` prefix. Omission allows ordinary commands by default; an empty list denies all. The profile always blocks `auth/long_lived_access_token` and `auth/sign_path`, even when explicitly granted: these create new credentials or signed access that a token scrubber cannot recognize. Refused types return a Home Assistant `ztab_forbidden` result without closing the session.',
  '',
  'Secret discovery returns the granted origin/path pairs as `websocketTargets`; the CLI selects a sole pair automatically or accepts `--origin` and `--path` to disambiguate. The server independently revalidates the target.',
  '',
  '`ztab ws send` takes one JSON command object with an integer `id`. A Home Assistant result with `success: false`, including an error reply with `id: null`, is printed as a reply.',
  '',
  'The `home-assistant-ws` injection profile authenticates to the upstream inside the egress adapter and then presents the Home Assistant handshake to the client, which uses a dummy token. Only text is allowed. The adapter scrubs every forwarded upstream message and closes if a client tries to authenticate again, including inside an array.',
  '',
  '```sh',
  `ztab ws send --secret fleet/home-assistant --message '{"id":1,"type":"get_states"}' --count 1 --timeout 30`,
  'ztab --json ws proxy --secret fleet/home-assistant --listen 127.0.0.1:0',
  '```',
  '',
  'The proxy prints a private loopback URL containing a random access key; share it only with the intended local client. Browser origins are rejected by default. For a trusted browser client, pass `--allow-origin https://ha-ui.example.org` with its exact Origin and still use the full private URL. Wildcards and `null` are not accepted.',
  '',
  'The bridge requires `ZTAB_RELEASE_ENABLED=true`, real HTTP egress and an inactive agent-write kill switch. The other `ZTAB_WS_*` variables control handshake, frame, concurrency and session bounds. The ledger contains metadata and at most 64 named type counters per direction, not frame bodies. It names recognized protocol commands and exact types explicitly listed in the grant; unknown and overflow types count as `other`. See the [agent CLI guide](agents/skill/SKILL.md#home-assistant-over-websocket).',
  '',
  '## V7 ciphertext control plane (separate HTTPS origin and image)',
  '',
  '| Route | Access |',
  '|---|---|',
  ...v7RelayRoutes.map(({ method, path, access }) => `| \`${method} ${path}\` | ${access} |`),
  '',
  `The object ID is the unpadded base64url SHA-256 digest of the complete canonical signed record. PUT requires \`${v7RelayMediaType}\` and returns \`{format: 7, id}\`; authenticated GET returns those exact bytes with the same media type. Repeating an identical PUT does not reserve more space.`,
  `The per-object limit is ${v7ObjectLimits.objectBytes} bytes. The instance stores at most ${v7ObjectLimits.count} objects and ${v7ObjectLimits.totalBytes} total object bytes. A full store returns 429.`,
  'Use distinct reader and writer bearer credentials. The plane pins one tenant and public signer. Errors only contain `{format: 7, error}`. There are no web assets, upgrades or provider routes.',
  `Mailbox sends and ACKs use canonical JSON with \x60${v7MailboxMediaType}\x60. Separate transport credentials for agent, owner and executor enable the trial inboxes. ACK requires the record ID and its delivery nonce from polling. An ACK cannot apply to a later reuse of the same record ID.`,
  'A receipt POST requires `{format: 7, receipt, deadline}`. The deadline is the absolute receipt recovery cutoff in Unix milliseconds; the relay rejects admission at or after the cutoff with `credential_expired`. The first accepted cutoff and the ordinary TTL determine the deduplication deadline. Exact retries cannot shorten or extend it, including after ACK or restart. Polling still returns the opaque receipt record.',
  `At most ${v7MailboxLimits.inboxCount} records and ${v7MailboxLimits.inboxBytes} charged bytes per inbox; ${v7MailboxLimits.instanceCount} records and ${v7MailboxLimits.instanceBytes} charged bytes per instance. Records and deduplication expire within ${v7MailboxLimits.ttlMs / 60_000} minutes of enqueue; saturation returns 429 \x60queue_full\x60. A relay restart can lose queued records. Transport responses never authorize execution.`,
  '',
].join('\n');

const args = new Set(process.argv.slice(2));

if (args.has('--write')) {
  writeFileSync(target, content);
} else {
  const current = readFileSync(target, 'utf8');
  if (current !== content) {
    process.stderr.write('docs/http-api.md is stale; run pnpm run docs:http-api\n');
    process.exitCode = 1;
  }
}
