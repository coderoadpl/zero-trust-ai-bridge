import { createAdaptorServer, getRequestListener } from '@hono/node-server';

import { openV7ObjectStore } from '#adapters/v7-store/database.ts';
import { openV7MailboxPersistence, V7MailboxStateError } from '#adapters/v7-store/mailbox.ts';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7InboxSchema, v7MailboxPath } from '#core/contract/v7-mailbox.ts';
import { v7ObjectIdSchema, v7RelayPaths, v7RelayRoutes } from '#core/contract/v7-relay.ts';

import { buildV7Relay } from './app.ts';
import { createV7ObjectAuthority } from './authority.ts';
import { parseV7RelayEnv } from './config.ts';

const matchesTarget = (path: string, target: string) => {
  if (path === v7RelayPaths.health) return target === path;
  if (path === v7RelayPaths.object) {
    const prefix = path.slice(0, -':id'.length);
    return target.startsWith(prefix) && v7ObjectIdSchema.safeParse(target.slice(prefix.length)).success;
  }
  const prefix = v7MailboxPath.slice(0, -':inbox'.length);
  const suffix = path.endsWith('/ack') ? '/ack' : '';
  return target.startsWith(prefix) && target.endsWith(suffix) &&
    v7InboxSchema.safeParse(target.slice(prefix.length, target.length - suffix.length)).success;
};
const canonicalTarget = (method: string | undefined, target: string | undefined) => target !== undefined &&
  v7RelayRoutes.some((route) => route.method === method && matchesTarget(route.path, target));

const boot = async () => {
  const config = parseV7RelayEnv(process.env);
  if (!config.success) throw new Error('Invalid v7 configuration');
  const env = config.data;
  const authority = createV7ObjectAuthority(env);
  const persistence = await openV7ObjectStore(env.ZTAB_V7_DATA, [env.ZTAB_V7_ORIGIN, env.ZTAB_V7_TENANT, env.ZTAB_V7_SIGNER_SPKI]);
  const app = await (async () => {
    try {
      const mailbox = env.ZTAB_V7_MAIL_AGENT_SHA256 ? await openV7MailboxPersistence(env.ZTAB_V7_DATA) : undefined;
      return buildV7Relay(env, persistence.store, authority, () => process.stderr.write('v7: request failed\n'), mailbox);
    } catch (error) {
      await persistence.close();
      throw error;
    }
  })();
  const server = createAdaptorServer({ fetch: app.fetch, hostname: env.ZTAB_V7_LISTEN_HOST });
  const dispatch = getRequestListener(app.fetch, { hostname: env.ZTAB_V7_LISTEN_HOST });
  server.removeAllListeners('request');
  server.on('request', (...[incoming, outgoing]: Parameters<typeof dispatch>) => {
    if (!canonicalTarget(incoming.method, incoming.url)) {
      outgoing.statusCode = 404;
      outgoing.setHeader('Content-Type', 'application/json');
      outgoing.setHeader('Cache-Control', 'no-store');
      outgoing.setHeader('X-Content-Type-Options', 'nosniff');
      outgoing.setHeader('Connection', 'close');
      outgoing.end(JSON.stringify({ format: 7, error: 'not_found' }));
      return;
    }
    void dispatch(incoming, outgoing);
  });
  server.listen(env.ZTAB_V7_LISTEN_PORT, env.ZTAB_V7_LISTEN_HOST, () => {
    const address = server.address();
    if (address && typeof address !== 'string') process.stdout.write(`v7: listening ${address.port}\n`);
  });
  const close = () => {
    app.closeMailbox();
    server.close(() => {
      void persistence.close().catch(() => process.exit(1));
    });
    if ('closeAllConnections' in server) server.closeAllConnections();
  };
  server.once('error', () => {
    app.closeMailbox();
    process.stderr.write('v7: listener refused\n');
    const fail = () => process.exit(1);
    void persistence.close().then(fail, fail);
  });
  process.once('SIGTERM', close);
  process.once('SIGINT', close);
};

try {
  await boot();
} catch (error) {
  if (error instanceof V7MailboxStateError) {
    process.stderr.write(`v7: ${error.message}\n`);
    process.exit(EXIT_CODE_BY_ERROR_CODE[error.code]);
  }
  process.stderr.write('v7: startup refused\n');
  process.exit(1);
}
