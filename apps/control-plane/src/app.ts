import { Hono } from 'hono';

import { HTTP_STATUS_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import {
  readV7ObjectBody, v7ObjectIdSchema, v7ObjectLimits, v7RelayErrorSchema, v7RelayMediaType, v7RelayPaths,
} from '#core/contract/v7-relay.ts';
import type { V7MailboxPersistence } from '#core/server/v7-mailbox.ts';
import { getV7Object, putV7Object, type V7ObjectAuthority, type V7ObjectStore } from '#core/server/v7-objects.ts';

import { relayAuthorization } from './authority.ts';
import type { V7RelayConfig } from './config.ts';
import { mountV7Mailbox } from './mailbox.ts';

const responseError = (code: string) => {
  const parsed = v7RelayErrorSchema.shape.error.safeParse(code);
  const error = parsed.success ? parsed.data : 'internal';
  return Response.json({ format: 7, error }, { status: HTTP_STATUS_BY_ERROR_CODE[error],
    headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
};

export const buildV7Relay = (env: V7RelayConfig, store: V7ObjectStore, authority: V7ObjectAuthority, logFailure: () => void,
  mailbox?: V7MailboxPersistence, mailboxClock?: () => number) => {
  const app = new Hono();
  const host = new URL(env.ZTAB_V7_ORIGIN).host;
  app.use('*', async (ctx, next) => {
    ctx.header('Cache-Control', 'no-store');
    ctx.header('X-Content-Type-Options', 'nosniff');
    if (ctx.req.header('host') !== host || ctx.req.method === 'HEAD' || ctx.req.header('upgrade') !== undefined ||
      ctx.req.url.includes('?') || ctx.req.path.includes('%')) return responseError('not_found');
    await next();
  });
  app.notFound(() => responseError('not_found'));
  app.onError(() => {
    logFailure();
    return responseError('internal');
  });
  app.get(v7RelayPaths.health, (ctx) => ctx.json({ format: 7, status: 'ok' }));
  app.get(v7RelayPaths.object, async (ctx) => {
    if (!relayAuthorization(ctx.req.header('authorization'), env.ZTAB_V7_READER_SHA256)) return responseError('unauthorized');
    const id = v7ObjectIdSchema.safeParse(ctx.req.param('id'));
    if (!id.success) return responseError('validation');
    const object = await getV7Object(store, id.data);
    if (!object.ok) return responseError(object.error.code);
    ctx.header('Content-Type', v7RelayMediaType);
    return ctx.body(Uint8Array.from(object.value));
  });
  app.put(v7RelayPaths.object, async (ctx) => {
    if (!relayAuthorization(ctx.req.header('authorization'), env.ZTAB_V7_WRITER_SHA256)) return responseError('unauthorized');
    const id = v7ObjectIdSchema.safeParse(ctx.req.param('id'));
    const length = ctx.req.header('content-length');
    if (!id.success || ctx.req.header('content-type') !== v7RelayMediaType || ctx.req.header('content-encoding') !== undefined ||
      (length !== undefined && (!/^[0-9]+$/u.test(length) || Number(length) > v7ObjectLimits.objectBytes))) {
      return responseError('validation');
    }
    const result = await putV7Object(store, authority, id.data, await readV7ObjectBody(ctx.req.raw.body));
    return result.ok ? ctx.json({ format: 7, id: id.data }) : responseError(result.error.code);
  });
  const closeMailbox = mountV7Mailbox(app, env, responseError, logFailure, mailbox, mailboxClock);
  return Object.assign(app, { closeMailbox });
};
