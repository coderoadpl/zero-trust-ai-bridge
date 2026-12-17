import { createHash, randomBytes } from 'node:crypto';

import type { Hono } from 'hono';

import { v7InboxRule, v7InboxSchema, v7MailAckSchema, v7MailboxAckPath, v7MailboxLimits, v7MailboxMediaType, v7MailboxPath,
  v7MailSendSchema, type V7MailboxRole } from '#core/contract/v7-mailbox.ts';
import { readV7ObjectBody } from '#core/contract/v7-relay.ts';
import { parseV7Wire } from '#core/contract/v7-wire.ts';
import { createV7Mailbox, type V7MailboxPersistence } from '#core/server/v7-mailbox.ts';

import { relayAuthorization } from './authority.ts';
import type { V7RelayConfig } from './config.ts';

const mailboxClock = () => {
  let monotonic = Math.floor(performance.now());
  let last = Date.now();
  return () => {
    const next = Math.floor(performance.now());
    last = Math.max(Date.now(), last + next - monotonic);
    monotonic = next;
    return last;
  };
};

export const mountV7Mailbox = (app: Hono, env: V7RelayConfig, responseError: (code: string) => Response,
  logFailure: () => void, persistence?: V7MailboxPersistence, clock = mailboxClock()) => {
  const credentials = [
    ['agent', env.ZTAB_V7_MAIL_AGENT_SHA256], ['owner', env.ZTAB_V7_MAIL_OWNER_SHA256],
    ['executor', env.ZTAB_V7_MAIL_EXECUTOR_SHA256],
  ] as const;
  if (credentials.some(([, hash]) => hash === undefined)) return () => undefined;
  const store = createV7Mailbox((payload) => createHash('sha256').update(payload).digest('base64url'), clock,
    () => randomBytes(32).toString('base64url'), persistence);
  const timer = setInterval(() => {
    try { store.expire(); } catch { logFailure(); }
  }, v7MailboxLimits.cleanupMs);
  timer.unref();
  const authorize = (header: string | undefined): V7MailboxRole | undefined => credentials.find(
    ([, hash]) => hash && relayAuthorization(header, hash),
  )?.[0];
  let reading = 0;
  const read = async (request: Request) => {
    const length = request.headers.get('content-length');
    if (request.headers.get('content-type') !== v7MailboxMediaType || request.headers.has('content-encoding') ||
      (length !== null && (!/^[0-9]+$/u.test(length) || Number(length) > v7MailboxLimits.requestBytes))) return undefined;
    reading++;
    try {
      return await readV7ObjectBody(request.body, v7MailboxLimits.requestBytes, AbortSignal.timeout(v7MailboxLimits.readTimeoutMs));
    } finally {
      reading--;
    }
  };
  app.get(v7MailboxPath, (ctx) => {
    const role = authorize(ctx.req.header('authorization'));
    if (!role) return responseError('unauthorized');
    const inbox = v7InboxSchema.safeParse(ctx.req.param('inbox'));
    if (!inbox.success) return responseError('not_found');
    const result = store.poll(inbox.data, role);
    return result.ok ? ctx.json({ format: 7, ...result.value }) : responseError(result.error.code);
  });
  app.post(v7MailboxPath, async (ctx) => {
    const role = authorize(ctx.req.header('authorization'));
    if (!role) return responseError('unauthorized');
    const inbox = v7InboxSchema.safeParse(ctx.req.param('inbox'));
    if (!inbox.success) return responseError('not_found');
    if (v7InboxRule(inbox.data).sender !== role) return responseError('forbidden');
    if (reading >= v7MailboxLimits.concurrentReads) return responseError('queue_full');
    const body = await read(ctx.req.raw);
    if (!body) return responseError('validation');
    const parsed = parseV7Wire(v7MailSendSchema, body);
    if (!parsed.ok) return responseError(parsed.error.code);
    const message = parsed.value;
    const record = 'receipt' in message ? message.receipt : message;
    const result = store.send(inbox.data, role, record, 'deadline' in message ? message.deadline : undefined);
    return result.ok ? ctx.json({ format: 7, id: record.id, status: result.value }) : responseError(result.error.code);
  });
  app.post(v7MailboxAckPath, async (ctx) => {
    const role = authorize(ctx.req.header('authorization'));
    if (!role) return responseError('unauthorized');
    const inbox = v7InboxSchema.safeParse(ctx.req.param('inbox'));
    if (!inbox.success) return responseError('not_found');
    if (v7InboxRule(inbox.data).receiver !== role) return responseError('forbidden');
    if (reading >= v7MailboxLimits.concurrentReads) return responseError('queue_full');
    const body = await read(ctx.req.raw);
    if (!body) return responseError('validation');
    const ack = parseV7Wire(v7MailAckSchema, body);
    if (!ack.ok) return responseError(ack.error.code);
    const result = store.ack(inbox.data, role, ack.value.id, ack.value.delivery);
    return result.ok ? ctx.json({ format: 7, id: ack.value.id, status: result.value }) : responseError(result.error.code);
  });
  return () => { clearInterval(timer); };
};
