import type { z } from 'zod';

import { HTTP_STATUS_BY_ERROR_CODE } from '../contract/http-status.ts';
import { v7InboxRule, v7MailAckSchema, v7MailboxAckPath, v7MailboxLimits, v7MailboxMediaType, v7MailboxPath, v7MailboxRequestTimeoutMs,
  v7MailPollSchema, v7MailSendSchema, v7MailStatusSchema, type V7Inbox, type V7MailSend } from '../contract/v7-mailbox.ts';
import { readV7ObjectBody, v7HttpsOriginSchema, v7RelayErrorSchema, v7RelayTokenSchema } from '../contract/v7-relay.ts';
import { v7CanonicalBytes } from '../contract/v7-wire.ts';
import { appError, internal, validation, type AppError } from '../domain/errors.ts';
import { err, ok, type Result } from '../domain/result.ts';

export const createV7MailboxClient = (config: { origin: string; token: string }, request: typeof fetch = fetch) => {
  const origin = v7HttpsOriginSchema.safeParse(config.origin);
  const token = v7RelayTokenSchema.safeParse(config.token);
  const send = async <T>(inbox: V7Inbox, path: string, schema: z.ZodType<T>, body?: unknown): Promise<Result<T, AppError>> => {
    if (!origin.success || !token.success) return err(validation('Invalid v7 mailbox configuration'));
    try {
      const headers = new Headers({ Authorization: `Bearer ${token.data}` });
      if (body !== undefined) headers.set('Content-Type', v7MailboxMediaType);
      const response = await request(`${origin.data}${path.replace(':inbox', inbox)}`, {
        method: body === undefined ? 'GET' : 'POST', headers, redirect: 'error', signal: AbortSignal.timeout(v7MailboxRequestTimeoutMs),
        ...(body === undefined ? {} : { body: Uint8Array.from(v7CanonicalBytes(body)) }),
      });
      const bytes = await readV7ObjectBody(response.body, v7MailboxLimits.requestBytes);
      if (bytes) {
        const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        const parsed = schema.safeParse(value);
        if (response.status === 200 && parsed.success) return ok(parsed.data);
        const rejected = v7RelayErrorSchema.safeParse(value);
        if (rejected.success && HTTP_STATUS_BY_ERROR_CODE[rejected.data.error] === response.status) {
          return err(appError(rejected.data.error, 'V7 relay refused the mailbox request'));
        }
      }
    } catch {
      return err(internal('V7 mailbox unavailable'));
    }
    return err(internal('Invalid v7 mailbox response'));
  };
  const status = (id: string, ack: boolean) => v7MailStatusSchema.refine((value) => value.id === id && (!ack || value.status === 'acked'));
  return {
    send: (inbox: V7Inbox, candidate: V7MailSend) => {
      const parsed = v7MailSendSchema.safeParse(candidate);
      if (!parsed.success) return Promise.resolve(err(validation('Invalid mail record')));
      const message = parsed.data;
      const dispatch = 'receipt' in message;
      const record = dispatch ? message.receipt : message;
      return dispatch !== (inbox === 'receipts') || record.kind !== v7InboxRule(inbox).kind
        ? Promise.resolve(err(validation('Invalid mail record'))) : send(inbox, v7MailboxPath, status(record.id, false), message);
    },
    poll: (inbox: V7Inbox) => send(inbox, v7MailboxPath,
      v7MailPollSchema.refine(({ record }) => record === null || record.kind === v7InboxRule(inbox).kind)),
    ack: (inbox: V7Inbox, id: string, delivery: string) => {
      const ack = v7MailAckSchema.safeParse({ format: 7, id, delivery });
      return ack.success ? send(inbox, v7MailboxAckPath, status(id, true), ack.data) : Promise.resolve(err(validation('Invalid mail ACK')));
    },
  };
};
