import { describe, expect, it, vi } from 'vitest';

import { v7MailboxLimits } from '../contract/v7-mailbox.ts';
import { createV7MailboxClient } from './v7-mailbox.ts';

const id = 'A'.repeat(43);
const other = 'B'.repeat(42) + 'A';
const config = { origin: 'https://mail.invalid', token: id };
const intent = { format: 7 as const, id, kind: 'intent' as const, payload: 'AA' };
const envelope = { format: 7, error: 'queue_full' };
const status = { format: 7, id, status: 'queued' };

describe('v7 mailbox relay transport', () => {
  it('validates input and never opens an unconfigured origin, redirects, or follows substituted coordinates', async () => {
    const request = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json({ ...status, id: other }));
    const valid = createV7MailboxClient(config, request);
    expect(await createV7MailboxClient({ ...config, origin: 'https://mail.invalid/alternate' }, request).poll('intents')).toMatchObject({ error: { code: 'validation' } });
    expect(await createV7MailboxClient({ ...config, token: 'bad' }, request).poll('intents')).toMatchObject({ error: { code: 'validation' } });
    expect(await valid.ack('intents', id, 'bad')).toMatchObject({ error: { code: 'validation' } });
    expect(await valid.send('intents', { ...intent, payload: 'not canonical' })).toMatchObject({ error: { code: 'validation' } });
    expect(await valid.send('receipts', intent)).toMatchObject({ error: { code: 'validation' } });
    expect(request).not.toHaveBeenCalled();
    expect(await valid.send('intents', intent)).toMatchObject({ error: { code: 'internal' } });
    expect(request).toHaveBeenCalledExactlyOnceWith(`${config.origin}/v7/inbox/intents`, expect.objectContaining({ method: 'POST', redirect: 'error' }));
  });

  it('accepts only status-matched errors, expected record kinds and bounded responses', async () => {
    const request = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json(envelope, { status: 409 }))
      .mockResolvedValueOnce(Response.json(envelope, { status: 429 }))
      .mockResolvedValueOnce(Response.json({ format: 7, record: { ...intent, kind: 'receipt' }, delivery: other }))
      .mockResolvedValueOnce(Response.json(status))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(' '.repeat(v7MailboxLimits.requestBytes + 1)))
      .mockResolvedValueOnce(new Response('plain diagnostics'))
      .mockRejectedValueOnce(new Error('private relay diagnostics'));
    const client = createV7MailboxClient(config, request);
    expect(await client.poll('intents')).toMatchObject({ error: { code: 'internal' } });
    expect(await client.poll('intents')).toMatchObject({ error: { code: 'queue_full' } });
    expect(await client.poll('intents')).toMatchObject({ error: { code: 'internal' } });
    expect(await client.ack('intents', id, other)).toMatchObject({ error: { code: 'internal' } });
    for (let attempt = 0; attempt < 4; attempt++) expect(await client.poll('intents')).toMatchObject({ error: { code: 'internal' } });
  });
});
