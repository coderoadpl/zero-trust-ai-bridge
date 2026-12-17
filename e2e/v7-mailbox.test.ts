import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { expect, it, vi } from 'vitest';

import { openV7ObjectStore } from '#adapters/v7-store/database.ts';
import { openV7MailboxPersistence } from '#adapters/v7-store/mailbox.ts';
import { v7RelayRoutes } from '#core/contract/v7-relay.ts';
import { v7MailboxLimits, v7MailboxMediaType, type V7MailRecord } from '#core/contract/v7-mailbox.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import { createV7MailboxClient } from '#core/client/v7-mailbox.ts';

import { buildV7Relay } from '../apps/control-plane/src/app.ts';
import { createV7ObjectAuthority } from '../apps/control-plane/src/authority.ts';
import { parseV7RelayEnv } from '../apps/control-plane/src/config.ts';

const scope = (bytes = randomBytes(32)) => ({ token: bytes.toString('base64url'), hash: createHash('sha256').update(bytes).digest('base64url') });
const reader = scope();
const writer = scope();
const env = {
  ZTAB_V7_DATA: '/var/lib/ztab-v7', ZTAB_V7_ORIGIN: 'https://test-v7.invalid',
  ZTAB_V7_TENANT: '00000000-0000-4000-8000-000000000001',
  ZTAB_V7_SIGNER_SPKI: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
  ZTAB_V7_READER_SHA256: reader.hash, ZTAB_V7_WRITER_SHA256: writer.hash,
};


it('exposes only the configured opaque mailbox routes and maps bounded client responses', async () => {
  const agent = scope();
  const owner = scope();
  const executor = scope();
  const mailbox = { ZTAB_V7_MAIL_AGENT_SHA256: agent.hash, ZTAB_V7_MAIL_OWNER_SHA256: owner.hash,
    ZTAB_V7_MAIL_EXECUTOR_SHA256: executor.hash };
  expect(parseV7RelayEnv({ ...env, ZTAB_V7_MAIL_AGENT_SHA256: agent.hash }).success).toBe(false);
  expect(parseV7RelayEnv({ ...env, ...mailbox, ZTAB_V7_MAIL_AGENT_SHA256: writer.hash }).success).toBe(false);
  const configured = parseV7RelayEnv({ ...env, ...mailbox });
  if (!configured.success) throw new Error('Invalid v7 mailbox configuration');
  const app = buildV7Relay(configured.data, { put: () => Promise.resolve(false), get: () => Promise.resolve(undefined) },
    createV7ObjectAuthority(configured.data), vi.fn());
  const request: typeof fetch = (input, init) => {
    const inbound = new Request(input, init);
    inbound.headers.set('Host', new URL(inbound.url).host);
    return Promise.resolve(app.request(inbound));
  };
  const client = (token: string) => createV7MailboxClient({ origin: env.ZTAB_V7_ORIGIN, token }, request);
  try {
    expect(app.routes.filter(({ method }) => method !== 'ALL').map(({ method, path }) => `${method} ${path}`).sort())
      .toEqual(v7RelayRoutes.map(({ method, path }) => `${method} ${path}`).sort());
    const record = (id = scope().hash): V7MailRecord => ({ format: 7, id, kind: 'intent', payload: 'AA' });
    const raw = (inbox: string, method: 'GET' | 'POST', token: string, body?: BodyInit, options?: Record<string, string>) =>
      request(`${env.ZTAB_V7_ORIGIN}/v7/inbox/${inbox}`, { method, headers: { Authorization: `Bearer ${token}`,
        'Content-Type': v7MailboxMediaType, ...options }, ...(body === undefined ? {} : { body }) });
    const bytes = Uint8Array.from(v7CanonicalBytes(record()));
    expect((await raw('invalid', 'GET', owner.token)).status).toBe(404);
    expect((await raw('invalid', 'POST', owner.token, bytes)).status).toBe(404);
    expect((await raw('invalid/ack', 'POST', owner.token, bytes)).status).toBe(404);
    expect((await raw('intents', 'GET', reader.token)).status).toBe(401);
    expect((await raw('intents/ack', 'POST', reader.token, bytes)).status).toBe(401);
    expect((await raw('intents/ack', 'POST', agent.token, bytes)).status).toBe(403);
    expect((await raw('intents/ack', 'POST', executor.token, bytes)).status).toBe(400);
    expect((await raw('intents/ack', 'POST', executor.token)).status).toBe(400);
    expect((await raw('intents', 'POST', agent.token)).status).toBe(400);
    expect((await raw('intents', 'POST', agent.token, bytes, { 'Content-Type': 'text/plain' })).status).toBe(400);
    expect((await raw('intents', 'POST', agent.token, bytes, { 'Content-Encoding': 'gzip' })).status).toBe(400);
    expect((await raw('intents', 'POST', agent.token, bytes, { 'Content-Length': '+10' })).status).toBe(400);
    expect((await raw('intents', 'POST', agent.token, bytes, { 'Content-Length': '100000' })).status).toBe(400);
    expect((await raw('intents', 'POST', agent.token, '{invalid')).status).toBe(400);
    expect((await raw('intents', 'POST', agent.token,
      Uint8Array.from(v7CanonicalBytes({ ...record(), kind: 'receipt' })))).status).toBe(403);
    const awaiting: Promise<Response>[] = [];
    const streams = Array.from({ length: v7MailboxLimits.concurrentReads }, () => new TransformStream<Uint8Array, Uint8Array>());
    try {
      for (const stream of streams) {
        const inbound = new Request(`${env.ZTAB_V7_ORIGIN}/v7/inbox/intents`, {
          ...{ duplex: 'half' }, method: 'POST', headers: { Host: new URL(env.ZTAB_V7_ORIGIN).host,
            'Content-Type': v7MailboxMediaType, Authorization: `Bearer ${agent.token}` }, body: stream.readable,
        });
        awaiting.push(Promise.resolve(app.request(inbound)));
      }
      expect((await raw('intents', 'POST', agent.token, bytes)).status).toBe(429);
      expect((await raw('intents/ack', 'POST', executor.token, bytes)).status).toBe(429);
    } finally {
      await Promise.all(streams.map((stream) => stream.writable.getWriter().close()));
      await Promise.all(awaiting);
    }
    const first = record();
    expect(await client(reader.token).send('intents', first)).toMatchObject({ error: { code: 'unauthorized' } });
    expect(await client(owner.token).send('intents', first)).toMatchObject({ error: { code: 'forbidden' } });
    expect(await client(executor.token).ack('intents', first.id, scope().hash)).toMatchObject({ error: { code: 'not_found' } });
    expect(await client(agent.token).send('intents', first)).toMatchObject({ value: { status: 'queued' } });
    const polled = await client(executor.token).poll('intents');
    expect(polled).toMatchObject({ value: { record: first } });
    if (!polled.ok || polled.value.delivery === null) throw new Error('Missing delivery acknowledgement');
    expect(await client(agent.token).poll('intents')).toMatchObject({ error: { code: 'forbidden' } });
    expect(await client(executor.token).ack('intents', first.id, polled.value.delivery)).toMatchObject({ value: { status: 'acked' } });
    for (let i = 1; i < v7MailboxLimits.inboxCount; i++) expect((await client(agent.token).send('intents', record())).ok).toBe(true);
    expect(await client(agent.token).send('intents', record())).toMatchObject({ error: { code: 'queue_full' } });
    expect(await client(agent.token).send('intents', first)).toMatchObject({ value: { status: 'acked' } });
  } finally {
    app.closeMailbox();
  }
});


it('restores terminal deduplication and charged capacity until the original wall-clock deadline', async () => {
  const volume = await mkdtemp(join(tmpdir(), 'ztab-v7-mailbox-'));
  const agent = scope();
  const owner = scope();
  const executor = scope();
  const settings = parseV7RelayEnv({ ...env, ZTAB_V7_DATA: volume, ZTAB_V7_MAIL_AGENT_SHA256: agent.hash,
    ZTAB_V7_MAIL_OWNER_SHA256: owner.hash, ZTAB_V7_MAIL_EXECUTOR_SHA256: executor.hash });
  if (!settings.success) throw new Error('Invalid v7 mailbox configuration');
  const start = 1_800_000_000_000;
  let now = start;
  const connect = async (test: (agent: ReturnType<typeof createV7MailboxClient>, executor: ReturnType<typeof createV7MailboxClient>) => Promise<void>) => {
    const db = await openV7ObjectStore(volume, [env.ZTAB_V7_ORIGIN, env.ZTAB_V7_TENANT, env.ZTAB_V7_SIGNER_SPKI]);
    try {
      const app = buildV7Relay(settings.data, db.store, createV7ObjectAuthority(settings.data), vi.fn(),
        await openV7MailboxPersistence(volume), () => now);
      try {
        const request: typeof fetch = (input, init) => {
          const incoming = new Request(input, init);
          incoming.headers.set('Host', new URL(incoming.url).host);
          return Promise.resolve(app.request(incoming));
        };
        const client = (token: string) => createV7MailboxClient({ origin: env.ZTAB_V7_ORIGIN, token }, request);
        await test(client(agent.token), client(executor.token));
      } finally {
        app.closeMailbox();
      }
    } finally {
      await db.close();
    }
  };
  const record = (): V7MailRecord => ({ format: 7, id: scope().hash, kind: 'intent', payload: randomBytes(96).toString('base64url') });
  const first = record();
  const queued = record();
  const overflow = record();
  let lease = '';
  try {
    await connect(async (sender, receiver) => {
      expect(await sender.send('intents', first)).toMatchObject({ value: { status: 'queued' } });
      const delivery = await receiver.poll('intents');
      if (!delivery.ok || !delivery.value.delivery) throw new Error('Missing mailbox lease');
      lease = delivery.value.delivery;
      expect(await receiver.ack('intents', first.id, lease)).toMatchObject({ value: { status: 'acked' } });
      expect(await sender.send('intents', queued)).toMatchObject({ value: { status: 'queued' } });
      for (let i = 2; i < v7MailboxLimits.inboxCount; i++) expect((await sender.send('intents', record())).ok).toBe(true);
    });
    const persisted = await readFile(join(volume, 'mailbox', 'metadata.json'), 'utf8');
    expect(persisted).not.toContain(first.payload);
    expect(persisted).not.toContain(queued.payload);
    now = start + v7MailboxLimits.ttlMs - 1;
    await connect(async (sender, receiver) => {
      expect(await sender.send('intents', first)).toMatchObject({ value: { status: 'acked' } });
      expect(await receiver.ack('intents', first.id, lease)).toMatchObject({ value: { status: 'acked' } });
      expect(await sender.send('intents', { ...first, payload: 'AA' })).toMatchObject({ error: { code: 'conflict' } });
      expect(await sender.send('intents', overflow)).toMatchObject({ error: { code: 'queue_full' } });
      expect(await receiver.poll('intents')).toMatchObject({ value: { record: null } });
      expect(await sender.send('intents', queued)).toMatchObject({ value: { status: 'queued' } });
      expect(await receiver.poll('intents')).toMatchObject({ value: { record: queued } });
      now++;
      expect(await sender.send('intents', overflow)).toMatchObject({ value: { status: 'queued' } });
      expect(await sender.send('intents', { ...first, payload: 'AA' })).toMatchObject({ value: { status: 'queued' } });
    });
  } finally {
    await rm(volume, { force: true, recursive: true });
  }
}, 30_000);
