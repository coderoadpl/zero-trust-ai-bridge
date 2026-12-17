import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { PGlite } from '@electric-sql/pglite';
import { Hono } from 'hono';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { openV7DataKey, sealV7DataKey } from '../adapters/crypto/v7-hpke.ts';
import { createFleetRelayPersistence } from '../adapters/v7-store/fleet-relay.ts';
import { mountFleetRelay } from '../apps/control-plane/src/fleet-relay.ts';
import { createFleetRelayClient } from '../core/client/v7-fleet-relay.ts';
import { fleetRelayLimits, fleetRelayMediaType, fleetRelaySignBytes, fleetRelayTarget, type FleetRelayPin } from '../core/contract/v7-fleet-relay.ts';
import { v7SessionLimits, v7SessionReceipt, v7SessionSealContext, v7SessionSignBytes, type V7SessionBinding,
  type V7SessionHeader, type V7SessionSealed } from '../core/contract/v7-session.ts';
import { v7CanonicalBytes } from '../core/contract/v7-wire.ts';

const start = 1_000_000;
const tenant = randomUUID();
const keyPair = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const opaque = (size = 32) => randomBytes(size).toString('base64url');
const spki = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
const signature = (key: KeyObject, bytes: Uint8Array) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
const wire = (body: unknown) => Uint8Array.from(v7CanonicalBytes(body));
const enroll = (role: FleetRelayPin['role'], scope: string = tenant) => {
  const signer = keyPair();
  const recipient = keyPair();
  const pin: FleetRelayPin = { tenant: scope, role, principal: randomUUID(), inbox: opaque(), signerSpki: spki(signer.publicKey).toString('base64url'),
    recipientKid: sha(spki(recipient.publicKey)), sends: [] };
  return { pin, signer, recipient };
};
type Peer = ReturnType<typeof enroll>;
type Client = ReturnType<typeof createFleetRelayClient>;
type Mail = Parameters<Client['send']>[1];
const permit = (from: Peer, to: Peer, ...kinds: Mail['kind'][]) => from.pin.sends.push({ recipient: to.pin.principal, kinds });
const fixture = () => {
  const a = enroll('agent');
  const b = enroll('agent');
  const e = enroll('executor');
  const owner = enroll('owner');
  permit(a, e, 'intent');
  permit(b, e, 'intent');
  permit(e, a, 'receipt');
  permit(e, b, 'receipt');
  permit(e, owner, 'challenge');
  permit(owner, e, 'review-open', 'decision');
  return { a, b, e, owner };
};
const inbox = (peer: Peer) => peer.pin.inbox;
const receipt = (peer: Peer, options: Partial<Mail> = {}): Mail => ({
  format: 7, id: opaque(), recipient: peer.pin.principal, kind: 'receipt', ciphertext: opaque(), ...options,
});
const failure = (code: string) => {
  const error: unknown = expect.objectContaining({ code });
  return { ok: false, error };
};
const pause = () => {
  let resume = () => {};
  const promise = new Promise<void>((resolve) => { resume = resolve; });
  return { promise, resume };
};
const value = <T>(result: { ok: true; value: T } | { ok: false }) => {
  if (!result.ok) throw new Error(JSON.stringify(result));
  return result.value;
};
const delivered = async (client: Client, peer: Peer) => {
  const polled = value(await client.poll(inbox(peer)));
  if (polled.status !== 'record') throw new Error('Expected addressed delivery');
  return { polled, ack: { format: 7 as const, id: polled.record.id, sender: polled.sender, lease: polled.lease } };
};
const mark = (p: Peer): V7SessionBinding['peers'][0] => [p.pin.principal, sha(spki(p.signer.publicKey)), p.pin.recipientKid];
const binding = (instance: string, a: Peer, e: Peer, expiresAt = start + v7SessionLimits.ttlMs): V7SessionBinding => ({
  tenant: a.pin.tenant, session: randomUUID(), relayInstance: instance, grant: opaque(), epoch: 1, expiresAt, peers: [mark(a), mark(e)],
});
const header = (admission: V7SessionBinding, direction: V7SessionHeader['direction'], sequence = 1): V7SessionHeader =>
  ({ binding: admission, direction, sequence, command: randomUUID(), subscription: null });
const signedFrame = (body: V7SessionSealed, peer: Peer) => ({ ...body, signature: signature(peer.signer.privateKey, v7SessionSignBytes(body)) });
const opaqueFrame = (admission: V7SessionBinding, peer: Peer, sequence: number, size = 17) => signedFrame({
  format: 7, header: header(admission, 'agent', sequence), nonce: opaque(12), enc: opaque(65), wrappedKey: opaque(48), ciphertext: opaque(size),
}, peer);
const sealFrame = async (hdr: V7SessionHeader, sender: Peer, receiver: Peer, payload: string) => {
  const { aad, info } = v7SessionSealContext(hdr);
  const nonce = randomBytes(12);
  const key = randomBytes(32);
  const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(wire(payload)), cipher.final(), cipher.getAuthTag()]);
  const envelope = await sealV7DataKey(receiver.recipient.publicKey, info, aad, key);
  key.fill(0);
  return signedFrame({ format: 7, header: hdr, ...envelope, nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url') }, sender);
};
const openFrame = async (frame: V7SessionSealed, peer: Peer) => {
  const { aad, info } = v7SessionSealContext(frame.header);
  const key = await openV7DataKey({ key: peer.recipient.privateKey, publicKey: peer.recipient.publicKey }, info, aad, frame);
  if (!key) throw new Error('Cannot open frame for fixture recipient');
  const ciphertext = Buffer.from(frame.ciphertext, 'base64url');
  const cipher = createDecipheriv('aes-256-gcm', key, Buffer.from(frame.nonce, 'base64url')).setAAD(aad).setAuthTag(ciphertext.subarray(-16));
  return Buffer.concat([cipher.update(ciphertext.subarray(0, -16)), cipher.final()]);
};
const pollFrame = async (client: Client, id: string) => {
  const result = value(await client.pollFrame(id));
  if (result.status !== 'frame') throw new Error('Expected sealed frame');
  return result;
};
const rawProof = (instance: string, peer: Peer, method: 'GET' | 'POST', target: string, body = new Uint8Array(),
  fields: Partial<Parameters<typeof fleetRelaySignBytes>[3]> = {}) => {
  const proof = { tenant: peer.pin.tenant, principal: peer.pin.principal, digest: sha(body), nonce: opaque(), expiresAt: start + fleetRelayLimits.proofMs, ...fields };
  return new Headers({
    'X-ZTAB-Tenant': proof.tenant, 'X-ZTAB-Principal': proof.principal, 'X-ZTAB-Digest': proof.digest, 'X-ZTAB-Nonce': proof.nonce,
    'X-ZTAB-Expires': String(proof.expiresAt), 'X-ZTAB-Signature': signature(peer.signer.privateKey, fleetRelaySignBytes(instance, method, target, proof)),
    'Content-Type': fleetRelayMediaType,
  });
};
const local = async (db: PGlite, peers: Peer[], clock = () => start, persistence?: Awaited<ReturnType<typeof createFleetRelayPersistence>>) => {
  const app = new Hono();
  const onFailure = vi.fn();
  const relay = mountFleetRelay(app, peers.map(({ pin }) => pin), persistence ?? await createFleetRelayPersistence(db), { clock, onFailure });
  const request = (target: string, init: RequestInit) => Promise.resolve(app.request(target, init));
  const client = (peer: Peer, transport = request) => createFleetRelayClient({ instance: relay.instance, tenant: peer.pin.tenant, principal: peer.pin.principal },
    { request: transport, nonce: opaque, digest: sha, clock, sign: (bytes) => signature(peer.signer.privateKey, bytes) });
  return { app, relay, onFailure, request, client };
};
const withRelay = async (run: (env: Awaited<ReturnType<typeof local>>, peers: ReturnType<typeof fixture>, database: PGlite) => Promise<void>,
  clock?: () => number) => {
  const db = await PGlite.create();
  try {
    const peers = fixture();
    const env = await local(db, Object.values(peers), clock);
    try { await run(env, peers, db); } finally { await env.relay.close(); }
  } finally { await db.close(); }
};
const assertError = async (response: Promise<Response>, status: number, error: string) => {
  const result = await response;
  expect(result.status).toBe(status);
  expect(await result.json()).toEqual({ format: 7, error });
};
const blockedBody = (body: Uint8Array) => {
  const stream = new TransformStream<Uint8Array, Uint8Array>();
  const writer = stream.writable.getWriter();
  return { body: stream.readable, duplex: 'half' as const, method: 'POST', release: async () => { await writer.write(body); await writer.close(); } };
};

afterEach(() => { vi.useRealTimers(); });

describe('local fleet relay', () => {
  it('exchanges receipts and encrypted frame traffic concurrently for two independent enrolled devices', async () => {
    await withRelay(async ({ relay, client, app }, { a, b, e, owner }) => {
      const aClient = client(a);
      const bClient = client(b);
      const eClient = client(e);
      const x = binding(relay.instance, a, e);
      const y = binding(relay.instance, b, e);
      expect(relay.admitSession(x)).toBe(true);
      expect(relay.admitSession(y)).toBe(true);
      const id = opaque();
      const r1 = receipt(a, { id });
      const r2 = receipt(b, { id });
      const intent = receipt(e, { id, kind: 'intent' });
      const [firstIntent, secondIntent] = await Promise.all([aClient.send(inbox(e), intent), bClient.send(inbox(e), intent)]);
      expect([value(firstIntent).status, value(secondIntent).status]).toEqual(['queued', 'queued']);
      const inboxHead = await delivered(eClient, e);
      value(await eClient.ack(inbox(e), inboxHead.ack));
      const inboxTail = await delivered(eClient, e);
      expect(new Set([inboxHead.ack.sender, inboxTail.ack.sender])).toEqual(new Set([a.pin.principal, b.pin.principal]));
      expect(await eClient.ack(inbox(e), { ...inboxTail.ack, lease: inboxHead.ack.lease })).toEqual(failure('not_found'));
      value(await eClient.ack(inbox(e), inboxTail.ack));
      const [xCommand, yCommand, xReply, yReply] = await Promise.all([
        sealFrame(header(x, 'agent'), a, e, 'device one'), sealFrame(header(y, 'agent'), b, e, 'device two'),
        sealFrame(header(x, 'executor'), e, a, 'receipt one'), sealFrame(header(y, 'executor'), e, b, 'receipt two'),
      ]);
      const sent = await Promise.all([eClient.send(inbox(a), r1), eClient.send(inbox(b), r2), aClient.sendFrame(x.session, xCommand),
        bClient.sendFrame(y.session, yCommand), eClient.sendFrame(x.session, xReply), eClient.sendFrame(y.session, yReply)]);
      expect(sent.map((result) => result.ok && result.value.status)).toEqual(Array.from({ length: 6 }, () => 'queued'));
      expect(await aClient.poll(inbox(b))).toEqual(failure('forbidden'));
      expect(await eClient.send(inbox(b), r1)).toEqual(failure('forbidden'));
      expect(await bClient.send(inbox(a), r1)).toEqual(failure('forbidden'));
      const [deliveryA, deliveryB, outboundA, outboundB, inboundA, inboundB] = await Promise.all([
        delivered(aClient, a), delivered(bClient, b), pollFrame(eClient, x.session), pollFrame(eClient, y.session),
        pollFrame(aClient, x.session), pollFrame(bClient, y.session),
      ]);
      expect(await aClient.poll(inbox(a))).toEqual({ ok: true, value: deliveryA.polled });
      expect(deliveryA.polled.record).toEqual(r1);
      expect(deliveryB.polled.record).toEqual(r2);
      expect(await bClient.ack(inbox(a), deliveryA.ack)).toEqual(failure('forbidden'));
      expect(await bClient.ack(inbox(b), deliveryA.ack)).toEqual(failure('not_found'));
      expect(await aClient.ack(inbox(a), { ...deliveryA.ack, sender: b.pin.principal })).toEqual(failure('not_found'));
      expect(await aClient.ack(inbox(a), deliveryA.ack)).toMatchObject({ ok: true, value: { status: 'acked' } });
      expect(await bClient.ack(inbox(b), deliveryB.ack)).toMatchObject({ ok: true, value: { status: 'acked' } });
      expect(await bClient.pollFrame(x.session)).toEqual(failure('forbidden'));
      expect(await client(owner).pollFrame(x.session)).toEqual(failure('forbidden'));
      expect(await bClient.ackFrame(y.session, v7SessionReceipt(inboundA))).toEqual(failure('forbidden'));
      expect(await eClient.sendFrame(y.session, xReply)).toEqual(failure('forbidden'));
      expect(await eClient.sendFrame(x.session, xCommand)).toEqual(failure('forbidden'));
      expect(await aClient.sendFrame(x.session, { ...xCommand, signature: yCommand.signature })).toEqual(failure('forbidden'));
      expect(await openFrame(outboundA.frame, e)).toEqual(Buffer.from(wire('device one')));
      expect(await openFrame(outboundB.frame, e)).toEqual(Buffer.from(wire('device two')));
      expect(await openFrame(inboundA.frame, a)).toEqual(Buffer.from(wire('receipt one')));
      expect(await openFrame(inboundB.frame, b)).toEqual(Buffer.from(wire('receipt two')));
      await expect(openFrame(inboundA.frame, b)).rejects.toThrow('Cannot open');
      expect(await aClient.ackFrame(x.session, v7SessionReceipt(inboundA))).toMatchObject({ ok: true, value: { status: 'acked' } });
      expect((await app.request('/v7/inbox/receipts')).status).toBe(404);
      expect(app.routes).toHaveLength(6);
    });
  });

  it('checks exact transport proof and canonical wire before admitting any mutation', async () => {
    let time = start;
    await withRelay(async ({ relay, client, app, request }, { a, b, e }) => {
      const path = fleetRelayTarget('inbox', inbox(a));
      const other = fleetRelayTarget('inbox', inbox(b));
      const record = wire(receipt(a));
      const signed = rawProof(relay.instance, e, 'POST', path, record);
      const denied = (target: string, headers: HeadersInit, body = record) =>
        assertError(request(target, { method: 'POST', headers, body }), 401, 'unauthorized');
      await denied(path, { Authorization: `Bearer ${opaque()}` });
      await denied(path, rawProof(opaque(), e, 'POST', path, record));
      await denied(path, rawProof(relay.instance, e, 'POST', path, record, { principal: a.pin.principal }));
      await denied(path, rawProof(relay.instance, e, 'POST', path, record, { tenant: randomUUID() }));
      await denied(path, rawProof(relay.instance, e, 'POST', path, record, { expiresAt: start }));
      await denied(path, rawProof(relay.instance, e, 'POST', path, record, { expiresAt: start + fleetRelayLimits.proofMs + 1 }));
      await denied(other, signed);
      await assertError(request(`${path}?`, { method: 'POST', headers: signed, body: record }), 404, 'not_found');
      await assertError(request('/v7/fleet/inboxes/short', { method: 'POST', headers: signed, body: record }), 404, 'not_found');
      expect((await request(path, { method: 'HEAD', headers: rawProof(relay.instance, a, 'GET', path) })).status).toBe(404);
      await assertError(request(path, { method: 'GET', headers: signed }), 401, 'unauthorized');
      const changed = rawProof(relay.instance, e, 'POST', path, record);
      await assertError(request(path, { method: 'POST', headers: changed, body: wire(receipt(a)) }), 400, 'validation');
      const badWire = new TextEncoder().encode(' {"invalid":true}');
      await assertError(request(path, { method: 'POST', headers: rawProof(relay.instance, e, 'POST', path, badWire), body: badWire }), 400, 'validation');
      for (const [name, content] of [['content-type', 'text/plain'], ['content-encoding', 'gzip'], ['content-length', '01'],
        ['content-length', String(v7SessionLimits.wireBytes + 1)], ['content-length', '1']]) {
        const headers = rawProof(relay.instance, e, 'POST', path, record);
        headers.set(name ?? '', content ?? '');
        await assertError(request(path, { method: 'POST', headers, body: record }), 400, 'validation');
      }
      for (const [name, content] of [['content-length', '1'], ['transfer-encoding', 'chunked']]) {
        const headers = rawProof(relay.instance, a, 'GET', path);
        headers.set(name ?? '', content ?? '');
        await assertError(request(path, { method: 'GET', headers }), 400, 'validation');
      }
      const explicit = rawProof(relay.instance, a, 'GET', path);
      explicit.set('Content-Length', '0');
      expect((await app.request(path, { headers: explicit })).status).toBe(200);
      await assertError(request(path, { method: 'GET', headers: rawProof(relay.instance, a, 'GET', path, record) }), 400, 'validation');
      expect((await request(path, { method: 'POST', headers: signed, body: record })).status).toBe(200);
      await denied(path, signed);
      time--;
      await denied(path, rawProof(relay.instance, e, 'POST', path, record));
      time += fleetRelayLimits.proofMs + 2;
      const rx = client(a);
      for (let i = 0; i < fleetRelayLimits.nonces; i++) expect(value(await rx.poll(inbox(a))).status).toBe('record');
      expect(await rx.poll(inbox(a))).toEqual(failure('queue_full'));
      time += fleetRelayLimits.proofMs;
      expect(await rx.poll(inbox(a))).toMatchObject({ ok: true, value: { status: 'record' } });
    }, () => time);
  });

  it('rechecks after body streaming and closes only sessions using a revoked enrollment', async () => {
    let time = start;
    await withRelay(async ({ relay, client, request }, { a, b, e }) => {
      const aClient = client(a);
      const bClient = client(b);
      const eClient = client(e);
      const x = binding(relay.instance, a, e);
      const y = binding(relay.instance, b, e);
      expect(relay.admitSession(x)).toBe(true);
      expect(relay.admitSession(y)).toBe(true);
      value(await aClient.sendFrame(x.session, opaqueFrame(x, a, 1)));
      value(await eClient.send(inbox(a), receipt(a)));
      value(await eClient.send(inbox(b), receipt(b)));
      const target = fleetRelayTarget('inbox', inbox(e));
      const body = wire(receipt(e, { kind: 'intent' }));
      const stream = blockedBody(body);
      const inFlight = request(target, { ...stream, headers: rawProof(relay.instance, a, 'POST', target, body) });
      expect(await relay.revoke(a.pin)).toEqual({ ok: true, value: undefined });
      await stream.release();
      await assertError(inFlight, 401, 'unauthorized');
      expect(await relay.revoke(a.pin)).toEqual(failure('not_found'));
      expect(await aClient.poll(inbox(a))).toEqual(failure('unauthorized'));
      expect(await eClient.poll(inbox(e))).toMatchObject({ ok: true, value: { status: 'empty' } });
      expect(await eClient.pollFrame(x.session)).toMatchObject({ ok: true, value: { status: 'resubscribe_required' } });
      expect(await bClient.sendFrame(y.session, opaqueFrame(y, b, 1))).toMatchObject({ ok: true, value: { status: 'queued' } });
      expect(await bClient.poll(inbox(b))).toMatchObject({ ok: true, value: { status: 'record' } });
      const rollback = blockedBody(body);
      const clockChanged = request(target, { ...rollback, headers: rawProof(relay.instance, b, 'POST', target, body) });
      time--;
      await rollback.release();
      await assertError(clockChanged, 401, 'unauthorized');
      time++;
      const expires = blockedBody(body);
      const stale = request(target, { ...expires, headers: rawProof(relay.instance, b, 'POST', target, body) });
      time += fleetRelayLimits.proofMs;
      await expires.release();
      await assertError(stale, 401, 'unauthorized');
    }, () => time);
  });

  it('keeps only versioned dedup metadata on disk and does not reopen a durable ACK', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ztab-fleet-relay-'));
    const { a, b, e } = fixture();
    let lease: Awaited<ReturnType<typeof delivered>>['ack'] | undefined;
    let previousProof: Headers | undefined;
    let time = start;
    const acked = receipt(a);
    const pending = receipt(a);
    const path = fleetRelayTarget('inbox', inbox(a));
    try {
      for (const fresh of [true, false]) {
        const db = await PGlite.create(dir);
        try {
          const { relay, client, request } = await local(db, [a, b, e], () => time);
          try {
            const tx = client(e);
            const rx = client(a);
            if (fresh) {
              value(await tx.send(inbox(a), acked));
              value(await tx.send(inbox(a), pending));
              lease = (await delivered(rx, a)).ack;
              value(await rx.ack(inbox(a), lease));
              previousProof = rawProof(relay.instance, a, 'GET', path);
              time--;
              value(await relay.revoke(b.pin));
              time++;
              const dump = await db.query('SELECT snapshot FROM public.fleet_relay_state');
              expect(JSON.stringify(dump.rows)).not.toContain(pending.ciphertext);
              expect(JSON.stringify(dump.rows)).not.toContain(acked.ciphertext);
            } else {
              if (!lease || !previousProof) throw new Error('Missing fixture proof or lease');
              await assertError(request(path, { headers: previousProof }), 401, 'unauthorized');
              expect(await client(b).poll(inbox(b))).toEqual(failure('unauthorized'));
              expect(await rx.poll(inbox(a))).toMatchObject({ ok: true, value: { status: 'empty' } });
              expect(await tx.send(inbox(a), { ...pending, ciphertext: opaque() })).toEqual(failure('conflict'));
              expect(await tx.send(inbox(a), acked)).toMatchObject({ ok: true, value: { status: 'acked' } });
              expect(await rx.ack(inbox(a), lease)).toMatchObject({ ok: true, value: { status: 'acked' } });
              expect(await tx.send(inbox(a), pending)).toMatchObject({ ok: true, value: { status: 'queued' } });
              expect((await delivered(rx, a)).polled.record).toEqual(pending);
            }
          } finally { await relay.close(); }
        } finally { await db.close(); }
      }
    } finally { await rm(dir, { recursive: true, force: true }); }
  });

  it('counts acknowledged tombstones against the inbox and instance limits until idle expiry', async () => {
    const db = await PGlite.create();
    let time = start;
    try {
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
      const { e } = fixture();
      const recipients = Array.from({ length: 5 }, () => enroll('agent'));
      for (const recipient of recipients) permit(e, recipient, 'receipt');
      const { relay, client, onFailure } = await local(db, [e, ...recipients], () => time);
      try {
        const sender = client(e);
        for (const [index, recipient] of recipients.entries()) {
          const box = inbox(recipient);
          const rx = client(recipient);
          const count = index < 3 ? fleetRelayLimits.inboxCount : index === 3 ? fleetRelayLimits.inboxCount - 1 : 0;
          for (let cursor = 0; cursor < count; cursor++) {
            value(await sender.send(box, receipt(recipient)));
            value(await rx.ack(box, (await delivered(rx, recipient)).ack));
          }
        }
        const [full, , , partlyFull, empty] = recipients;
        if (!full || !partlyFull || !empty) throw new Error('Missing fixture recipients');
        expect(await sender.send(inbox(full), receipt(full))).toEqual(failure('queue_full'));
        const refused = receipt(partlyFull);
        const other = receipt(empty);
        const simultaneous = await Promise.all([sender.send(inbox(partlyFull), refused), sender.send(inbox(empty), other)]);
        expect(simultaneous.filter((result) => result.ok)).toHaveLength(1);
        expect(simultaneous.filter((result) => !result.ok)).toEqual([failure('queue_full')]);
        expect((await createFleetRelayPersistence(db)).snapshot.entries).toHaveLength(fleetRelayLimits.instanceCount);
        time--;
        await vi.advanceTimersByTimeAsync(fleetRelayLimits.cleanupMs);
        expect(onFailure).toHaveBeenCalledTimes(1);
        time += fleetRelayLimits.ttlMs + 2;
        await vi.advanceTimersByTimeAsync(fleetRelayLimits.cleanupMs);
        expect((await createFleetRelayPersistence(db)).snapshot.entries).toEqual([]);
        expect(onFailure).toHaveBeenCalledTimes(1);
        expect(await sender.send(inbox(partlyFull), { ...refused, ciphertext: opaque() })).toMatchObject({ ok: true, value: { status: 'queued' } });
      } finally { await relay.close(); }
    } finally { await db.close(); }
  }, 30_000);

  it('applies both byte ceilings before reserving metadata or delivery', async () => {
    const db = await PGlite.create();
    try {
      const { e } = fixture();
      const recipients = Array.from({ length: 6 }, () => enroll('agent'));
      for (const recipient of recipients) permit(e, recipient, 'receipt');
      const { relay, client } = await local(db, [e, ...recipients]);
      try {
        const tx = client(e);
        const ciphertext = opaque(fleetRelayLimits.recordBytes);
        const first = recipients[0];
        if (!first) throw new Error('Missing fixture recipient');
        for (let i = 0; i < 4; i++) value(await tx.send(inbox(first), receipt(first, { ciphertext })));
        const tooLarge = receipt(first, { ciphertext });
        expect(await tx.send(inbox(first), tooLarge)).toEqual(failure('queue_full'));
        expect(await tx.send(inbox(first), { ...tooLarge, ciphertext: opaque() })).toMatchObject({ ok: true, value: { status: 'queued' } });
        const rest = recipients.slice(1).flatMap((peer) => Array.from({ length: 4 }, () => ({ box: inbox(peer), record: receipt(peer, { ciphertext }) })));
        for (const entry of rest.slice(0, 15)) value(await tx.send(entry.box, entry.record));
        const extra = rest[15];
        if (!extra) throw new Error('Missing oversized fixture submission');
        expect(await tx.send(extra.box, extra.record)).toEqual(failure('queue_full'));
        expect((await createFleetRelayPersistence(db)).snapshot.entries).toHaveLength(20);
        expect(await tx.send(extra.box, { ...extra.record, ciphertext: opaque() })).toMatchObject({ ok: true, value: { status: 'queued' } });
      } finally { await relay.close(); }
    } finally { await db.close(); }
  });

  it('requires explicit per-peer permissions and refuses a different tenant or session peer', async () => {
    const db = await PGlite.create();
    try {
      const { a, e, owner } = fixture();
      const outsider = enroll('agent', randomUUID());
      const unlisted = enroll('agent');
      const { relay, client } = await local(db, [a, e, owner, outsider, unlisted]);
      try {
        const tx = client(e);
        expect(await tx.send(inbox(unlisted), receipt(unlisted))).toEqual(failure('forbidden'));
        expect(await tx.send(inbox(outsider), receipt(outsider))).toEqual(failure('forbidden'));
        expect(await client(outsider).poll(inbox(a))).toEqual(failure('forbidden'));
        expect(await client(a).send(inbox(e), receipt(e, { kind: 'intent' }))).toMatchObject({ ok: true });
        expect(await client(owner).send(inbox(e), receipt(e, { kind: 'decision' }))).toMatchObject({ ok: true });
        expect(await tx.send(inbox(owner), receipt(owner, { kind: 'challenge' }))).toMatchObject({ ok: true });
        const x = binding(relay.instance, a, e);
        expect(relay.admitSession(null)).toBe(false);
        expect(relay.admitSession({ ...x, relayInstance: opaque() })).toBe(false);
        expect(relay.admitSession({ ...x, peers: [mark(outsider), mark(e)] })).toBe(false);
        expect(relay.admitSession({ ...x, peers: [mark(a), mark(owner)] })).toBe(false);
        expect(relay.admitSession({ ...x, peers: [[a.pin.principal, sha(spki(a.signer.publicKey)), opaque()], mark(e)] })).toBe(false);
        expect(relay.admitSession({ ...x, peers: [[a.pin.principal, opaque(), a.pin.recipientKid], mark(e)] })).toBe(false);
        expect(relay.admitSession(x)).toBe(true);
        expect(relay.admitSession(x)).toBe(false);
        expect(await client(outsider).pollFrame(x.session)).toEqual(failure('forbidden'));
      } finally { await relay.close(); }
    } finally { await db.close(); }
  });

  it('ends a session on sequence gaps, count or byte overflow, without affecting its other peer session', async () => {
    let time = start;
    await withRelay(async ({ relay, client }, { a, b, e }) => {
      const tx = client(a);
      const gap = binding(relay.instance, a, e, start + 1_000);
      const frames = binding(relay.instance, a, e);
      const bytes = binding(relay.instance, a, e);
      const other = binding(relay.instance, b, e);
      for (const session of [gap, frames, bytes, other]) expect(relay.admitSession(session)).toBe(true);
      expect(value(await tx.sendFrame(gap.session, opaqueFrame(gap, a, 2))).status).toBe('resubscribe_required');
      for (let i = 1; i <= v7SessionLimits.frames; i++) expect(value(await tx.sendFrame(frames.session, opaqueFrame(frames, a, i))).status).toBe('queued');
      expect(value(await tx.sendFrame(frames.session, opaqueFrame(frames, a, v7SessionLimits.frames + 1))).status).toBe('resubscribe_required');
      expect(value(await tx.sendFrame(bytes.session, opaqueFrame(bytes, a, 1, 25 * 1024))).status).toBe('queued');
      expect(value(await tx.sendFrame(bytes.session, opaqueFrame(bytes, a, 2, 25 * 1024))).status).toBe('resubscribe_required');
      time += 1_000;
      expect(await tx.pollFrame(gap.session)).toEqual(failure('forbidden'));
      expect(await client(b).sendFrame(other.session, opaqueFrame(other, b, 1))).toMatchObject({ ok: true, value: { status: 'queued' } });
    }, () => time);
  });

  it('bounds admitted in-flight bodies, and expires a queued write before its durable transition', async () => {
    const db = await PGlite.create();
    let time = start;
    try {
      const { e, a } = fixture();
      const store = await createFleetRelayPersistence(db);
      const gate = pause();
      const started = pause();
      const { relay, client, request } = await local(db, [a, e], () => time, {
        snapshot: store.snapshot, save: async (old, next) => { started.resume(); await gate.promise; await store.save(old, next); },
      });
      try {
        const path = fleetRelayTarget('inbox', inbox(a));
        const body = wire(receipt(a));
        const held = client(e).send(inbox(a), receipt(a));
        await started.promise;
        const streamed = Array.from({ length: fleetRelayLimits.active - 1 }, () => blockedBody(body));
        const pending = streamed.map((stream) => request(path, { ...stream, headers: rawProof(relay.instance, e, 'POST', path, body) }));
        await assertError(request(path, { method: 'POST', headers: rawProof(relay.instance, e, 'POST', path, body), body }), 429, 'queue_full');
        await Promise.all(streamed.map((stream) => stream.release()));
        time += fleetRelayLimits.proofMs;
        gate.resume();
        await Promise.all(pending.map((response) => assertError(response, 401, 'unauthorized')));
        expect(await held).toEqual(failure('unauthorized'));
        expect((await createFleetRelayPersistence(db)).snapshot.entries).toHaveLength(1);
      } finally { gate.resume(); await relay.close(); }
    } finally { await db.close(); }
  });

  it('validates pins and persisted metadata and fails closed on a concurrent snapshot change', async () => {
    const db = await PGlite.create();
    try {
      const { a, e } = fixture();
      const first = await createFleetRelayPersistence(db);
      const options = { clock: () => start, onFailure: vi.fn() };
      expect(() => mountFleetRelay(new Hono(), [], first, options)).toThrow();
      for (const change of [{ ...a.pin }, { ...e.pin, inbox: a.pin.inbox }, { ...e.pin, signerSpki: a.pin.signerSpki },
        { ...e.pin, recipientKid: a.pin.recipientKid }, { ...e.pin, recipientKid: sha(spki(a.signer.publicKey)) },
        { ...e.pin, signerSpki: opaque(91) }, { ...e.pin, sends: [...e.pin.sends, ...e.pin.sends] }]) {
        expect(() => mountFleetRelay(new Hono(), [a.pin, change], first, options)).toThrow();
      }
      const wrongCurve = spki(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey);
      const padded = Buffer.concat([wrongCurve, Buffer.alloc(91 - wrongCurve.length)]).toString('base64url');
      expect(() => mountFleetRelay(new Hono(), [{ ...a.pin, signerSpki: padded }], first, options)).toThrow('Invalid fleet relay signer');
      const { relay, client, onFailure } = await local(db, [a, e], () => start, first);
      try {
        const later = { ...first.snapshot, at: start };
        await first.save(first.snapshot, later);
        expect(await client(e).send(inbox(a), receipt(a))).toEqual(failure('internal'));
        expect(await client(a).poll(inbox(a))).toEqual(failure('unauthorized'));
        expect(relay.admitSession(binding(relay.instance, a, e))).toBe(false);
        expect(onFailure).toHaveBeenCalledTimes(1);
      } finally { await relay.close(); }
      await db.query(`UPDATE public.fleet_relay_state SET snapshot = '{"at":0,"entries":[],"revoked":[],"version":2}'`);
      await expect(createFleetRelayPersistence(db)).rejects.toThrow('Invalid fleet relay metadata');
      await db.query('DELETE FROM public.fleet_relay_state');
      await expect(createFleetRelayPersistence(db)).rejects.toThrow();
    } finally { await db.close(); }
  });

  it('checks outgoing inputs and all injected-transport response shapes', async () => {
    await withRelay(async ({ client }, { a }) => {
      const noCall = vi.fn(() => Promise.reject(new Error('Do not call transport')));
      expect(await client(a, noCall).poll('invalid')).toEqual(failure('validation'));
      expect(await client(a, noCall).send(inbox(a), { ...receipt(a), ciphertext: '' })).toEqual(failure('validation'));
      expect(noCall).not.toHaveBeenCalled();
      expect(await client(a, noCall).poll(inbox(a))).toEqual(failure('internal'));
      const response = (body: Uint8Array<ArrayBuffer> | null, status: number) => () => Promise.resolve(new Response(body, { status, headers: { 'Content-Type': fleetRelayMediaType } }));
      expect(await client(a, () => Promise.resolve(new Response('wrong media type'))).poll(inbox(a))).toEqual(failure('internal'));
      expect(await client(a, response(null, 200)).poll(inbox(a))).toEqual(failure('internal'));
      expect(await client(a, response(wire({ format: 7, error: 'queue_full' }), 403)).poll(inbox(a))).toEqual(failure('internal'));
      expect(await client(a, response(wire({ not: 'error' }), 403)).poll(inbox(a))).toEqual(failure('internal'));
      expect(await client(a, response(wire({ format: 7, status: 'empty', extra: true }), 200)).poll(inbox(a))).toEqual(failure('validation'));
    });
  });
});
