import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7NewKey, v7PrivateKey, v7Sign, v7Verify } from '#adapters/crypto/v7-credentials.ts';
import { openV7MailboxPersistence, v7MailboxDirectory } from '#adapters/v7-store/mailbox.ts';
import { createV7MailboxClient } from '#core/client/v7-mailbox.ts';
import { EXIT_CODE_BY_ERROR_CODE as exit } from '#core/contract/http-status.ts';
import { v7JobIntentSchema, v7OpaqueApprovalSchema } from '#core/contract/v7-approval.ts';
import { v7ReceiptDispatchSchema } from '#core/contract/v7-mailbox.ts';
import { v7CompiledHaRead, v7CompiledStatusRead } from '#core/contract/v7-scoped-read.ts';
import { v7SeatFile, v7SeatSchema } from '#core/contract/v7-seat.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';

import { buildV7Relay } from '../apps/control-plane/src/app.ts';
import { parseV7RelayEnv } from '../apps/control-plane/src/config.ts';
import { v7DeviceTool } from '../scripts/v7-fixture.ts';
import { createV7FixtureAuthority, provisionV7FixturePeer, startV7FixtureProvider } from '../scripts/v7-fixture-provider.ts';
import { absent, authorityAt, liveOutcome, mail, noReceipt, noRequest, required, save, seatRecord, successful, trial, unwrap,
  withProvider, type Handler } from './v7-effects-harness.ts';

const profile = 'ha.rest.status.v1';
const host = 'ha-z8m.test';
const pin = 'ha-fixture-peer.json';
const timeout = 25_000;
const status: Handler = (_request, response) => { response.end(); };
type Trial = Parameters<Parameters<typeof trial>[0]>[0];
const ha = (run: (fixture: Trial) => Promise<void>) => trial(run, profile);
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');

const assertNoDisclosure = async (f: Trial, marker: string, ...output: string[]) => {
  absent(output.join('\n'), marker, f.sentinel, 'x-ignored', 'location');
  for (const file of [f.receipt, join(f.executor, v7SeatFile), join(f.agent, v7SeatFile)]) {
    absent(await readFile(file, 'utf8'), marker, f.sentinel);
  }
};

const relayReceipt = async (f: Trial, marker: string) => {
  const tokens = { agent: randomBytes(32), owner: randomBytes(32), executor: randomBytes(32) };
  const origin = 'https://ha-read-mailbox.invalid';
  const env = parseV7RelayEnv({ ...f.configuration, ZTAB_V7_ORIGIN: origin, ZTAB_V7_DATA: f.directory,
    ZTAB_V7_MAIL_AGENT_SHA256: sha256(tokens.agent), ZTAB_V7_MAIL_OWNER_SHA256: sha256(tokens.owner),
    ZTAB_V7_MAIL_EXECUTOR_SHA256: sha256(tokens.executor) });
  if (!env.success) throw new Error('Invalid synthetic mailbox env');
  const persistence = await openV7MailboxPersistence(f.directory);
  const relay = buildV7Relay(env.data, { put: () => Promise.resolve(false), get: () => Promise.resolve(undefined) },
    { accepts: () => false }, () => undefined, persistence, f.clock);
  const request: typeof fetch = async (input, init) => {
    const inbound = new Request(input, init);
    inbound.headers.set('Host', new URL(inbound.url).host);
    absent(await inbound.clone().text(), marker, f.sentinel);
    const response = await relay.request(inbound);
    absent(await response.clone().text(), marker, f.sentinel);
    return response;
  };
  try {
    const sender = createV7MailboxClient({ origin, token: tokens.executor.toString('base64url') }, request);
    const reader = createV7MailboxClient({ origin, token: tokens.agent.toString('base64url') }, request);
    const record = await mail(f.receipt);
    const { state } = (await seatRecord(f.executor)).body;
    if (state.phase !== 'executor') throw new Error('Missing executor seat');
    const entry = required(state.outbox.find(({ receipt }) => receipt.id === record.id));
    expect(unwrap(await sender.send('receipts', v7ReceiptDispatchSchema.parse({ format: 7, receipt: record, deadline: entry.deadline }))).status).toBe('queued');
    expect(unwrap(await reader.poll('receipts')).record).toEqual(record);
    const snapshot = await readFile(join(f.directory, v7MailboxDirectory, 'metadata.json'), 'utf8');
    expect(snapshot.includes(record.id)).toBe(true);
    absent(snapshot, marker, f.sentinel);
  } finally { relay.closeMailbox(); }
};

const rejectReview = async (f: Trial) => {
  const intent = await f.submit();
  await successful(f.device('receive-intent', f.executor, f.intent));
  const review = join(f.directory, 'unprepared-review.json');
  await successful(f.ownerCommand('review-open', f.owner, intent.id, review));
  expect(await f.device('receive-review', f.executor, review, f.challenge)).toMatchObject({ code: exit.approval_invalid, stdout: '' });
  await noReceipt(f);
};

describe('v7 pinned synthetic Home Assistant status', () => {
  it('sends one bodyless authenticated GET after reading back the signed reservation, and retains only the status', () => ha(async (f) => {
    const marker = randomBytes(24).toString('hex');
    const bytes = Buffer.from(marker.padEnd(1024, '!'));
    const observed: { bytes: number; signed: boolean; phase: string | undefined; effectDigest: string | undefined;
      decisionId: string | undefined; accept: string | undefined }[] = [];
    const otherLeaf = await (await authorityAt(f, 'alternate-ca')).leaf('other');
    const other = await startV7FixtureProvider(otherLeaf, status);
    const respond: Handler = (request, response) => {
      const { format, body, signature, kind } = v7SeatSchema.parse(JSON.parse(readFileSync(join(f.executor, v7SeatFile), 'utf8')));
      if (body.state.phase !== 'executor') throw new Error('Missing executor seat');
      const entry = { bytes: 0, phase: body.state.journal?.decision?.phase, effectDigest: body.state.journal?.challenge?.binding.effectDigest,
        decisionId: body.state.journal?.decision?.id, accept: request.headers.accept,
        signed: v7Verify({ format: 7, kind, body: { format, ...body }, signature }, f.tenant, 'executor-signing', f.trust.executor.signing) };
      observed.push(entry);
      request.on('data', (chunk: Buffer) => { entry.bytes += chunk.byteLength; });
      request.on('end', () => { response.writeHead(200, { 'Content-Encoding': 'identity', 'X-Ignored': marker }); response.end(bytes); });
    };
    try {
      await provisionV7FixturePeer(f.executor, other.peer);
      await withProvider(f, respond, async (provider) => {
        const { intent, effect, binding } = await f.approve();
        const digest = v7Digest('compiled-read-profile', v7CompiledHaRead);
        expect(f.grant.body.header.profile).toBe(digest);
        expect(intent.body).toMatchObject({ operation: 'ha.rest.status', operationVersion: 1, mode: 'live', args: {}, profile: digest, projection: 'http-status' });
        expect(effect).toEqual({ operation: 'ha.rest.status', operationVersion: 1, mode: 'live', args: {}, method: 'GET', origin: 'https://ha-z8m.test',
          path: '/api/', fields: 'upstreamStatus,available', projection: 'http-status', dataLeavingDevice: 'bearer-credential-only', irreversible: false,
          peer: { name: host, address: '127.0.0.1', port: provider.peer.port, spki: provider.peer.spki, caSha256: sha256(new X509Certificate(provider.peer.ca).raw) } });
        expect(binding.effectDigest).toBe(v7Digest('canonical-fixture-effect', effect));
        const run = await successful(f.dispatch());
        const accepted = await f.acceptReceipt(liveOutcome);
        const decisionId = (await mail(f.decision)).id;
        expect(accepted.opened.profile).toBe(digest);
        expect(accepted.opened.intentDigest).toBe(binding.intentDigest);
        expect(accepted.opened.decisionId).toBe(decisionId);
        expect(Buffer.byteLength(JSON.stringify(liveOutcome.projection))).toBeLessThanOrEqual(128);
        expect(observed).toEqual([{ bytes: 0, phase: 'reserved', effectDigest: binding.effectDigest, decisionId, accept: 'application/json', signed: true }]);
        expect(provider.connections.attempts).toBe(1);
        expect(provider.connections.serverNames).toEqual([host]);
        expect(provider.requests.map(({ authorization, host: header, method, target }) => ({ authenticated: authorization === `Bearer ${f.sentinel}`,
          host: header, method, target }))).toEqual([{ authenticated: true, host, method: 'GET', target: '/api/' }]);
        noRequest(other);
        await assertNoDisclosure(f, marker, run.stdout, run.stderr, accepted.status, JSON.stringify(accepted.opened));
        await relayReceipt(f, marker);
      });
    } finally { await other.close(); }
  }), timeout);

  it('emits a sealed denial without opening TLS', () => ha(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.approve('deny');
      await successful(f.dispatch());
      await f.acceptReceipt({ status: 'denied' });
      noRequest(provider);
    });
  }), timeout);

  it.each(['missing', 'expired', 'signature', 'audience', 'effect'] as const)('rejects a %s decision before opening TLS', (change) => ha(async (f) => {
    await withProvider(f, status, async (provider) => {
      const input = join(f.directory, 'invalid-decision.json');
      if (change === 'missing') {
        await f.prepareReview();
      } else {
        const { binding } = await f.approve();
        const decision = await f.openDecision();
        if (change === 'expired') {
          f.setTime(binding.expiresAt);
          await save(input, await mail(f.decision));
        } else if (change === 'signature') {
          const record = await mail(f.decision);
          const envelope = v7OpaqueApprovalSchema.parse(JSON.parse(Buffer.from(record.payload, 'base64url').toString('utf8')));
          const signature = Buffer.from(envelope.signature, 'base64url');
          signature[0] = (signature[0] ?? 0) ^ 1;
          await save(input, { ...record, payload: Buffer.from(v7CanonicalBytes({ ...envelope, signature: signature.toString('base64url') })).toString('base64url') });
        } else {
          const changed = change === 'audience' ? { reply: sha256(randomBytes(32)) } : { effectDigest: sha256(randomBytes(32)) };
          await save(input, await sealV7Approval('decision', f.tenant, { ...decision, binding: { ...binding, ...changed } }, f.ownerSign, f.executorTarget));
        }
      }
      const code = change === 'missing' ? exit.validation : change === 'signature' ? exit.forbidden :
        change === 'expired' ? exit.credential_expired : exit.approval_invalid;
      expect(await f.dispatch(input)).toMatchObject({ code, stdout: '' });
      await noReceipt(f);
      noRequest(provider);
    });
  }), timeout);

  it.each([
    { field: 'mode', update: { mode: 'batch' } }, { field: 'operation', update: { operation: 'ha.rest.service' } },
    { field: 'version', update: { operationVersion: 2 } }, { field: 'args', update: { args: { query: 'x' } } },
    { field: 'method', update: { method: 'POST' } }, { field: 'URL', update: { url: 'https://ha-z8m.test/api/' } },
    { field: 'path', update: { path: '/api/states' } }, { field: 'query', update: { query: '?x=1' } },
  ])('refuses a signed intent with an invalid $field', ({ update }) => ha(async (f) => {
    await withProvider(f, status, async (provider) => {
      const original = unwrap(await openV7Approval(await f.submit(), 'intent', f.tenant, v7JobIntentSchema, f.agentSigner, f.executorOpen));
      const signed = v7Sign('job-intent', f.tenant, { ...original.body, ...update }, f.agentSign);
      const input = join(f.directory, 'invalid-intent.json');
      await save(input, await sealV7Approval('intent', f.tenant, signed, f.agentSign, f.executorTarget));
      expect(await f.device('receive-intent', f.executor, input)).toMatchObject({ code: exit.validation, stdout: '' });
      await noReceipt(f);
      noRequest(provider);
    });
  }), timeout);

  it('rejects a correctly signed HA intent under a fixture status grant', () => trial(async (f) => {
    await withProvider(f, status, async (provider) => {
      const original = unwrap(await openV7Approval(await f.submit(), 'intent', f.tenant, v7JobIntentSchema, f.agentSigner, f.executorOpen));
      const body = v7JobIntentSchema.shape.body.parse({ ...original.body, operation: 'ha.rest.status' });
      const input = join(f.directory, 'cross-profile-intent.json');
      await save(input, await sealV7Approval('intent', f.tenant, v7Sign('job-intent', f.tenant, body, f.agentSign), f.agentSign, f.executorTarget));
      expect(await f.device('receive-intent', f.executor, input)).toMatchObject({ code: exit.forbidden, stdout: '' });
      await noReceipt(f);
      noRequest(provider);
    });
  }), timeout);

  it('does not let the owner display or approve an executor-signed HA challenge with a changed path', () => ha(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.prepareReview();
      const original = await f.openChallenge();
      const effect = { ...original.effect, path: '/api/states' };
      const wire = await sealV7Approval('challenge', f.tenant, { ...original, effect,
        binding: { ...original.binding, effectDigest: v7Digest('canonical-fixture-effect', effect) } }, f.executorSign, f.ownerTarget);
      const input = join(f.directory, 'changed-challenge.json');
      await save(input, wire);
      expect(await f.ownerCommand('review', f.owner, input)).toMatchObject({ code: exit.validation, stdout: '' });
      expect(await f.ownerCommand('review-decide', f.owner, input, wire.id, 'approve', f.decision)).toMatchObject({ code: exit.validation, stdout: '' });
      await expect(readFile(f.decision)).rejects.toMatchObject({ code: 'ENOENT' });
      await noReceipt(f);
      noRequest(provider);
    });
  }), timeout);

  it.each(['missing', 'non-loopback', 'symlink', 'non-CA'] as const)('requires the private HA pin even when a legacy pin is present: %s', (change) => ha(async (f) => {
    const leaf = await (await authorityAt(f)).leaf('intended');
    const provider = await startV7FixtureProvider(leaf, status, change === 'non-loopback' ? '127.0.0.2' : undefined);
    try {
      await provisionV7FixturePeer(f.executor, provider.peer);
      if (change === 'non-loopback') await provisionV7FixturePeer(f.executor, provider.peer, host);
      if (change === 'symlink') await symlink('fixture-peer.json', join(f.executor, pin));
      if (change === 'non-CA') await provisionV7FixturePeer(f.executor, { ...provider.peer, ca: leaf.cert.toString('utf8') }, host);
      await rejectReview(f);
      noRequest(provider);
    } finally { await provider.close(); }
  }), timeout);

  it.each(['port', 'SPKI'] as const)('refuses a %s change after review without opening either peer', (change) => ha(async (f) => {
    const alternate = await startV7FixtureProvider(await (await authorityAt(f, 'alternate-ca')).leaf('other'), status);
    try {
      await withProvider(f, status, async (provider) => {
        await f.approve();
        await save(join(f.executor, pin), { ...provider.peer, ...(change === 'port' ? { port: alternate.peer.port } : { spki: alternate.peer.spki }) });
        expect(await f.dispatch()).toMatchObject({ code: exit.approval_invalid, stdout: '' });
        await noReceipt(f);
        noRequest(provider);
        noRequest(alternate);
      });
    } finally { await alternate.close(); }
  }), timeout);

  it.each(['CA', 'hostname', 'SPKI'] as const)('opens no HTTP request when TLS rejects the %s', (change) => ha(async (f) => {
    const authority = await authorityAt(f);
    const intended = await authority.leaf('intended');
    if (change === 'hostname') await writeFile(join(f.directory, 'ca', 'leaf.ext'),
      'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:wrong.invalid\nextendedKeyUsage=serverAuth\n');
    const actual = change === 'CA' ? await (await createV7FixtureAuthority(join(f.directory, 'other-ca'), host)).leaf('other') : await authority.leaf('other');
    const provider = await startV7FixtureProvider(actual, status);
    try {
      await provisionV7FixturePeer(f.executor, { ...provider.peer, ca: intended.ca, spki: change === 'SPKI' ? intended.spki : actual.spki }, host);
      await f.approve();
      await successful(f.dispatch());
      await f.acceptReceipt({ status: 'uncertain_outcome' });
      noRequest(provider, 1);
      expect(provider.connections.serverNames).toEqual([host]);
    } finally { await provider.close(); }
  }), timeout);

  it('does not issue HTTP when approval expires between TLS and HTTP', () => ha(async (f) => {
    let expiry = f.start;
    await withProvider(f, status, async (provider) => {
      expiry = (await f.approve()).binding.expiresAt;
      await successful(f.dispatch());
      await f.acceptReceipt({ status: 'uncertain_outcome' });
      noRequest(provider, 1);
      await expect.poll(() => provider.connections.active).toBe(0);
      const { state } = (await seatRecord(f.executor)).body;
      if (state.phase !== 'executor') throw new Error('Missing executor seat');
      const reserved = required(state.journal?.decision);
      expect(reserved.phase).toBe('reserved');
      expect(unwrap(await f.openReceipt(reserved.receipt)).outcome).toEqual({ status: 'uncertain_outcome' });
    }, () => { f.setTime(expiry); });
  }), timeout);

  it.each([
    { name: 'redirect', code: 302, outcome: { status: 'failed', code: 'upstream_http', upstreamStatus: 302 } },
    { name: 'unauthenticated', code: 401, outcome: { status: 'failed', code: 'upstream_auth', upstreamStatus: 401 } },
    { name: 'forbidden', code: 403, outcome: { status: 'failed', code: 'upstream_auth', upstreamStatus: 403 } },
    { name: '1,025 bytes', code: 200, outcome: { status: 'failed', code: 'upstream_too_large' } },
    { name: 'gzip', code: 200, outcome: { status: 'uncertain_outcome' } },
    { name: 'truncation', code: 200, outcome: { status: 'uncertain_outcome' } },
  ] as const)('retains the typed outcome for $name without following or disclosing the response', ({ name, code, outcome }) => ha(async (f) => {
    const marker = randomBytes(24).toString('hex');
    const alternate = await startV7FixtureProvider(await (await authorityAt(f, 'redirect-ca')).leaf('other'), status);
    const respond: Handler = (request, response) => {
      response.writeHead(code, { 'X-Ignored': marker,
        ...(name === 'redirect' ? { Location: `https://${alternate.peer.address}:${alternate.peer.port}/${marker}` } : {}),
        ...(name === 'gzip' ? { 'Content-Encoding': 'gzip' } : {}),
        ...(name === 'truncation' ? { 'Content-Length': 1024 } : {}) });
      if (name === '1,025 bytes') {
        response.write(marker.padEnd(1024, '!'));
        setImmediate(() => response.end('!'));
      } else if (name === 'truncation') response.write(marker, () => request.socket.destroy());
      else response.end(marker);
    };
    try {
      await withProvider(f, respond, async (provider) => {
        await f.approve();
        const result = await successful(f.dispatch());
        const accepted = await f.acceptReceipt(outcome);
        expect(provider.connections.attempts).toBe(1);
        expect(provider.requests.map(({ target }) => target)).toEqual(['/api/']);
        noRequest(alternate);
        await assertNoDisclosure(f, marker, result.stdout, result.stderr, accepted.status, JSON.stringify(accepted.opened));
      });
    } finally { await alternate.close(); }
  }), timeout);

  it('replays the exact receipt after restart and rejects a different signed decision', () => ha(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.approve();
      await successful(f.dispatch());
      const decision = await f.openDecision();
      const other = join(f.directory, 'other-decision.json');
      const duplicate = join(f.directory, 'replayed-receipt.json');
      await save(other, await sealV7Approval('decision', f.tenant, { ...decision, decision: 'deny' }, f.ownerSign, f.executorTarget));
      expect(await f.dispatch(other, duplicate)).toMatchObject({ code: exit.conflict, stdout: '' });
      await expect(readFile(duplicate)).rejects.toMatchObject({ code: 'ENOENT' });
      await v7DeviceTool('receive-decision', f.executor, f.decision, duplicate);
      expect(await readFile(duplicate, 'utf8')).toBe(await readFile(f.receipt, 'utf8'));
      expect(provider.connections.attempts).toBe(1);
      expect(provider.requests.map(({ target }) => target)).toEqual(['/api/']);
    });
  }), timeout);

  it('refuses a status receipt to another recipient or bound to the fixture status profile', () => ha(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.approve();
      await successful(f.dispatch());
      const record = await mail(f.receipt);
      const receipt = unwrap(await f.openReceipt(record));
      const wrong = v7NewKey(f.tenant, 'agent-reply');
      const recipient = required(v7PrivateKey(f.tenant, 'agent-reply', wrong.priv, wrong.pub));
      expect(await f.openReceipt(record, recipient)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
      const input = join(f.directory, 'foreign-receipt.json');
      await save(input, await sealV7Approval('receipt', f.tenant, { ...receipt, profile: v7Digest('compiled-read-profile', v7CompiledStatusRead) }, f.executorSign, f.replyTarget));
      expect(await f.device('receive-receipt', f.agent, input)).toMatchObject({ code: exit.approval_invalid, stdout: '' });
      await f.acceptReceipt(liveOutcome);
      expect(provider.requests.length).toBe(1);
    });
  }), timeout);
});
