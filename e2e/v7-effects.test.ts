import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { v7ApprovalAuthority, v7MatchesReceiptOutcome } from '#adapters/crypto/v7-approval.ts';
import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7NewKey, v7PrivateKey, v7PublicKey, v7Sign, v7SignedDigest, v7Verify } from '#adapters/crypto/v7-credentials.ts';
import { sealV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import { issueV7Grant, verifyGrantPolicy, verifyGrantRecord, verifyV7OwnerPolicy } from '#adapters/crypto/v7-policy.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { EXIT_CODE_BY_ERROR_CODE as exit } from '#core/contract/http-status.ts';
import { v7JobIntentSchema } from '#core/contract/v7-approval.ts';
import { v7GrantSchema } from '#core/contract/v7-enrollment.ts';
import { v7TrialStaticHeader } from '#core/contract/v7-record.ts';
import { v7CompiledRead, v7CompiledStatusRead, v7ReadOutcomeSchema } from '#core/contract/v7-scoped-read.ts';
import { v7SeatFile, v7SeatSchema } from '#core/contract/v7-seat.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import { repoRoot, v7DeviceTool } from '../scripts/v7-fixture.ts';
import { provisionV7FixturePeer, startV7FixtureProvider } from '../scripts/v7-fixture-provider.ts';
import { absent, authorityAt, encodeOutcome, liveOutcome, liveProfile, mail, noReceipt, noRequest, read, required,
  save, seatRecord, successful, trial, unwrap, withProvider, type Handler } from './v7-effects-harness.ts';

const legacyOutcome = { status: 'ok', projection: { status: 'healthy', count: 1 } } as const;
const metric: Handler = (_request, response) => {
  response.writeHead(200, { 'Content-Type': 'application/json' });
  response.end(JSON.stringify(legacyOutcome.projection));
};
const status: Handler = (_request, response) => { response.end(); };

const timeout = 25_000;
describe('v7 typed synthetic reads', () => {
  it('keeps the legacy grant digest, signed intent and effect, route and receipt unchanged', () => trial(async (f) => {
    await withProvider(f, metric, async (provider) => {
      const { intent, effect } = await f.approve();
      expect(f.grant.body.header.profile).toBe(v7Digest('compiled-read-profile', v7CompiledRead));
      expect(intent.body).toMatchObject({ operation: 'fixture.read', operationVersion: 1, projection: 'numeric-status', args: {} });
      expect(intent.body).not.toHaveProperty('mode');
      const { peer, ...compiled } = effect;
      expect(compiled).toEqual({ operation: 'fixture.read', operationVersion: 1, method: 'GET', origin: 'https://fixture.invalid',
        path: '/v7/metric', fields: 'status,count', projection: 'numeric-status', dataLeavingDevice: 'bearer-credential-only', irreversible: false });
      expect(peer.port).toBe(provider.peer.port);
      await successful(f.dispatch());
      await f.acceptReceipt(legacyOutcome);
      expect(provider.connections.attempts).toBe(1);
      expect(provider.requests.map(({ authorization, method, target }) => ({ authenticated: authorization === `Bearer ${f.sentinel}`, method, target })))
        .toEqual([{ authenticated: true, method: 'GET', target: '/v7/metric' }]);
    });
  }, 'legacy'), timeout);

  it('issues one authenticated attended GET after a signed durable reservation and discards all 1,024 body bytes', () => trial(async (f) => {
    const marker = randomBytes(24).toString('hex');
    const bytes = Buffer.alloc(1024, '!');
    bytes.write(marker);
    const requests: { method: string | undefined; target: string | undefined; authenticated: boolean; bytes: number;
      reserved: boolean; signed: boolean }[] = [];
    const respond: Handler = (request, response) => {
      const { format, body, signature, kind } = v7SeatSchema.parse(JSON.parse(readFileSync(join(f.executor, v7SeatFile), 'utf8')));
      const entry = { method: request.method, target: request.url, bytes: 0, authenticated: request.headers.authorization === `Bearer ${f.sentinel}`,
        reserved: body.state.phase === 'executor' && body.state.journal?.decision?.phase === 'reserved',
        signed: v7Verify({ format: 7, kind, body: { format, ...body }, signature }, f.tenant, 'executor-signing', f.trust.executor.signing) };
      requests.push(entry);
      request.on('data', (chunk: Buffer) => { entry.bytes += chunk.byteLength; });
      request.on('end', () => { response.writeHead(200, { 'content-encoding': 'identity', 'x-ignored': marker }); response.end(bytes); });
    };
    await withProvider(f, respond, async (provider) => {
      const { intent, binding, effect } = await f.approve();
      expect(f.grant.body.header.profile).toBe(v7Digest('compiled-read-profile', v7CompiledStatusRead));
      expect(intent.body).toMatchObject({ operation: 'fixture.status', operationVersion: 1, projection: 'http-status', mode: 'live', args: {} });
      const { peer, ...compiled } = effect;
      expect(compiled).toEqual({ operation: 'fixture.status', operationVersion: 1, method: 'GET', origin: 'https://fixture.invalid',
        path: '/v7/status', fields: 'upstreamStatus,available', projection: 'http-status', dataLeavingDevice: 'bearer-credential-only',
        irreversible: false, mode: 'live', args: {} });
      expect(peer).toMatchObject({ name: 'fixture.invalid', address: '127.0.0.1', port: provider.peer.port });
      expect(binding.effectDigest).toBe(v7Digest('canonical-fixture-effect', effect));
      const result = await successful(f.dispatch());
      const accepted = await f.acceptReceipt(liveOutcome);
      expect(Buffer.byteLength(JSON.stringify(liveOutcome.projection))).toBeLessThanOrEqual(128);
      expect(requests).toEqual([{ method: 'GET', target: '/v7/status', bytes: 0, authenticated: true, reserved: true, signed: true }]);
      expect(provider.connections.attempts).toBe(1);
      absent(result.stdout + accepted.status + JSON.stringify(accepted.opened), marker, f.sentinel, 'x-ignored');
      for (const file of [f.receipt, join(f.executor, v7SeatFile), join(f.agent, v7SeatFile)]) {
        absent(await readFile(file, 'utf8'), marker, f.sentinel, 'x-ignored');
      }
    });
  }), timeout);

  it.each([
    { label: 'missing decision', change: 'missing', code: exit.validation },
    { label: 'unsigned decision mutation', change: 'signature', code: exit.forbidden },
    { label: 'signed different effect', change: 'effect', code: exit.approval_invalid },
    { label: 'signed different audience', change: 'audience', code: exit.approval_invalid },
    { label: 'signed different tenant', change: 'tenant', code: exit.approval_invalid },
    { label: 'signed different agent', change: 'agent', code: exit.approval_invalid },
  ])('refuses $label with no provider connection', ({ change, code }) => trial(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.approve();
      const input = join(f.directory, 'rejected-decision.json');
      if (change === 'signature') {
        const record = await mail(f.decision);
        const envelope: unknown = JSON.parse(Buffer.from(record.payload, 'base64url').toString('utf8'));
        await save(input, { ...record, payload: Buffer.from(v7CanonicalBytes({ ...Object(envelope), signature: 'A'.repeat(86) })).toString('base64url') });
      } else if (change !== 'missing') {
        const decision = await f.openDecision();
        const binding = { ...decision.binding,
          ...(change === 'effect' ? { effectDigest: v7Digest('fixture-alternate-effect', 'status') } : {}),
          ...(change === 'audience' ? { reply: v7Digest('fixture-alternate-audience', 'agent') } : {}),
          ...(change === 'tenant' ? { tenant: randomUUID() } : {}),
          ...(change === 'agent' ? { agent: randomUUID() } : {}) };
        await save(input, await sealV7Approval('decision', f.tenant, { ...decision, binding }, f.ownerSign, f.executorTarget));
      }
      const refused = await f.dispatch(input);
      expect(refused.code).toBe(code);
      expect(refused.stdout).toBe('');
      await noReceipt(f);
      noRequest(provider);
    });
  }), timeout);

  it('returns a signed denial without connecting to the fixture', () => trial(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.approve('deny');
      await successful(f.dispatch());
      await f.acceptReceipt({ status: 'denied' });
      noRequest(provider);
    });
  }), timeout);

  it.each([
    { name: 'wrong mode', update: { mode: 'batch' }, code: exit.validation },
    { name: 'wrong version', update: { operationVersion: 2 }, code: exit.validation },
    { name: 'caller arguments', update: { args: { query: 'anything' } }, code: exit.validation },
    { name: 'caller peer', update: { peer: { address: '127.0.0.2' } }, code: exit.validation },
    { name: 'caller path or query', update: { path: '/v7/status?x=1' }, code: exit.validation },
    { name: 'unbound profile', update: { profile: 'A'.repeat(43) }, code: exit.forbidden },
    { name: 'other audience', update: { reply: 'A'.repeat(43) }, code: exit.forbidden },
  ])('refuses an agent-signed intent with $name', ({ update, code }) => trial(async (f) => {
    await withProvider(f, status, async (peer) => {
      const record = await f.submit();
      const intent = unwrap(await openV7Approval(record, 'intent', f.tenant, v7JobIntentSchema, f.agentSigner, f.executorOpen));
      const signed = v7Sign('job-intent', f.tenant, { ...intent.body, ...update }, f.agentSign);
      const input = join(f.directory, 'rejected-intent.json');
      await save(input, await sealV7Approval('intent', f.tenant, signed, f.agentSign, f.executorTarget));
      const refused = await f.device('receive-intent', f.executor, input);
      expect(refused.code).toBe(code);
      expect(refused.stdout).toBe('');
      await noReceipt(f);
      noRequest(peer);
    });
  }), timeout);

  it('refuses an exactly typed and correctly signed live intent under a legacy grant', () => trial(async (f) => {
    await withProvider(f, metric, async (peer) => {
      const record = await f.submit();
      const intent = unwrap(await openV7Approval(record, 'intent', f.tenant, v7JobIntentSchema, f.agentSigner, f.executorOpen));
      const body = v7JobIntentSchema.shape.body.parse({ ...intent.body, operation: 'fixture.status', projection: 'http-status', mode: 'live' });
      const input = join(f.directory, 'cross-profile-intent.json');
      await save(input, await sealV7Approval('intent', f.tenant, v7Sign('job-intent', f.tenant, body, f.agentSign), f.agentSign, f.executorTarget));
      expect(await f.device('receive-intent', f.executor, input)).toMatchObject({ code: exit.forbidden, stdout: '' });
      await noReceipt(f);
      noRequest(peer);
    });
  }, 'legacy'), timeout);

  it.each(['other profile', 'query', 'mode', 'version', 'args', 'peer'] as const)('does not display or sign an executor-signed challenge with a substituted %s', (which) => trial(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.prepareReview();
      const original = await f.openChallenge();
      const base = original.effect;
      const effect = which === 'other profile' ? { ...base, ...v7ApprovalAuthority(f.trust.roster,
        { ...f.grant, body: { ...f.grant.body, header: { ...f.grant.body.header, profile: v7Digest('compiled-read-profile', v7CompiledRead) } } }).effect } :
        { ...base, ...(which === 'query' ? { path: '/v7/status?x=1' } : {}), ...(which === 'mode' ? { mode: 'batch' } : {}),
          ...(which === 'version' ? { operationVersion: 2 } : {}), ...(which === 'args' ? { args: { url: '/v7/metric' } } : {}),
          ...(which === 'peer' ? { peer: { ...base.peer, address: '127.0.0.2' } } : {}) };
      const candidate = which === 'other profile' ? Object.fromEntries(Object.entries(effect).filter(([key]) => key !== 'mode' && key !== 'args')) : effect;
      const wire = await sealV7Approval('challenge', f.tenant, { ...original, effect: candidate,
        binding: { ...original.binding, effectDigest: v7Digest('canonical-fixture-effect', candidate) } }, f.executorSign, f.ownerTarget);
      const changed = join(f.directory, 'changed-challenge.json');
      await save(changed, wire);
      const code = which === 'other profile' ? exit.approval_invalid : exit.validation;
      expect(await f.ownerCommand('review', f.owner, changed)).toMatchObject({ code, stdout: '' });
      expect(await f.ownerCommand('review-decide', f.owner, changed, wire.id, 'approve', f.decision)).toMatchObject({ code, stdout: '' });
      await expect(readFile(f.decision)).rejects.toMatchObject({ code: 'ENOENT' });
      await noReceipt(f);
      noRequest(provider);
    });
  }), timeout);

  it('checks authenticated profile bytes in both grant boxes and refuses unknown digests and profile changes', () => trial(async (f) => {
    const { roster } = f.trust;
    const { header } = f.grant.body;
    const genesis = v7SignedDigest(roster.genesis);
    const plain = v7CanonicalBytes({ ...v7CompiledRead, poolId: f.trust.genesis.poolId, secretId: f.trust.genesis.secretId, staticVersion: 1 });
    const boxFor = (target: typeof f.executorTarget) => sealV7DataKey(target.publicKey,
      v7CanonicalBytes([v7Protocol, 'read-grant', f.tenant, target.kid]), v7CanonicalBytes(header), plain);
    const swapped = v7Sign('read-grant', f.tenant, { header, executor: await boxFor(f.executorTarget), ownerReview: await boxFor(f.ownerTarget) }, f.ownerSign);
    expect(verifyGrantRecord(roster, swapped, genesis)).toBe(true);
    expect(await verifyGrantPolicy(f.executorIdentity, roster, swapped)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(await verifyV7OwnerPolicy(f.ownerState, roster, swapped)).toBe(false);
    expect(await verifyGrantPolicy(f.agentIdentity, roster, swapped)).toEqual({ ok: true, value: true });
    const unknown = v7Sign('read-grant', f.tenant, { ...f.grant.body, header: { ...header, profile: 'A'.repeat(43) } }, f.ownerSign);
    expect(verifyGrantRecord(roster, unknown, genesis)).toBe(false);
    expect(await verifyGrantPolicy(f.agentIdentity, roster, unknown)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
    expect(await issueV7Grant(f.ownerState, roster, f.grant, 'software-fixture', f.clock, 'fixture.read.v1')).toMatchObject({ ok: false });
    expect(await f.ownerCommand('issue', f.owner, 'hardware-required', liveProfile)).toMatchObject({ code: exit.forbidden });
    expect(v7GrantSchema.parse(await read(join(f.owner, 'grant.json')))).toEqual(f.grant);
    f.setTime(f.start + 1);
    await successful(f.ownerCommand('issue', f.owner, 'software-fixture'));
    const renewed = v7GrantSchema.parse(await read(join(f.owner, 'grant.json')));
    expect(renewed.body.header).toMatchObject({ profile: header.profile, previous: v7SignedDigest(f.grant), epoch: 2 });
    const switched = v7Sign('read-grant', f.tenant, { ...renewed.body, header: { ...renewed.body.header,
      profile: v7Digest('compiled-read-profile', v7CompiledRead) } }, f.ownerSign);
    const path = join(f.directory, 'switched-grant.json');
    await save(path, switched);
    expect(await f.device('accept', f.agent, join(f.owner, 'roster.json'), path)).toMatchObject({ code: exit.conflict });
  }), timeout);

  it.each(['deadline', 'rollback', 'replacement epoch', 'wrong object', 'wrong static version', 'changed local peer'] as const)(
    'refuses a reserved operation before dispatch at %s', (change) => trial(async (f) => {
      await withProvider(f, status, async (provider) => {
        const { binding } = await f.approve();
        const staticPath = join(f.executor, `static-${f.id}.json`);
        if (change === 'deadline') f.setTime(binding.expiresAt);
        if (change === 'rollback') f.setTime(f.start - 1);
        if (change === 'replacement epoch') {
          f.setTime(f.start + 1);
          await successful(f.ownerCommand('issue', f.owner, 'software-fixture'));
          await successful(f.device('accept', f.executor, join(f.owner, 'roster.json'), join(f.owner, 'grant.json')));
        }
        if (change === 'wrong object') await writeFile(staticPath, '{}');
        if (change === 'wrong static version') {
          const bytes = unwrap(await sealV7StoredVersion({ ...v7TrialStaticHeader(f.trust.genesis), version: 2 }, Buffer.from(f.sentinel), {
            author: { tenantId: f.tenant, purpose: 'owner-signing', key: f.ownerSign.key },
            executor: { tenantId: f.tenant, purpose: 'executor-recipient', key: f.executorTarget.key },
            recovery: { tenantId: f.tenant, purpose: 'recovery-recipient',
              key: required(v7PublicKey(f.tenant, 'recovery-recipient', f.trust.genesis.recovery)).key },
          }));
          await writeFile(staticPath, bytes);
        }
        if (change === 'changed local peer') await save(join(f.executor, 'fixture-peer.json'), { ...provider.peer, spki: 'A'.repeat(43) });
        const result = await f.dispatch();
        expect([exit.approval_invalid, exit.credential_expired, exit.conflict]).toContain(result.code);
        expect(result.stdout).toBe('');
        await noReceipt(f);
        noRequest(provider);
      });
    }), timeout);

  it('closes the connected socket if the request permit loses authority after connect', () => trial(async (f) => {
    let expiry = f.start;
    await withProvider(f, status, async (provider) => {
      const { binding } = await f.approve();
      expiry = binding.expiresAt;
      await f.dispatch();
      noRequest(provider, 1);
      await expect.poll(() => provider.connections.active).toBe(0);
      const retained = (await seatRecord(f.executor)).body.state;
      expect(retained.phase === 'executor' ? retained.journal?.decision?.phase : undefined).toBe('reserved');
      if (await readFile(f.receipt).then(() => true, () => false)) {
        expect(unwrap(await f.openReceipt(await mail(f.receipt))).outcome).toEqual({ status: 'uncertain_outcome' });
      }
    }, () => { f.setTime(expiry); });
  }), timeout);

  it.each(['alternate CA', 'wrong SPKI', 'wrong SNI', 'non-loopback'] as const)('does not send credentials at a peer with %s', (change) => trial(async (f) => {
    const authority = await authorityAt(f);
    const intended = await authority.leaf('intended');
    if (change === 'wrong SNI') await writeFile(join(f.directory, 'ca', 'leaf.ext'),
      'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:wrong.invalid\nextendedKeyUsage=serverAuth\n');
    const actual = change === 'alternate CA' ? await (await authorityAt(f, 'other-ca')).leaf('other') : await authority.leaf('other');
    const provider = await startV7FixtureProvider(actual, status, change === 'non-loopback' ? '127.0.0.2' : undefined);
    try {
      await provisionV7FixturePeer(f.executor, { ...provider.peer, ca: intended.ca, spki: change === 'wrong SPKI' ? intended.spki : actual.spki });
      if (change === 'non-loopback') {
        await f.submit();
        await successful(f.device('receive-intent', f.executor, f.intent));
        const review = join(f.directory, 'non-loopback-review.json');
        await successful(f.ownerCommand('review-open', f.owner, (await mail(f.intent)).id, review));
        expect(await f.device('receive-review', f.executor, review, f.challenge)).toMatchObject({ code: exit.approval_invalid });
        await noReceipt(f);
        noRequest(provider);
      } else {
        await f.approve();
        await successful(f.dispatch());
        await f.acceptReceipt({ status: 'uncertain_outcome' });
        noRequest(provider, 1);
        expect(provider.connections.serverNames).toEqual(['fixture.invalid']);
      }
    } finally { await provider.close(); }
  }), timeout);

  it.each([
    { name: 'redirect', code: 302, outcome: { status: 'failed', code: 'upstream_http', upstreamStatus: 302 } },
    { name: 'unauthenticated', code: 401, outcome: { status: 'failed', code: 'upstream_auth', upstreamStatus: 401 } },
    { name: 'forbidden', code: 403, outcome: { status: 'failed', code: 'upstream_auth', upstreamStatus: 403 } },
    { name: 'unrecognized status', code: 600, outcome: { status: 'failed' } },
    { name: 'stream over budget', code: 200, outcome: { status: 'failed', code: 'upstream_too_large' } },
    { name: 'unsupported encoding', code: 200, outcome: { status: 'uncertain_outcome' } },
    { name: 'truncated body', code: 200, outcome: { status: 'uncertain_outcome' } },
  ] as const)('projects only typed outcomes for $name', ({ name, code, outcome }) => trial(async (f) => {
    const marker = randomBytes(24).toString('hex');
    const wrongLeaf = await (await authorityAt(f, 'wrong-ca')).leaf('other');
    const wrong = await startV7FixtureProvider(wrongLeaf, status);
    const respond: Handler = (request, response) => {
      response.writeHead(code, { 'X-Ignored': marker,
        ...(name === 'redirect' ? { Location: `https://${wrong.peer.address}:${wrong.peer.port}/v7/status` } : {}),
        ...(name === 'unsupported encoding' ? { 'Content-Encoding': 'gzip' } : {}),
        ...(name === 'truncated body' ? { 'Content-Length': 1024 } : {}) });
      if (name === 'stream over budget') {
        response.write(marker.padEnd(1024, '!'));
        setImmediate(() => response.end('!'));
      } else if (name === 'truncated body') {
        response.write(marker, () => request.socket.destroy());
      } else response.end(marker);
    };
    try {
      await withProvider(f, respond, async (provider) => {
        await f.approve();
        const execution = await successful(f.dispatch());
        const { opened, status } = await f.acceptReceipt(outcome);
        expect(provider.requests.map(({ target }) => target)).toEqual(['/v7/status']);
        expect(provider.connections.attempts).toBe(1);
        absent(JSON.stringify(opened) + execution.stdout + execution.stderr + status, marker, 'X-Ignored', 'Location', f.sentinel);
        for (const file of [f.receipt, join(f.executor, v7SeatFile), join(f.agent, v7SeatFile)]) {
          absent(await readFile(file, 'utf8'), marker, f.sentinel);
        }
        noRequest(wrong);
      });
    } finally { await wrong.close(); }
  }), timeout);

  it('replays the exact retained receipt after restart, rejects a changed decision and never resends', () => trial(async (f) => {
    await withProvider(f, status, async (provider) => {
      await f.approve();
      await successful(f.dispatch());
      const decision = await f.openDecision();
      const changed = join(f.directory, 'changed-decision.json');
      const unissued = join(f.directory, 'unissued-receipt.json');
      await save(changed, await sealV7Approval('decision', f.tenant, { ...decision, decision: 'deny' }, f.ownerSign, f.executorTarget));
      expect(await f.dispatch(changed, unissued)).toMatchObject({ code: exit.conflict, stdout: '' });
      await expect(readFile(unissued)).rejects.toMatchObject({ code: 'ENOENT' });
      const duplicate = join(f.directory, 'replayed-receipt.json');
      await v7DeviceTool('receive-decision', f.executor, f.decision, duplicate);
      expect(await readFile(duplicate, 'utf8')).toBe(await readFile(f.receipt, 'utf8'));
      expect(provider.requests.map(({ target }) => target)).toEqual(['/v7/status']);
      expect(provider.connections.attempts).toBe(1);
    });
  }), timeout);

  it('retains the uncertain receipt when the issuing process is interrupted after the request', () => trial(async (f) => {
    let stop: () => void = () => { throw new Error('Missing fixture process'); };
    await withProvider(f, () => { stop(); }, async (provider) => {
      await f.approve();
      const args = ['receive-decision', f.executor, f.decision, f.receipt];
      const child = spawn(process.execPath, [join(repoRoot, 'apps/executor/src/main.ts'), ...args], { stdio: 'ignore' });
      stop = () => { if (!child.kill('SIGKILL')) throw new Error('Cannot interrupt fixture process'); };
      const result = await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('exit', (code, signal) => { resolve({ code, signal }); });
      });
      expect(result).toEqual({ code: null, signal: 'SIGKILL' });
      await expect(readFile(f.receipt)).rejects.toMatchObject({ code: 'ENOENT' });
      const { state } = (await seatRecord(f.executor)).body;
      if (state.phase !== 'executor') throw new Error('Missing executor seat');
      const reserved = required(state.journal?.decision);
      expect(reserved.phase).toBe('reserved');
      await v7DeviceTool(...args);
      const replay = await mail(f.receipt);
      expect(replay).toEqual(reserved.receipt);
      expect(unwrap(await f.openReceipt(replay)).outcome).toEqual({ status: 'uncertain_outcome' });
      expect(provider.requests.map(({ target }) => target)).toEqual(['/v7/status']);
      expect(provider.connections.attempts).toBe(1);
    });
  }), timeout);

  it.each(['legacy', liveProfile] as const)('rejects a validly signed opposite projection on the enrolled %s intent', (profile) => trial(async (f) => {
    const live = profile === liveProfile;
    await withProvider(f, live ? status : metric, async (provider) => {
      await f.approve();
      await successful(f.dispatch());
      const sealed = await mail(f.receipt);
      const receipt = unwrap(await f.openReceipt(sealed));
      const wrong = v7NewKey(f.tenant, 'agent-reply');
      const recipient = required(v7PrivateKey(f.tenant, 'agent-reply', wrong.priv, wrong.pub));
      expect(await f.openReceipt(sealed, recipient)).toMatchObject({ ok: false, error: { code: 'forbidden' } });
      const path = join(f.directory, 'opposite-receipt.json');
      await save(path, await encodeOutcome(f, receipt, live ? legacyOutcome : liveOutcome));
      expect(await f.device('receive-receipt', f.agent, path)).toMatchObject({ code: exit.approval_invalid, stdout: '' });
      if (!live) {
        const other = join(f.directory, 'extended-legacy-receipt.json');
        await save(other, await encodeOutcome(f, receipt, { status: 'failed', code: 'upstream_too_large' }));
        expect(await f.device('receive-receipt', f.agent, other)).toMatchObject({ code: exit.approval_invalid, stdout: '' });
      }
      await f.acceptReceipt(live ? liveOutcome : legacyOutcome);
      expect(provider.requests.length).toBe(1);
    });
  }, profile), timeout);

  it('refuses overlapping status codes, extra fields and unknown outcome profiles', () => {
    for (const upstreamStatus of [99, 200, 401, 403, 600]) {
      expect(v7ReadOutcomeSchema.safeParse({ status: 'failed', code: 'upstream_http', upstreamStatus }).success).toBe(false);
    }
    expect(v7ReadOutcomeSchema.safeParse({ status: 'failed', code: 'upstream_auth', upstreamStatus: 404 }).success).toBe(false);
    expect(v7ReadOutcomeSchema.safeParse({ status: 'failed', code: 'upstream_too_large', upstreamStatus: 200 }).success).toBe(false);
    expect(v7ReadOutcomeSchema.safeParse({ status: 'ok', projection: { ...liveOutcome.projection, count: 1 } }).success).toBe(false);
    expect(v7MatchesReceiptOutcome('A'.repeat(43), liveOutcome)).toBe(false);
  });
});
