import { generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { makeV7ApprovalChallenge, v7ApprovalAuthority, v7Nonce } from '#adapters/crypto/v7-approval.ts';
import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7PrivateKey, v7ProposalPin, v7PublicKey, v7Sign, v7SignedDigest } from '#adapters/crypto/v7-credentials.ts';
import { certifyV7Device, challengeV7Device, initializeV7Owner, proposeV7Device, proveV7Device } from '#adapters/crypto/v7-enrollment.ts';
import { issueV7Grant } from '#adapters/crypto/v7-policy.ts';
import { createV7ReusableJournal, type V7ReusableCheckpoint, type V7ReusableJournalPorts } from '#adapters/crypto/v7-reusable-journal.ts';
import { v7ApprovalReceiptSchema, v7IntentMs, v7ReceiptRecoveryDeadline, v7ReviewMs } from '#core/contract/v7-approval.ts';
import { v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes, v7Base64url } from '#core/contract/v7-wire.ts';
import { conflict } from '#core/domain/errors.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

const start = 1_000_000;
const outcome = { status: 'ok', projection: { upstreamStatus: 200, available: true } } as const;
const refusal = () => err(conflict('Independent verifier has no current evidence'));
const unwrap = <T>(result: Result<T, { code: string }>): T => {
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
const required = <T>(value: T | undefined): T => {
  if (value === undefined) throw new Error('Missing fixture key');
  return value;
};
const mustRefuse = (code: string, message?: RegExp) => ({ ok: false, error: { code, ...(message === undefined ? {} : { message }) } });
const checkpointSchema = z.strictObject({ scope: z.strictObject({ installation: uuidSchema, tenant: uuidSchema, pool: uuidSchema }),
  generation: z.int().nonnegative(), previous: v7DigestSchema.nullable(), head: v7DigestSchema, floor: z.int().nonnegative(),
  receiptSequence: z.int().nonnegative(), receiptDigest: v7DigestSchema, quotaDigest: v7DigestSchema, replayDigest: v7DigestSchema,
  quotaTotals: z.array(z.strictObject({ grant: v7DigestSchema, spent: z.int().positive() })).max(64) });
const checkpointEnvelope = z.strictObject({ body: checkpointSchema, signature: v7Base64url(64) });
const decode = (bytes: Uint8Array): unknown => JSON.parse(Buffer.from(bytes).toString('utf8'));
const latch = () => {
  let release = () => {};
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
};

const setupAuthority = async () => {
  const { owner, recoveryKeys } = unwrap(initializeV7Owner(start));
  const { genesis } = owner;
  const tenant = genesis.body.tenantId;
  const enroll = async (role: 'agent' | 'executor') => {
    const device = unwrap(proposeV7Device(genesis, v7SignedDigest(genesis), role, start));
    const pending = unwrap(await challengeV7Device(owner, device.proposal, v7ProposalPin(device.proposal), () => start));
    const proof = unwrap(await proveV7Device(device, pending.challenge, () => start));
    const cert = unwrap(certifyV7Device(owner, role, pending, proof, () => start, recoveryKeys.signing));
    return { device, cert };
  };
  const executor = await enroll('executor');
  const agent = await enroll('agent');
  const roster = { format: 7, kind: 'enrollment-roster', genesis, agent: agent.cert, executor: executor.cert } as const;
  const grant = unwrap(await issueV7Grant(owner, roster, undefined, 'software-fixture', () => start, 'fixture.status.v1'));
  const trust = v7ApprovalAuthority(roster, grant);
  const agentSign = required(v7PrivateKey(tenant, 'agent-signing', agent.device.keys.signing, trust.agent.signing));
  const agentReply = required(v7PrivateKey(tenant, 'agent-reply', agent.device.keys.recipient, trust.agent.recipient));
  const ownerSign = required(v7PrivateKey(tenant, 'owner-signing', owner.keys.signing, trust.genesis.signing));
  const decisionRecipient = required(v7PrivateKey(tenant, 'executor-recipient', executor.device.keys.recipient, trust.executor.recipient));
  const executorTarget = required(v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient));
  const receiptSigner = required(v7PrivateKey(tenant, 'executor-signing', executor.device.keys.signing, trust.executor.signing));
  return { roster, grant, trust, tenant, agentSign, agentReply, ownerSign, decisionRecipient, executorTarget, receiptSigner };
};

const downstream = async () => {
  let requests = 0;
  const server = createServer((request, response) => {
    requests += 1;
    response.writeHead(request.method === 'GET' ? 200 : 405, { 'content-type': 'application/json' });
    response.end(JSON.stringify(outcome));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Downstream listener has no port');
  const invoke: V7ReusableJournalPorts['performApprovedRead'] = async ({ method, path }) => {
    const response = await fetch(`http://127.0.0.1:${address.port}${path}`, { method });
    if (!response.ok) return refusal();
    const projected = v7ApprovalReceiptSchema.shape.outcome.parse(await response.json());
    return projected.status === 'denied' ? refusal() : ok(projected);
  };
  return { port: address.port, requests: () => requests, invoke,
    close: () => new Promise<void>((resolve, reject) => server.close((error) => { if (error) reject(error); else resolve(); })) };
};

const setup = async (base: string, provider: Awaited<ReturnType<typeof downstream>>) => {
  const { roster, grant, trust, tenant, agentSign, agentReply, ownerSign, decisionRecipient, executorTarget, receiptSigner } = await setupAuthority();
  const keys = generateKeyPairSync('ed25519');
  const directory = join(base, 'local');
  const statePath = join(directory, 'reusable-journal.json');
  const checkpointPath = join(base, 'independent-checkpoint.json');
  await mkdir(directory, { mode: 0o700 });
  const scope = { installation: randomUUID(), tenant, pool: trust.resource.pool };
  const limits = { records: 64, bytes: v7MaxWireBytes };
  let now = start;
  let quota = 2;
  let authorityReads = 0;
  type Verified = Awaited<ReturnType<V7ReusableJournalPorts['readVerifiedCurrent']>>;
  type Reviewed = Extract<Verified, { ok: true }>['value'];
  const reviewed = new Map<string, Reviewed>();
  const signBody = (body: object) => sign(null, v7CanonicalBytes(body), keys.privateKey).toString('base64url');
  const loadCheckpoint = async () => {
    const wire = checkpointEnvelope.parse(decode(await readFile(checkpointPath)));
    return verify(null, v7CanonicalBytes(wire.body), keys.publicKey, Buffer.from(wire.signature, 'base64url')) ? ok(wire.body) : refusal();
  };
  const saveCheckpoint = (body: V7ReusableCheckpoint) => writeFile(checkpointPath, v7CanonicalBytes({ body, signature: signBody(body) }), { mode: 0o600 });
  const ports: V7ReusableJournalPorts = {
    readLatestAuthenticated: loadCheckpoint,
    compareAndCommit: async (before, after) => {
      const current = await loadCheckpoint();
      if (!current.ok || !Buffer.from(v7CanonicalBytes(before)).equals(v7CanonicalBytes(current.value)) ||
        after.generation !== before.generation + 1 || after.previous !== before.head || after.floor < before.floor) return refusal();
      await saveCheckpoint(after);
      return ok(true);
    },
    readVerifiedCurrent: (_scope, { grant: digest, job }) => {
      authorityReads += 1;
      const current = reviewed.get(job);
      if (!current || digest !== trust.request.grant) return Promise.resolve(refusal());
      const rules = { scope, grant: digest, limit: quota };
      const signature = signBody(rules);
      expect(verify(null, v7CanonicalBytes(rules), keys.publicKey, Buffer.from(signature, 'base64url'))).toBe(true);
      expect(_scope).toEqual(scope);
      return Promise.resolve(ok({ ...current, limit: rules.limit }));
    },
    trustedClockFloor: () => now,
    decisionRecipient, receiptSigner,
    performApprovedRead: provider.invoke,
  };
  const controller = (overrides: Partial<V7ReusableJournalPorts> = {}, settings: Partial<typeof limits> = {}) =>
    unwrap(createV7ReusableJournal({ directory, scope, limits: { ...limits, ...settings } }, { ...ports, ...overrides }));
  const init = async (journal = controller()) => {
    await saveCheckpoint(journal.genesisCheckpoint);
    unwrap(await journal.initialize());
    return journal;
  };
  const approved = async (opts: { nonce?: string; decision?: 'approve' | 'deny'; decidedAt?: number; expiresAt?: number; job?: string;
    signer?: typeof ownerSign; binding?: { reply?: string; stateDigest?: string }; challengeId?: string } = {}) => {
    const clock = now;
    const job = opts.job ?? v7Nonce();
    const intent = v7Sign('job-intent', tenant, { ...trust.request, job,
      operation: 'fixture.status', operationVersion: 1, projection: 'http-status', mode: 'live', args: {}, purpose: 'Independent fixture read',
      issuedAt: clock, expiresAt: opts.expiresAt ?? Math.min(clock + v7IntentMs, trust.deadline),
    } as const, agentSign);
    const object = v7Nonce();
    const intentId = v7Nonce();
    const challengeId = v7Nonce();
    const peer = { name: 'fixture.invalid', address: '127.0.0.1', caSha256: v7Nonce(), spki: v7Nonce(), port: provider.port } as const;
    const { binding, effect } = makeV7ApprovalChallenge(trust, intent, object, intentId, v7Nonce(), clock, peer);
    reviewed.set(job, { roster, grant, limit: quota, object, intentId, challengeId, effect });
    const decision = await sealV7Approval('decision', tenant, { binding: { ...binding, nonce: opts.nonce ?? binding.nonce, ...opts.binding },
      challengeId: opts.challengeId ?? challengeId, decision: opts.decision ?? 'approve', decidedAt: opts.decidedAt ?? clock,
    }, opts.signer ?? ownerSign, executorTarget);
    return { input: { intent, decision: { ...decision, kind: 'decision' as const } }, nonce: opts.nonce ?? binding.nonce, binding };
  };
  const readReceipt = (receipt: Parameters<typeof openV7Approval>[0]) => openV7Approval(receipt, 'receipt', tenant, v7ApprovalReceiptSchema,
    { purpose: 'executor-signing', spki: trust.executor.signing }, agentReply);
  return { statePath, checkpointPath, controller, init, approved, trust, source: ports, readReceipt, setTime: (value: number) => { now = value; },
    setQuota: (value: number) => { quota = value; }, authorityReads: () => authorityReads, loadCheckpoint, saveCheckpoint, signBody, provider,
    directory, scope, limits, agentSign };
};

type Fixture = Awaited<ReturnType<typeof setup>>;
const trial = async (scenario: (fixture: Fixture) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-reusable-'));
  try {
    const provider = await downstream();
    try { await scenario(await setup(directory, provider)); }
    finally { await provider.close(); }
  } finally { await rm(directory, { recursive: true, force: true }); }
};

const checkpointAt = async (f: Fixture, generation: number, receiptSequence: number) => {
  const current = unwrap(await f.loadCheckpoint());
  expect(current).toMatchObject({ generation, receiptSequence });
  return current;
};

describe('v7 reusable approval journal', () => {
  it('charges two separately approved reads across reopen, then refuses a third and returns the original sealed receipt only', () => trial(async (f) => {
    const original = await f.init();
    const one = await f.approved();
    const two = await f.approved();
    const three = await f.approved();
    const first = unwrap(await original.run(one.input));
    const firstCheckpoint = await checkpointAt(f, 2, 1);
    const restarted = f.controller();
    const second = unwrap(await restarted.run(two.input));
    const secondCheckpoint = await checkpointAt(f, 4, 2);
    expect(secondCheckpoint.quotaTotals).toEqual([{ grant: f.trust.request.grant, spent: 2 }]);
    expect(secondCheckpoint.receiptDigest).not.toBe(firstCheckpoint.receiptDigest);
    expect(secondCheckpoint.quotaDigest).not.toBe(firstCheckpoint.quotaDigest);
    expect(secondCheckpoint.replayDigest).not.toBe(firstCheckpoint.replayDigest);
    expect(unwrap(await f.readReceipt(first))).toMatchObject({ decisionId: one.input.decision.id, outcome });
    expect(unwrap(await f.readReceipt(second))).toMatchObject({ decisionId: two.input.decision.id, outcome });
    expect(await restarted.run(three.input)).toMatchObject(mustRefuse('conflict', /quota exhausted/u));
    const reads = f.authorityReads();
    expect(unwrap(await restarted.run(one.input))).toEqual(first);
    expect(f.authorityReads()).toBe(reads);
    expect(f.provider.requests()).toBe(2);
    expect(await checkpointAt(f, 4, 2)).toEqual(secondCheckpoint);
  }));

  it('serializes competing contenders and fences one nonce across different approved jobs', () => trial(async (f) => {
    const journal = await f.init();
    const first = await f.approved();
    const competing = await f.approved({ nonce: first.nonce });
    const consumed = latch();
    const release = latch();
    const active = f.controller({ performApprovedRead: async (effect) => {
      consumed.release();
      await release.promise;
      return f.source.performApprovedRead(effect);
    } });
    const pending = active.run(first.input);
    try {
      await Promise.race([consumed.promise, pending.then((result) => { throw new Error(`Read did not reach provider: ${JSON.stringify(result)}`); })]);
      const reserved = await checkpointAt(f, 1, 0);
      expect(reserved.quotaTotals).toEqual([{ grant: f.trust.request.grant, spent: 1 }]);
      expect(await journal.run(competing.input)).toMatchObject(mustRefuse('conflict', /locked/u));
      expect(f.provider.requests()).toBe(0);
    } finally { release.release(); await pending; }
    const receipt = unwrap(await pending);
    expect(await journal.run(competing.input)).toMatchObject(mustRefuse('conflict', /nonce/u));
    expect(await journal.run({ ...first.input, decision: competing.input.decision })).toMatchObject(mustRefuse('conflict', /different tuple/u));
    expect(await journal.run({ ...first.input, intent: { ...first.input.intent, signature: competing.input.intent.signature } })).toMatchObject(mustRefuse('conflict', /different tuple/u));
    expect(unwrap(await journal.run(first.input))).toEqual(receipt);
    expect(f.provider.requests()).toBe(1);
    await checkpointAt(f, 2, 1);
  }));

  it('rejects denied, substituted, prematurely decided and badly signed material without a debit', () => trial(async (f) => {
    const journal = await f.init();
    for (const opts of [{ decision: 'deny' as const }, { challengeId: v7Nonce() }, { binding: { stateDigest: v7Nonce() } },
      { binding: { reply: v7Nonce() } }, { decidedAt: start + 1 }]) {
      expect(await journal.run((await f.approved(opts)).input)).toMatchObject(mustRefuse('approval_invalid'));
    }
    expect(await journal.run((await f.approved({ signer: f.agentSign })).input)).toMatchObject(mustRefuse('forbidden'));
    const { input } = await f.approved();
    expect(await journal.run({ ...input, unexpected: true })).toMatchObject(mustRefuse('approval_invalid'));
    expect(await journal.run({ ...input, decision: undefined })).toMatchObject(mustRefuse('approval_invalid'));
    expect(await journal.run({ ...input, intent: { ...input.intent, body: { ...input.intent.body, mode: 'auto' } } }))
      .toMatchObject(mustRefuse('approval_invalid'));
    expect(await journal.run({ ...input, intent: { ...input.intent, body: { ...input.intent.body, operation: 'fixture.write' } } }))
      .toMatchObject(mustRefuse('approval_invalid'));
    f.setTime(start + v7ReviewMs);
    expect(await journal.run(input)).toMatchObject(mustRefuse('credential_expired'));
    expect(f.provider.requests()).toBe(0);
    await checkpointAt(f, 0, 0);
  }));

  it('withholds I/O before a local commit on missing authority or an interrupt at the last reservation clock sample', () => trial(async (f) => {
    const journal = await f.init();
    const { input } = await f.approved();
    const missing = f.controller({ readVerifiedCurrent: () => Promise.resolve(refusal()) });
    expect(await missing.run(input)).toMatchObject(mustRefuse('conflict', /no current evidence/u));
    let samples = 0;
    const interrupted = f.controller({ trustedClockFloor: () => {
      if (++samples === 3) throw new Error('before durable reservation');
      return start;
    } });
    expect(await interrupted.run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
    const expired = f.controller({ trustedClockFloor: () => ++samples === 6 ? start + v7ReviewMs : start });
    expect(await expired.run(input)).toMatchObject(mustRefuse('credential_expired'));
    const drop = f.controller({ readVerifiedCurrent: () => Promise.reject(new Error('decision reply dropped')) });
    expect(await drop.run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
    expect(f.provider.requests()).toBe(0);
    await checkpointAt(f, 0, 0);
    unwrap(await journal.run(input));
    expect(f.provider.requests()).toBe(1);
  }));

  it('stops on an interruption after the local durable reservation without an independent commit', () => trial(async (f) => {
    await f.init();
    const { input } = await f.approved();
    const initial = await readFile(f.statePath);
    let saved: unknown;
    const cut = f.controller({ compareAndCommit: async () => {
      saved = decode(await readFile(f.statePath));
      throw new Error('checkpoint commit request lost');
    } });
    expect(await cut.run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
    expect(saved).toMatchObject({ generation: 1, quota: [{ spent: 1 }], reservations: [{ receipt: null }] });
    expect(await f.controller().run(input)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    expect(await f.controller().compact()).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    expect(await f.controller().initialize()).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    expect((await readFile(f.statePath)).equals(initial)).toBe(false);
    await checkpointAt(f, 0, 0);
    expect(f.provider.requests()).toBe(0);
  }));

  it('does not rearm a confirmed reservation when either its commit reply or the next authority observation is lost', () => trial(async (f) => {
    await f.init();
    const first = (await f.approved()).input;
    const second = (await f.approved()).input;
    const third = (await f.approved()).input;
    const drop = f.controller({ compareAndCommit: async (previous, next) => {
      unwrap(await f.source.compareAndCommit(previous, next));
      return refusal();
    } });
    expect(await drop.run(first)).toMatchObject(mustRefuse('uncertain_outcome'));
    expect(await f.controller().run(first)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
    let checks = 0;
    const lost = f.controller({ readVerifiedCurrent: (scope, job) => ++checks === 2 ? Promise.resolve(refusal()) : f.source.readVerifiedCurrent(scope, job) });
    expect(await lost.run(second)).toMatchObject(mustRefuse('conflict', /no current evidence/u));
    expect(await f.controller().run(second)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
    expect(await f.controller().run(third)).toMatchObject(mustRefuse('conflict', /quota exhausted/u));
    expect(f.provider.requests()).toBe(0);
    await checkpointAt(f, 2, 0);
  }));

  it('fences a read lost after I/O and recovers only a durably sealed receipt when its commit reply is lost', () => trial(async (f) => {
    await f.init();
    const first = (await f.approved()).input;
    const second = (await f.approved()).input;
    const cut = f.controller({ performApprovedRead: async (effect) => {
      unwrap(await f.source.performApprovedRead(effect));
      throw new Error('after effect, before receipt');
    } });
    expect(await cut.run(first)).toMatchObject(mustRefuse('uncertain_outcome'));
    await checkpointAt(f, 1, 0);
    const drop = f.controller({ compareAndCommit: async (previous, next) => {
      const committed = await f.source.compareAndCommit(previous, next);
      if (next.receiptSequence > previous.receiptSequence) throw new Error('receipt commit reply lost');
      return committed;
    } });
    expect(await drop.run(second)).toMatchObject(mustRefuse('uncertain_outcome'));
    await checkpointAt(f, 3, 1);
    const restarted = f.controller();
    unwrap(await restarted.compact());
    expect(await restarted.run(first)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
    const receipt = unwrap(await restarted.run(second));
    expect(unwrap(await f.readReceipt(receipt))).toMatchObject({ decisionId: second.decision.id, outcome });
    expect(await restarted.run((await f.approved()).input)).toMatchObject(mustRefuse('conflict', /quota exhausted/u));
    expect(f.provider.requests()).toBe(2);
  }));

  it('refuses stale, signed forked, unverified, missing and malformed independent checkpoints and missing or stale local snapshots', () => trial(async (f) => {
    const journal = await f.init();
    const genesis = await readFile(f.statePath);
    const one = (await f.approved()).input;
    const receipt = unwrap(await journal.run(one));
    const latest = await checkpointAt(f, 2, 1);
    const state = await readFile(f.statePath);
    await f.saveCheckpoint(journal.genesisCheckpoint);
    expect(await journal.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    await f.saveCheckpoint({ ...latest, receiptDigest: v7Nonce() });
    expect(await journal.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    await f.saveCheckpoint(latest);
    await writeFile(f.checkpointPath, v7CanonicalBytes({ body: latest, signature: Buffer.alloc(64).toString('base64url') }));
    expect(await journal.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    await rm(f.checkpointPath);
    expect(await journal.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    expect(await f.controller({ readLatestAuthenticated: () => Promise.resolve(ok(null)) }).run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    await f.saveCheckpoint(latest);
    await writeFile(f.statePath, genesis);
    expect(await journal.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    await rm(f.statePath);
    expect(await journal.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    expect(await journal.initialize()).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    await writeFile(f.statePath, 'bad state');
    expect(await journal.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
    await writeFile(f.statePath, state);
    expect(unwrap(await journal.run(one))).toEqual(receipt);
    expect(f.provider.requests()).toBe(1);
  }));

  it('observes exact exclusive replay and retention boundaries without reducing spend or forgetting the receipt head', () => trial(async (f) => {
    await f.init();
    f.setQuota(1);
    const { input } = await f.approved({ expiresAt: start + 50 });
    const journal = f.controller();
    const receipt = unwrap(await journal.run(input));
    const completed = await checkpointAt(f, 2, 1);
    const deadline = f.trust.grant.body.header.expiresAt;
    f.setTime(deadline - 1);
    unwrap(await journal.compact());
    const keep = await checkpointAt(f, 3, 1);
    expect(keep.quotaDigest).toBe(completed.quotaDigest);
    expect(keep.replayDigest).toBe(completed.replayDigest);
    expect(await journal.run((await f.approved()).input)).toMatchObject(mustRefuse('conflict', /quota exhausted/u));
    f.setTime(deadline);
    unwrap(await journal.compact());
    const grantExpired = await checkpointAt(f, 4, 1);
    expect(grantExpired.quotaDigest).toBe(journal.genesisCheckpoint.quotaDigest);
    expect(grantExpired.replayDigest).toBe(completed.replayDigest);
    const replayUntil = v7ReceiptRecoveryDeadline(input.intent.body.expiresAt);
    f.setTime(replayUntil - 1);
    unwrap(await journal.compact());
    expect(unwrap(await f.controller().run(input))).toEqual(receipt);
    f.setTime(replayUntil);
    expect(await journal.run(input)).toMatchObject(mustRefuse('credential_expired', /replay window/u));
    unwrap(await journal.compact());
    const pruned = await checkpointAt(f, 6, 1);
    expect(pruned.quotaDigest).toBe(journal.genesisCheckpoint.quotaDigest);
    expect(pruned.replayDigest).toBe(journal.genesisCheckpoint.replayDigest);
    expect(pruned.receiptDigest).toBe(completed.receiptDigest);
    expect((await journal.run(input)).ok).toBe(false);
    f.setTime(replayUntil - 1);
    expect(await journal.compact()).toMatchObject(mustRefuse('conflict', /clock floor/u));
    expect(f.provider.requests()).toBe(1);
  }));

  it('accepts the exact serialized reservation budget, but refuses at one byte below it', async () => {
    let pendingBytes = 0;
    await trial(async (f) => {
      await f.init();
      const measured = f.controller({ compareAndCommit: async (before, after) => {
        if (after.receiptSequence === 0) pendingBytes = (await readFile(f.statePath)).byteLength;
        return f.source.compareAndCommit(before, after);
      } });
      unwrap(await measured.run((await f.approved()).input));
      expect(pendingBytes).toBeGreaterThan(0);
    });
    const budget = pendingBytes + 6 * 1024;
    await trial(async (f) => {
      await f.init();
      const one = (await f.approved()).input;
      expect(await f.controller({}, { bytes: budget - 1 }).run(one)).toMatchObject(mustRefuse('conflict', /capacity/u));
      await checkpointAt(f, 0, 0);
      expect(f.provider.requests()).toBe(0);
      unwrap(await f.controller({}, { bytes: budget }).run(one));
      await checkpointAt(f, 2, 1);
      expect(f.provider.requests()).toBe(1);
    });
  });

  it('fails closed on malformed config, out-of-scope authorities, wrong keys and regressing samples', () => trial(async (f) => {
    const journal = await f.init();
    const { input } = await f.approved();
    const config = { directory: f.directory, scope: f.scope, limits: f.limits };
    expect(createV7ReusableJournal({ ...config, limits: { ...config.limits, records: 0 } }, f.source)).toMatchObject(mustRefuse('approval_invalid'));
    const otherScope = unwrap(createV7ReusableJournal({ ...config, scope: { ...f.scope, pool: randomUUID() } }, f.source));
    expect(await otherScope.run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
    expect(await f.controller({ receiptSigner: f.agentSign }).run(input)).toMatchObject(mustRefuse('approval_invalid'));
    const modify = (override: (authority: Extract<Awaited<ReturnType<V7ReusableJournalPorts['readVerifiedCurrent']>>, { ok: true }>['value']) =>
      Awaited<ReturnType<V7ReusableJournalPorts['readVerifiedCurrent']>>) => f.controller({ readVerifiedCurrent: async (scope, job) =>
      override(unwrap(await f.source.readVerifiedCurrent(scope, job))) });
    expect(await modify((value) => ok({ ...value, limit: 0 })).run(input)).toMatchObject(mustRefuse('approval_invalid'));
    expect(await modify((value) => ok({ ...value, roster: { ...value.roster, agent: { ...value.roster.agent,
      body: { ...value.roster.agent.body, proposal: { ...value.roster.agent.body.proposal, recipient: value.roster.executor.body.proposal.recipient } },
    } } })).run(input)).toMatchObject(mustRefuse('approval_invalid'));
    const alteredPeer = modify((value) => {
      if (value.effect.operation !== 'fixture.status') return refusal();
      return ok({ ...value, effect: { ...value.effect, peer: { ...value.effect.peer, port: f.provider.port === 1 ? 2 : 1 } } });
    });
    expect(await alteredPeer.run(input)).toMatchObject(mustRefuse('approval_invalid'));
    let samples = 0;
    expect(await f.controller({ trustedClockFloor: () => ++samples === 1 ? start : start - 1 }).run(input)).toMatchObject(mustRefuse('conflict', /clock floor/u));
    expect(await f.controller({ trustedClockFloor: () => Number.NaN }).run(input)).toMatchObject(mustRefuse('conflict', /clock floor/u));
    expect(f.provider.requests()).toBe(0);
    await checkpointAt(f, 0, 0);
    expect(await journal.initialize()).toMatchObject(mustRefuse('uncertain_outcome'));
  }));

  it('leaves the debit fenced when current quota changes or approval expires before issue', () => trial(async (f) => {
    await f.init();
    const first = (await f.approved()).input;
    const second = (await f.approved()).input;
    const raisedQuota = f.controller({ compareAndCommit: async (before, after) => {
      const saved = await f.source.compareAndCommit(before, after);
      f.setQuota(3);
      return saved;
    } });
    expect(await raisedQuota.run(first)).toMatchObject(mustRefuse('uncertain_outcome'));
    expect(await f.controller().run(second)).toMatchObject(mustRefuse('uncertain_outcome'));
    f.setQuota(2);
    let samples = 0;
    const late = f.controller({ trustedClockFloor: () => ++samples < 5 ? start : start + v7ReviewMs });
    expect(await late.run(second)).toMatchObject(mustRefuse('credential_expired'));
    expect(await f.controller().run(second)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
    expect(f.provider.requests()).toBe(0);
    await checkpointAt(f, 2, 0);
  }));

  it('requires checkpoint confirmation both before replacing the local file and after a reported commit', () => trial(async (f) => {
    await f.init();
    const { input } = await f.approved();
    let checks = 0;
    const cut = f.controller({ readLatestAuthenticated: () => ++checks === 2 ? Promise.resolve(refusal()) : f.source.readLatestAuthenticated(f.scope) });
    expect(await cut.run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
    await checkpointAt(f, 0, 0);
    const falseAck = f.controller({ compareAndCommit: () => Promise.resolve(ok(true)) });
    expect(await falseAck.run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
    expect(await f.controller().run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
    expect(f.provider.requests()).toBe(0);
  }));

  it('refuses a lost current checkpoint immediately before issue and an unconfirmed receipt after issue', async () => {
    await trial(async (f) => {
      await f.init();
      const { input } = await f.approved();
      let checks = 0;
      const lost = f.controller({ readLatestAuthenticated: () => ++checks === 4 ? Promise.resolve(ok(null)) : f.source.readLatestAuthenticated(f.scope) });
      expect(await lost.run(input)).toMatchObject(mustRefuse('uncertain_outcome'));
      expect(f.provider.requests()).toBe(0);
      await checkpointAt(f, 1, 0);
    });
    await trial(async (f) => {
      await f.init();
      const { input } = await f.approved();
      const lost = f.controller({ compareAndCommit: (previous, next) =>
        next.receiptSequence === 0 ? f.source.compareAndCommit(previous, next) : Promise.resolve(refusal()) });
      expect(await lost.run(input)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
      expect(await f.controller().run(input)).toMatchObject(mustRefuse('uncertain_outcome', /checkpoint/u));
      expect(f.provider.requests()).toBe(1);
      await checkpointAt(f, 1, 0);
    });
  });

  it('fails closed after a downstream refusal, wrong projection, or elapsed receipt deadline', () => trial(async (f) => {
    await f.init();
    f.setQuota(3);
    const one = (await f.approved()).input;
    const two = (await f.approved()).input;
    const three = (await f.approved()).input;
    const stopped = f.controller({ performApprovedRead: async (effect) => {
      unwrap(await f.source.performApprovedRead(effect));
      return refusal();
    } });
    const wrong = f.controller({ performApprovedRead: async (effect) => {
      unwrap(await f.source.performApprovedRead(effect));
      return ok({ status: 'ok', projection: { status: 'healthy', count: 1 } } as const);
    } });
    const tooLate = f.controller({ performApprovedRead: async (effect) => {
      const response = await f.source.performApprovedRead(effect);
      f.setTime(v7ReceiptRecoveryDeadline(three.intent.body.expiresAt));
      return response;
    } });
    expect(await stopped.run(one)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
    expect(await wrong.run(two)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
    expect(await tooLate.run(three)).toMatchObject(mustRefuse('uncertain_outcome', /read outcome/u));
    expect(f.provider.requests()).toBe(3);
    await checkpointAt(f, 3, 0);
  }));

  it('counts exact record capacity and refuses to evict a live entry despite unused quota', () => trial(async (f) => {
    const journal = await f.init(f.controller({}, { records: 2 }));
    const one = (await f.approved()).input;
    const two = (await f.approved()).input;
    const receipt = unwrap(await journal.run(one));
    expect(await journal.run(two)).toMatchObject(mustRefuse('conflict', /capacity/u));
    unwrap(await journal.compact());
    expect(await journal.run(two)).toMatchObject(mustRefuse('conflict', /capacity/u));
    expect(unwrap(await journal.run(one))).toEqual(receipt);
    expect(f.provider.requests()).toBe(1);
    await checkpointAt(f, 3, 1);
  }));
});
