import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { makeV7ApprovalChallenge, v7ApprovalAuthority, v7Nonce } from '#adapters/crypto/v7-approval.ts';
import { openV7Approval, sealV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7PrivateKey, v7ProposalPin, v7PublicKey, v7Sign, v7SignedDigest, v7Verify } from '#adapters/crypto/v7-credentials.ts';
import { certifyV7Device, challengeV7Device, initializeV7Owner, proposeV7Device, proveV7Device, v7RosterPin } from '#adapters/crypto/v7-enrollment.ts';
import { issueV7Grant } from '#adapters/crypto/v7-policy.ts';
import { createV7ReusableJournal, type V7ReusableCheckpoint, type V7ReusableJournalPorts } from '#adapters/crypto/v7-reusable-journal.ts';
import { v7ApprovalReceiptSchema, v7DeviceTimeoutMs, v7IntentMs, v7ReceiptRecoveryDeadline } from '#core/contract/v7-approval.ts';
import { v7AutoCurrentSchema, v7AutoDeliverySchema, v7AutoGrantSchema, v7AutoOutcomeSchema, v7AutoReceiptSchema, v7AutoRequestSchema } from '#core/contract/v7-auto-read.ts';
import { v7CompiledHaRead, v7CompiledStatusRead, v7FixturePeerName, v7HaFixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { conflict } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

const start = 2_000_000;
const outcome = { status: 'ok', projection: { upstreamStatus: 200, available: true } } as const;
const refusal = () => err(conflict('Independent authority unavailable'));
const failed = (code: string) => ({ ok: false, error: { code } });
const unwrap = <T>(result: Result<T, { code: string }>): T => {
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
const required = <T>(input: T | undefined): T => {
  if (input === undefined) throw new Error('Missing fixture key');
  return input;
};
const stateSchema = z.looseObject({ reservations: z.array(z.looseObject({ receipt: z.unknown(), mode: z.string().optional() })) });
const latch = () => {
  let release = () => {};
  const reached = new Promise<void>((resolve) => { release = resolve; });
  return { reached, release };
};
const poll = async (target: ReturnType<typeof latch>, run: Promise<unknown>) => Promise.race([target.reached, run.then((result) => {
  throw new Error(`Unexpected completion before observation: ${JSON.stringify(result)}`);
})]);

type Auto = NonNullable<V7ReusableJournalPorts['auto']>;
type Current = z.infer<typeof v7AutoCurrentSchema>;
type Grant = z.infer<typeof v7AutoGrantSchema>;
type Request = z.infer<typeof v7AutoRequestSchema>;
const setup = async (directory: string) => {
  const { owner, recoveryKeys } = unwrap(initializeV7Owner(start));
  const { genesis } = owner;
  const tenant = genesis.body.tenantId;
  const enroll = async (role: 'agent' | 'executor') => {
    const device = unwrap(proposeV7Device(genesis, v7SignedDigest(genesis), role, start));
    const pending = unwrap(await challengeV7Device(owner, device.proposal, v7ProposalPin(device.proposal), () => start));
    const proof = unwrap(await proveV7Device(device, pending.challenge, () => start));
    return { device, cert: unwrap(certifyV7Device(owner, role, pending, proof, () => start, recoveryKeys.signing)) };
  };
  const executor = await enroll('executor');
  const agent = await enroll('agent');
  const roster = { format: 7, kind: 'enrollment-roster', genesis, executor: executor.cert, agent: agent.cert } as const;
  const liveGrant = unwrap(await issueV7Grant(owner, roster, undefined, 'software-fixture', () => start, 'fixture.status.v1'));
  const trust = v7ApprovalAuthority(roster, liveGrant);
  const ownerSign = required(v7PrivateKey(tenant, 'owner-signing', owner.keys.signing, trust.genesis.signing));
  const agentSign = required(v7PrivateKey(tenant, 'agent-signing', agent.device.keys.signing, trust.agent.signing));
  const agentReply = required(v7PrivateKey(tenant, 'agent-reply', agent.device.keys.recipient, trust.agent.recipient));
  const receiptSigner = required(v7PrivateKey(tenant, 'executor-signing', executor.device.keys.signing, trust.executor.signing));
  const decisionRecipient = required(v7PrivateKey(tenant, 'executor-recipient', executor.device.keys.recipient, trust.executor.recipient));
  const executorTarget = required(v7PublicKey(tenant, 'executor-recipient', trust.executor.recipient));
  const scope = { installation: randomUUID(), tenant, pool: trust.resource.pool };
  const peer = { name: v7FixturePeerName, address: '127.0.0.1', caSha256: v7Nonce(), spki: v7Nonce(), port: 4321 } as const;
  const { mode: liveMode, ...status } = v7CompiledStatusRead;
  const { mode: haMode, ...ha } = v7CompiledHaRead;
  const statusEffect = { ...status, profile: 'fixture.status.v1', peer } as const;
  const haEffect = { ...ha, profile: 'ha.rest.status.v1', peer: { ...peer, name: v7HaFixturePeerName } } as const;
  expect(liveMode).toBe('live');
  expect(haMode).toBe('live');
  const binding = { ...scope, mode: 'auto', roster: v7RosterPin(roster), epoch: liveGrant.body.header.epoch,
    secret: trust.resource.secret, staticVersion: 1, ownerSigning: trust.genesis.signing, executor: trust.executor.id,
    executorSigning: trust.executor.signing, executorRecipient: trust.executor.recipient, agent: trust.agent.id,
    credential: roster.agent.body.serial, agentSigning: trust.agent.signing, agentReply: trust.agent.recipient, effect: statusEffect } as const;
  let now = start;
  let currentGrant: Grant | undefined;
  let checkpoint: V7ReusableCheckpoint | null = null;
  let currentReads = 0;
  let autoEffects = 0;
  let liveEffects = 0;
  type Reviewed = Extract<Awaited<ReturnType<V7ReusableJournalPorts['readVerifiedCurrent']>>, { ok: true }>['value'];
  const reviews = new Map<string, Reviewed>();
  const signGrant = (body: Grant['body']) => v7Sign('auto-read-grant', tenant, body, ownerSign);
  const authorize = (opts: Partial<Grant['body']> = {}) => {
    const grant = v7AutoGrantSchema.parse(signGrant({ binding, issuedAt: start, expiresAt: start + 30_000, limit: 2, ...opts }));
    currentGrant = grant;
    return grant;
  };
  const deliver = (grant: Grant, coordinates: Partial<Request['body']> = {}) => {
    const request = v7AutoRequestSchema.parse(v7Sign('auto-read-request', tenant, { ...scope, mode: 'auto', grant: v7SignedDigest(grant),
      job: v7Nonce(), nonce: v7Nonce(), issuedAt: grant.body.issuedAt, expiresAt: grant.body.expiresAt, ...coordinates }, agentSign));
    return v7AutoDeliverySchema.parse({ grant, request });
  };
  const live = async (job = v7Nonce(), nonce = v7Nonce()) => {
    const intent = v7Sign('job-intent', tenant, { ...trust.request, job, operation: 'fixture.status', operationVersion: 1,
      projection: 'http-status', mode: 'live', args: {}, purpose: 'Independent fixture status', issuedAt: start, expiresAt: start + v7IntentMs,
    } as const, agentSign);
    const object = v7Nonce();
    const intentId = v7Nonce();
    const challengeId = v7Nonce();
    const approved = makeV7ApprovalChallenge(trust, intent, object, intentId, v7Nonce(), now, peer);
    reviews.set(job, { roster, grant: liveGrant, limit: 2, object, intentId, challengeId, effect: approved.effect });
    const decision = await sealV7Approval('decision', tenant, { binding: { ...approved.binding, nonce }, challengeId,
      decision: 'approve', decidedAt: now }, ownerSign, executorTarget);
    return { intent, decision };
  };
  const auto: Auto = {
    monotonicTime: () => performance.now(),
    readVerifiedCurrent: (requested, { grant }, signal) => {
      currentReads += 1;
      expect(requested).toEqual(scope);
      expect(signal.aborted).toBe(false);
      if (!currentGrant || v7SignedDigest(currentGrant) !== grant) return Promise.resolve(refusal());
      return Promise.resolve(ok({ binding: currentGrant.body.binding, grant, authorityExpiresAt: trust.deadline,
        contact: { issuedAt: now, expiresAt: now + v7DeviceTimeoutMs } }));
    },
    performRead: (effect, deadline) => {
      expect(effect).toEqual(currentGrant?.body.binding.effect);
      expect(deadline.at).toBeGreaterThan(now);
      autoEffects += 1;
      return Promise.resolve(ok(outcome));
    },
  };
  const ports: V7ReusableJournalPorts = {
    readLatestAuthenticated: () => Promise.resolve(ok(checkpoint)),
    compareAndCommit: (before, after) => {
      expect(checkpoint).toEqual(before);
      expect(after).toMatchObject({ generation: before.generation + 1, previous: before.head });
      expect(after.floor).toBeGreaterThanOrEqual(before.floor);
      checkpoint = after;
      return Promise.resolve(ok(true));
    },
    readVerifiedCurrent: (_scope, { job }) => Promise.resolve(ok(required(reviews.get(job)))),
    trustedClockFloor: () => now,
    decisionRecipient, receiptSigner, auto,
    performApprovedRead: () => { liveEffects += 1; return Promise.resolve(ok(outcome)); },
  };
  const controller = (overrides: Partial<V7ReusableJournalPorts> = {}, records = 64) => unwrap(createV7ReusableJournal({ directory, scope,
    limits: { records, bytes: v7MaxWireBytes } }, { ...ports, ...overrides }));
  const init = async (journal = controller()) => {
    checkpoint = journal.genesisCheckpoint;
    unwrap(await journal.initialize());
    return journal;
  };
  const signer = { purpose: 'executor-signing', spki: trust.executor.signing } as const;
  const openReceipt = (receipt: Parameters<typeof openV7Approval>[0]) => openV7Approval(receipt, 'receipt', tenant, v7AutoReceiptSchema, signer, agentReply);
  const openLive = (receipt: Parameters<typeof openV7Approval>[0]) => openV7Approval(receipt, 'receipt', tenant, v7ApprovalReceiptSchema, signer, agentReply);
  const statePath = join(directory, 'reusable-journal.json');
  const snapshot = async () => stateSchema.parse(JSON.parse(await readFile(statePath, 'utf8')));
  return { scope, binding, haEffect, auto, ports, controller, init, authorize, deliver, signGrant, live, liveGrant, ownerSign, agentSign, openReceipt, openLive,
    directory, statePath, snapshot, checkpoint: () => checkpoint, counts: () => ({ autoEffects, liveEffects, currentReads }),
    setTime: (value: number) => { now = value; }, revoke: () => { currentGrant = undefined; } };
};

type Fixture = Awaited<ReturnType<typeof setup>>;
const trial = async (scenario: (fixture: Fixture) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-auto-'));
  try { await scenario(await setup(directory)); }
  finally { await rm(directory, { recursive: true, force: true }); }
};
const assertNoEffects = (f: Fixture) => { expect(f.counts()).toMatchObject({ autoEffects: 0, liveEffects: 0 }); };
const mutateCurrent = (f: Fixture, mutate: (current: Current) => unknown, hit = f.counts().currentReads + 1): Auto => ({ ...f.auto,
  readVerifiedCurrent: async (...args) => {
    const current = v7AutoCurrentSchema.parse(unwrap(await f.auto.readVerifiedCurrent(...args)));
    return ok(f.counts().currentReads === hit ? mutate(current) : current);
  },
});

describe('v7 bounded auto-read', () => {
  it('charges distinct signed jobs once, retains the receipt chain, and replays only the exact original ciphertext', () => trial(async (f) => {
    const journal = await f.init();
    const grant = f.authorize();
    const one = f.deliver(grant);
    const two = f.deliver(grant);
    const startingHead = journal.genesisCheckpoint.receiptDigest;
    const first = unwrap(await journal.runAuto(v7CanonicalBytes(one)));
    const nextHead = f.checkpoint()?.receiptDigest;
    expect(nextHead).not.toBe(startingHead);
    const reopened = f.controller();
    const second = unwrap(await reopened.runAuto(v7CanonicalBytes(two)));
    const decoded = unwrap(await f.openReceipt(first));
    expect(decoded.body).toEqual({ ...f.scope, mode: 'auto', grant: v7SignedDigest(grant), job: one.request.body.job, nonce: one.request.body.nonce,
      request: v7Digest('reusable-auto-request-wire', one.request), sequence: 1, previous: startingHead, signedAt: start, outcome });
    expect(v7Verify(decoded, f.scope.tenant, 'executor-signing', f.binding.executorSigning)).toBe(true);
    expect(unwrap(await f.openReceipt(second)).body).toMatchObject({ sequence: 2, previous: nextHead, job: two.request.body.job, outcome });
    expect(await f.openLive(first)).toMatchObject(failed('validation'));
    expect(f.checkpoint()).toMatchObject({ receiptSequence: 2, generation: 4, quotaTotals: [{ grant: v7SignedDigest(grant), spent: 2 }] });
    const repeatedGrant = f.signGrant(grant.body);
    expect(await reopened.runAuto(v7CanonicalBytes(f.deliver(repeatedGrant)))).toMatchObject(failed('conflict'));
    const before = f.checkpoint();
    f.revoke();
    const reads = f.counts().currentReads;
    expect(unwrap(await reopened.runAuto(v7CanonicalBytes(one)))).toEqual(first);
    const alteredRequest = v7Sign('auto-read-request', f.scope.tenant, one.request.body, f.agentSign);
    expect(await reopened.runAuto(v7CanonicalBytes({ ...one, request: alteredRequest }))).toMatchObject(failed('conflict'));
    expect(await reopened.runAuto(v7CanonicalBytes({ ...one, grant: repeatedGrant }))).toMatchObject(failed('conflict'));
    expect(f.counts()).toEqual({ autoEffects: 2, liveEffects: 0, currentReads: reads });
    expect(f.checkpoint()).toEqual(before);
    f.setTime(v7ReceiptRecoveryDeadline(one.request.body.expiresAt));
    expect(await reopened.runAuto(v7CanonicalBytes(one))).toMatchObject(failed('credential_expired'));
    unwrap(await reopened.compact());
    expect((await f.snapshot()).reservations).toEqual([]);
    expect(f.checkpoint()?.receiptDigest).toBe(before?.receiptDigest);
    expect(f.counts().autoEffects).toBe(2);
  }));

  it('preserves untagged live checkpoint bytes and its spend when adding a separately tagged auto reservation', () => trial(async (f) => {
    const journal = await f.init();
    const live = await f.live();
    const legacy = unwrap(await journal.run(live));
    const prior = await f.snapshot();
    const before = f.checkpoint();
    const old = prior.reservations[0];
    expect(old?.mode).toBeUndefined();
    expect(before?.head).toBe(v7Digest('reusable-snapshot', JSON.parse(await readFile(f.statePath, 'utf8'))));
    expect(before?.replayDigest).toBe(v7Digest('reusable-replay', prior.reservations));
    const grant = f.authorize({ binding: { ...f.binding, effect: f.haEffect } });
    const collision = f.deliver(grant, { job: live.intent.body.job });
    expect(await journal.runAuto(v7CanonicalBytes(collision))).toMatchObject(failed('conflict'));
    const next = f.deliver(grant);
    const autoReceipt = unwrap(await journal.runAuto(v7CanonicalBytes(next)));
    const snapshot = await f.snapshot();
    expect(snapshot.reservations).toEqual([old, expect.objectContaining({ mode: 'auto', receipt: autoReceipt })]);
    const restarted = f.controller();
    expect(await restarted.run(await f.live(next.request.body.job))).toMatchObject(failed('conflict'));
    expect(await restarted.run(await f.live(v7Nonce(), next.request.body.nonce))).toMatchObject(failed('conflict'));
    expect(await restarted.runAuto(v7CanonicalBytes(f.deliver(grant, { nonce: next.request.body.nonce })))).toMatchObject(failed('conflict'));
    expect(unwrap(await restarted.run(live))).toEqual(legacy);
    expect(unwrap(await f.openLive(legacy)).outcome).toEqual(outcome);
    expect((await f.openReceipt(legacy)).ok).toBe(false);
    expect(f.checkpoint()?.quotaTotals).toEqual([{ grant: v7SignedDigest(f.liveGrant), spent: 1 }, { grant: v7SignedDigest(grant), spent: 1 }]);
    expect(f.counts()).toMatchObject({ autoEffects: 1, liveEffects: 1 });
  }));

  it('refuses unsigned, noncanonical, cross-mode, write, substituted scope/key and provider-controlled fields at admission', () => trial(async (f) => {
    const journal = await f.init();
    const grant = f.authorize();
    const input = f.deliver(grant);
    const bytes = v7CanonicalBytes(input);
    const live = await f.live();
    expect(await journal.run(input)).toMatchObject(failed('approval_invalid'));
    expect(await journal.runAuto(input)).toMatchObject(failed('approval_invalid'));
    expect(await journal.runAuto(new Uint8Array(v7MaxWireBytes + 1))).toMatchObject(failed('approval_invalid'));
    expect(await journal.runAuto(Buffer.concat([bytes, Buffer.from('\n')]))).toMatchObject(failed('approval_invalid'));
    const { auto, ...liveOnly } = f.ports;
    expect(auto).toBe(f.auto);
    expect(await unwrap(createV7ReusableJournal({ directory: f.directory, scope: f.scope,
      limits: { records: 64, bytes: v7MaxWireBytes } }, liveOnly)).runAuto(bytes)).toMatchObject(failed('approval_invalid'));
    for (const bad of [live, { ...input, grant: f.liveGrant }, { ...input, request: live.intent }, { ...input, provider: 'untrusted' },
      { ...input, grant: { ...grant, body: { ...grant.body, binding: { ...f.binding, mode: 'live' } } } },
      { ...input, grant: { ...grant, body: { ...grant.body, binding: { ...f.binding, mode: 'batch' } } } },
      { ...input, request: { ...input.request, body: { ...input.request.body, mode: 'live' } } },
      { ...input, request: { ...input.request, body: { ...input.request.body, grant: v7Nonce() } } },
      { ...input, grant: v7Sign('auto-read-grant', f.scope.tenant, { ...grant.body,
        binding: { ...f.binding, effect: { ...f.binding.effect, method: 'POST' } } }, f.ownerSign) },
      { ...input, grant: { ...grant, body: { ...grant.body, binding: { ...f.binding, effect: { ...f.binding.effect, path: '/other' } } } } },
      { ...input, grant: { ...grant, body: { ...grant.body, binding: { ...f.binding, effect: { ...f.binding.effect, origin: 'https://other.invalid' } } } } },
      { ...input, grant: { ...grant, body: { ...grant.body, binding: { ...f.binding, effect: { ...f.binding.effect, fields: '*' } } } } },
      { ...input, grant: { ...grant, body: { ...grant.body, binding: { ...f.binding, effect: { ...f.binding.effect, maximumCalls: 2 } } } } },
      { ...input, grant: { ...grant, body: { ...grant.body, binding: { ...f.binding, staticVersion: 2 } } } },
      { ...input, grant: { ...grant, body: { ...grant.body, limit: 0 } } }, { ...input, grant: { ...grant, body: { ...grant.body, limit: 65 } } },
      { ...input, grant: { ...grant, body: { ...grant.body, expiresAt: start + v7IntentMs + 1 } } },
      { ...input, grant: { ...grant, body: { ...grant.body, expiresAt: start } } },
      { ...input, grant: { ...grant, signature: v7Sign('read-grant', f.scope.tenant, grant.body, f.ownerSign).signature } },
      { ...input, request: { ...input.request, signature: v7Sign('job-intent', f.scope.tenant, input.request.body, f.agentSign).signature } },
      ...(['installation', 'tenant', 'pool'] as const).flatMap((key) => [f.deliver(grant, { [key]: randomUUID() }),
        f.deliver(f.signGrant({ ...grant.body, binding: { ...f.binding, [key]: randomUUID() } }))]),
      f.deliver(f.signGrant({ ...grant.body, binding: { ...f.binding, agentReply: Buffer.alloc(91).toString('base64url') } })),
    ]) {
      expect(await journal.runAuto(v7CanonicalBytes(bad))).toMatchObject(failed('approval_invalid'));
      assertNoEffects(f);
    }
    expect(await f.controller({ receiptSigner: f.agentSign }).runAuto(bytes)).toMatchObject(failed('approval_invalid'));
    expect(await f.controller({ decisionRecipient: f.agentSign }).runAuto(bytes)).toMatchObject(failed('approval_invalid'));
    expect(f.checkpoint()).toEqual(journal.genesisCheckpoint);
    assertNoEffects(f);
  }));

  it('rejects a matching signed request when its owner-selected grant is not the independent current pin', () => trial(async (f) => {
    const journal = await f.init();
    const input = f.deliver(f.authorize());
    f.authorize({ limit: 3 });
    expect(await journal.runAuto(v7CanonicalBytes(input))).toMatchObject(failed('conflict'));
    f.revoke();
    expect(await journal.runAuto(v7CanonicalBytes(input))).toMatchObject(failed('conflict'));
    expect(f.checkpoint()).toEqual(journal.genesisCheckpoint);
    assertNoEffects(f);
  }));

  it.each(['admission', 'dispatch'] as const)('checks independently pinned mode, epoch and peer at %s', (stage) => trial(async (f) => {
    const journal = await f.init();
    const grant = f.authorize({ limit: 64 });
    const changes: ((value: Current) => unknown)[] = [
      (value) => ({ ...value, binding: { ...value.binding, epoch: value.binding.epoch + 1 } }),
      (value) => ({ ...value, binding: { ...value.binding, effect: f.haEffect } }),
      (value) => ({ ...value, grant: v7Nonce() }),
      (value) => ({ ...value, binding: { ...value.binding, agentReply: f.binding.executorRecipient } }),
      (value) => ({ ...value, contact: { ...value.contact, expiresAt: 0 } }),
      (value) => ({ ...value, binding: { ...value.binding, mode: 'live' } }),
    ];
    for (const change of changes) {
      const auto = mutateCurrent(f, change, f.counts().currentReads + (stage === 'admission' ? 1 : 2));
      expect(await f.controller({ auto }).runAuto(v7CanonicalBytes(f.deliver(grant)))).toMatchObject(failed('approval_invalid'));
      assertNoEffects(f);
    }
    expect(f.checkpoint()?.generation).toBe(stage === 'admission' ? journal.genesisCheckpoint.generation : changes.length);
  }));

  it('does not debit on unknown time, malformed validity, stale contact, or elapsed contact before reserve', () => trial(async (f) => {
    const journal = await f.init();
    const grant = f.authorize();
    const one = v7CanonicalBytes(f.deliver(grant));
    expect(await f.controller({ trustedClockFloor: () => Number.NaN }).runAuto(one)).toMatchObject(failed('conflict'));
    for (const at of [1, 2, 3]) {
      let calls = 0;
      const auto: Auto = { ...f.auto, monotonicTime: () => ++calls === at ? -1 : 0 };
      expect(await f.controller({ auto }).runAuto(one)).toMatchObject(failed('conflict'));
    }
    for (const contact of [{ issuedAt: start - 1, expiresAt: start + 1 }, { issuedAt: start + 1, expiresAt: start + 2 },
      { issuedAt: start, expiresAt: start + v7DeviceTimeoutMs + 1 }]) {
      expect(await f.controller({ auto: mutateCurrent(f, (value) => ({ ...value, contact })) }).runAuto(one)).toMatchObject(failed('conflict'));
    }
    expect(await journal.runAuto(v7CanonicalBytes(f.deliver(grant, { expiresAt: grant.body.expiresAt + 1 })))).toMatchObject(failed('approval_invalid'));
    const future = f.authorize({ issuedAt: start + 10 });
    expect(await journal.runAuto(v7CanonicalBytes(f.deliver(future)))).toMatchObject(failed('conflict'));
    f.setTime(start + 10);
    expect(await journal.runAuto(v7CanonicalBytes(f.deliver(future, { issuedAt: start + 9 })))).toMatchObject(failed('approval_invalid'));
    f.setTime(start);
    f.authorize();
    let samples = 0;
    const late = f.controller({ trustedClockFloor: () => ++samples === 3 ? start + v7DeviceTimeoutMs : start });
    expect(await late.runAuto(one)).toMatchObject(failed('conflict'));
    expect(f.checkpoint()).toEqual(journal.genesisCheckpoint);
    assertNoEffects(f);
  }));

  it.each(['revoked', 'clock rollback', 'grant expired', 'first contact expired', 'second contact expired', 'no clock'])(
    'makes no provider read after a committed debit when %s', (failure) => trial(async (f) => {
      await f.init();
      const grant = f.authorize(failure === 'grant expired' ? { expiresAt: start + 2 } : {});
      const one = v7CanonicalBytes(f.deliver(grant));
      let samples = 0;
      const stopAtDispatch = f.controller({
        compareAndCommit: async (...args) => {
          const result = await f.ports.compareAndCommit(...args);
          if (failure === 'revoked') f.revoke();
          if (failure === 'grant expired') f.setTime(grant.body.expiresAt);
          if (failure === 'first contact expired') f.setTime(start + v7DeviceTimeoutMs);
          return result;
        },
        auto: failure === 'second contact expired' ? mutateCurrent(f, (value) => ({ ...value,
          contact: { issuedAt: start, expiresAt: start + 1 } }), 2) : f.auto,
        trustedClockFloor: () => {
          const sampled = f.ports.trustedClockFloor();
          samples += 1;
          if (samples === 3 && failure === 'clock rollback') return start + 1;
          if (samples === 4 && failure === 'no clock') return Number.NaN;
          return failure === 'second contact expired' && samples === 5 ? start + 1 : sampled;
        },
      });
      const expected = failure === 'grant expired' ? 'credential_expired' : 'conflict';
      expect(await stopAtDispatch.runAuto(one)).toMatchObject(failed(expected));
      expect(f.checkpoint()).toMatchObject({ generation: 1, receiptSequence: 0, quotaTotals: [{ spent: 1 }] });
      expect(await f.controller().runAuto(one)).toMatchObject(failed('uncertain_outcome'));
      expect((await f.snapshot()).reservations).toMatchObject([{ mode: 'auto', receipt: null }]);
      assertNoEffects(f);
    }));

  it.each([1, 2])('bounds current authority exchange %i and discards a late reply even after restart', (exchange) => trial(async (f) => {
    const journal = await f.init();
    const bytes = v7CanonicalBytes(f.deliver(f.authorize()));
    const entered = latch();
    const release = latch();
    let contacted = 0;
    let observed: AbortSignal | undefined;
    const auto: Auto = { ...f.auto, readVerifiedCurrent: async (...args) => {
      const result = await f.auto.readVerifiedCurrent(...args);
      if (++contacted === exchange) {
        observed = args[2];
        entered.release();
        await release.reached;
      }
      return result;
    } };
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = f.controller({ auto }).runAuto(bytes);
    try {
      await poll(entered, pending);
      await vi.advanceTimersByTimeAsync(v7DeviceTimeoutMs);
      expect(await pending).toMatchObject(failed('conflict'));
      expect(observed?.aborted).toBe(true);
    } finally { release.release(); vi.useRealTimers(); await pending; }
    if (exchange === 1) expect(f.checkpoint()).toEqual(journal.genesisCheckpoint);
    else expect(await f.controller().runAuto(bytes)).toMatchObject(failed('uncertain_outcome'));
    assertNoEffects(f);
  }));

  it('refuses elapsed contact even if its timer callback was not scheduled before a response', () => trial(async (f) => {
    await f.init();
    const bytes = v7CanonicalBytes(f.deliver(f.authorize()));
    let elapsed = 0;
    const auto: Auto = { ...f.auto, monotonicTime: () => elapsed, readVerifiedCurrent: (...args) => {
      elapsed = v7DeviceTimeoutMs;
      return f.auto.readVerifiedCurrent(...args);
    } };
    expect(await f.controller({ auto }).runAuto(bytes)).toMatchObject(failed('conflict'));
    assertNoEffects(f);
  }));

  it('refuses an expired monotone contact after durable reservation despite an unchanged trusted floor sample', () => trial(async (f) => {
    await f.init();
    const bytes = v7CanonicalBytes(f.deliver(f.authorize()));
    let elapsed = 0;
    const journal = f.controller({ auto: { ...f.auto, monotonicTime: () => elapsed }, compareAndCommit: async (...args) => {
      const committed = await f.ports.compareAndCommit(...args);
      elapsed = v7DeviceTimeoutMs;
      return committed;
    } });
    expect(await journal.runAuto(bytes)).toMatchObject(failed('conflict'));
    expect(f.checkpoint()).toMatchObject({ generation: 1, receiptSequence: 0 });
    assertNoEffects(f);
  }));

  it('preserves reserved debits if CAS acknowledgement is lost and refuses a concurrent or capacity-limited restart', () => trial(async (f) => {
    const journal = await f.init(f.controller({}, 2));
    const grant = f.authorize();
    const bytes = v7CanonicalBytes(f.deliver(grant));
    const other = v7CanonicalBytes(f.deliver(grant));
    const entered = latch();
    const release = latch();
    const cut = f.controller({ compareAndCommit: async (...args) => {
      unwrap(await f.ports.compareAndCommit(...args));
      entered.release();
      await release.reached;
      return refusal();
    } });
    const pending = cut.runAuto(bytes);
    try {
      await poll(entered, pending);
      expect(await journal.runAuto(other)).toMatchObject(failed('conflict'));
      expect(f.checkpoint()).toMatchObject({ generation: 1, receiptSequence: 0 });
      assertNoEffects(f);
    } finally { release.release(); await pending; }
    expect(await pending).toMatchObject(failed('uncertain_outcome'));
    expect(await f.controller({}, 2).runAuto(other)).toMatchObject(failed('conflict'));
    expect(await f.controller().runAuto(bytes)).toMatchObject(failed('uncertain_outcome'));
    assertNoEffects(f);
  }));

  it('rejects missing continuity and detects a mode tag modification without reading again', () => trial(async (f) => {
    const bytes = v7CanonicalBytes(f.deliver(f.authorize()));
    expect(await f.controller().runAuto(bytes)).toMatchObject(failed('uncertain_outcome'));
    const journal = await f.init();
    unwrap(await journal.runAuto(bytes));
    const state = await f.snapshot();
    await writeFile(f.statePath, v7CanonicalBytes({ ...state, reservations: state.reservations.map((entry) => ({ ...entry, mode: 'live' })) }));
    expect(await f.controller().runAuto(bytes)).toMatchObject(failed('uncertain_outcome'));
    expect(f.counts()).toMatchObject({ autoEffects: 1, liveEffects: 0 });
  }));

  it('replays the original sealed receipt when receipt CAS committed but its acknowledgement was lost', () => trial(async (f) => {
    await f.init();
    const bytes = v7CanonicalBytes(f.deliver(f.authorize()));
    const journal = f.controller({ compareAndCommit: async (before, after) => {
      const committed = await f.ports.compareAndCommit(before, after);
      return after.receiptSequence > before.receiptSequence ? refusal() : committed;
    } });
    expect(await journal.runAuto(bytes)).toMatchObject(failed('uncertain_outcome'));
    const saved = required((await f.snapshot()).reservations[0]);
    const checkpoint = f.checkpoint();
    f.revoke();
    expect(unwrap(await f.controller().runAuto(bytes))).toEqual(saved.receipt);
    expect(f.checkpoint()).toEqual(checkpoint);
    expect(f.counts()).toMatchObject({ autoEffects: 1, liveEffects: 0, currentReads: 2 });
  }));

  it.each(['missing outcome', 'wrong projection', 'expired result', 'unknown result time', 'unconfirmed receipt'])(
    'never tries a second provider read after %s', (failure) => trial(async (f) => {
      await f.init();
      const bytes = v7CanonicalBytes(f.deliver(f.authorize()));
      const controller = f.controller({
        auto: { ...f.auto, performRead: async (...args) => {
          const result = await f.auto.performRead(...args);
          if (failure === 'missing outcome') return refusal();
          if (failure === 'expired result') f.setTime(args[1].at);
          if (failure === 'unknown result time') f.setTime(Number.NaN);
          if (failure === 'wrong projection') return ok({ status: 'ok', projection: { status: 'healthy', count: 1 } } as const);
          return result;
        } },
        compareAndCommit: async (before, after) => {
          if (failure === 'unconfirmed receipt' && after.receiptSequence > before.receiptSequence) return refusal();
          return f.ports.compareAndCommit(before, after);
        },
      });
      const result = await controller.runAuto(bytes);
      expect(result).toMatchObject(failed('uncertain_outcome'));
      if (failure === 'unknown result time') f.setTime(start);
      expect(await f.controller().runAuto(bytes)).toMatchObject(failed('uncertain_outcome'));
      expect(v7AutoOutcomeSchema.safeParse({ status: 'failed' }).success).toBe(true);
      expect(f.counts()).toMatchObject({ autoEffects: 1, liveEffects: 0 });
    }));
});
