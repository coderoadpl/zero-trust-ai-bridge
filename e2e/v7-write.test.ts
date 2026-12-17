import { randomBytes, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { openV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7NewKey, v7PrivateKey, v7Sign, v7SignedDigest, v7Verify } from '#adapters/crypto/v7-credentials.ts';
import { createV7ReusableJournal, type V7ReusableCheckpoint, type V7ReusableJournalPorts } from '#adapters/crypto/v7-reusable-journal.ts';
import { v7DeviceTimeoutMs, v7ReceiptRecoveryDeadline } from '#core/contract/v7-approval.ts';
import { v7AutoGrantSchema } from '#core/contract/v7-auto-read.ts';
import { type v7LiveWriteDeliverySchema, v7LiveWriteReceiptSchema } from '#core/contract/v7-live-write.ts';
import { v7CompiledStatusRead, v7FixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7Base64url, v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { conflict } from '#core/domain/errors.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';
import type { V7KeyPurpose } from '#core/domain/v7-identity.ts';

const start = 3_000_000;
const digest = () => randomBytes(32).toString('base64url');
const unavailable = () => err(conflict('Fixture evidence unavailable'));
const failed = (code: string) => ({ ok: false, error: { code } });
const invalid = failed('approval_invalid');
const uncertain = failed('uncertain_outcome');
const collision = failed('conflict');
const unpack = <T>(result: Result<T, { code: string }>): T => {
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
const key = (tenant: string, purpose: V7KeyPurpose) => {
  const { pub, priv } = v7NewKey(tenant, purpose);
  const signing = v7PrivateKey(tenant, purpose, priv, pub);
  if (!signing) throw new Error('Missing fixture key');
  return { pub, signing };
};
const time = z.int().nonnegative();
const hash = v7DigestSchema;
const checkpoint = z.strictObject({ format: z.literal(7), kind: z.literal('fixture-checkpoint'), signature: v7Base64url(64),
  body: z.strictObject({ scope: z.strictObject({ installation: uuidSchema, tenant: uuidSchema, pool: uuidSchema }),
    generation: time, previous: hash.nullable(), head: hash, floor: time, receiptSequence: time, receiptDigest: hash,
    quotaTotals: z.array(z.strictObject({ grant: hash, spent: time })), quotaDigest: hash, replayDigest: hash }) });
const localState = z.looseObject({ reservations: z.array(z.looseObject({ mode: z.string(), coordinates: z.unknown(), receipt: z.unknown() })) });

type Write = NonNullable<V7ReusableJournalPorts['write']>;
type Delivery = z.infer<typeof v7LiveWriteDeliverySchema>;
type Intent = Delivery['intent']['body'];
type Decision = Delivery['decision']['body'];
type Binding = Intent['binding'];
type Effect = Binding['effect'];
const wire = v7CanonicalBytes;
const latch = () => {
  let release = () => {};
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
};

const setup = async (directory: string) => {
  const base = join(directory, 'executor');
  await mkdir(base, { mode: 0o700 });
  const scope = { installation: randomUUID(), tenant: randomUUID(), pool: randomUUID() };
  const { tenant } = scope;
  const caller = key(tenant, 'agent-signing');
  const audience = key(tenant, 'agent-reply');
  const executor = key(tenant, 'executor-signing');
  const owner = key(tenant, 'owner-signing');
  const verifier = key(tenant, 'owner-signing');
  const checkpointPath = join(directory, 'independent-checkpoint.json');
  const readCheckpoint = async () => {
    const saved = checkpoint.parse(JSON.parse(await readFile(checkpointPath, 'utf8')));
    return v7Verify(saved, tenant, 'owner-signing', verifier.pub) ? ok(saved.body) : unavailable();
  };
  const saveCheckpoint = (body: V7ReusableCheckpoint) => writeFile(checkpointPath,
    wire(v7Sign('fixture-checkpoint', tenant, body, verifier.signing)), { mode: 0o600 });
  const readLatestAuthenticated = vi.fn<V7ReusableJournalPorts['readLatestAuthenticated']>(readCheckpoint);
  const compareAndCommit = vi.fn<V7ReusableJournalPorts['compareAndCommit']>(async (before, after) => {
    const current = await readCheckpoint();
    if (!current.ok || !Buffer.from(wire(before)).equals(wire(current.value)) ||
      after.generation !== before.generation + 1 || after.previous !== before.head || after.floor < before.floor) return unavailable();
    await saveCheckpoint(after);
    return ok(true);
  });
  const limits = { bytes: v7MaxWireBytes, records: 64 };
  let now = start;
  let fixtureState = { enabled: false, revision: 1 };
  const stateDigest = () => v7Digest('live-write-fixture-state', fixtureState);
  const makeEffect = (enabled = true): Effect => {
    const body = { enabled };
    return { profile: 'fixture.switch.set.v1', method: 'POST', origin: 'https://switch.fixture.invalid', path: '/v1/switch',
      body, bodyDigest: v7Digest('live-write-body', body), precondition: 'if-state-digest-matches', stateDigest: stateDigest() };
  };
  const effectLedger: Effect[] = [];
  const post: Write['compareAndPostFixture'] = (effect, deadline) => {
    expect(Object.isFrozen(effect)).toBe(true);
    expect(Object.isFrozen(effect.body)).toBe(true);
    if (now >= deadline.at || effect.stateDigest !== stateDigest()) return Promise.resolve(unavailable());
    fixtureState = { ...effect.body, revision: fixtureState.revision + 1 };
    effectLedger.push(effect);
    return Promise.resolve(ok({ status: 'applied' }));
  };
  const compareAndPostFixture = vi.fn(post);
  const baseBinding = { ...scope, mode: 'live-write', policy: digest(), epoch: 1, grant: digest(), limit: 3,
    grantExpiresAt: start + 600_000, agent: randomUUID(), credential: randomUUID(), agentSigning: caller.pub, agentReply: audience.pub,
    ownerSigning: owner.pub, executor: randomUUID(), executorSigning: executor.pub } as const;
  const pins = new Map<string, { binding: Binding; nonce: string }>();
  const current = (binding: Binding) => ({ binding, authorityExpiresAt: now + v7DeviceTimeoutMs,
    contact: { issuedAt: now, expiresAt: now + v7DeviceTimeoutMs } });
  const readVerifiedCurrent = vi.fn<Write['readVerifiedCurrent']>((requestScope, { grant, job, nonce }) => {
    expect(requestScope).toEqual(scope);
    const pin = pins.get(job);
    if (!pin || pin.nonce !== nonce || pin.binding.grant !== grant) return Promise.resolve(unavailable());
    return Promise.resolve(ok(current({ ...pin.binding, effect: { ...pin.binding.effect, stateDigest: stateDigest() } })));
  });
  const write = { readVerifiedCurrent, compareAndPostFixture };
  const ports: V7ReusableJournalPorts = { readLatestAuthenticated, compareAndCommit, trustedClockFloor: () => now,
    readVerifiedCurrent: () => Promise.resolve(unavailable()), performApprovedRead: () => Promise.resolve(unavailable()),
    decisionRecipient: key(tenant, 'executor-recipient').signing, receiptSigner: executor.signing };
  const reopen = (overrides: Partial<V7ReusableJournalPorts> = {}, settings: Partial<typeof limits> = {}, enableWrite = true) =>
    unpack(createV7ReusableJournal({ directory: base, scope, limits: { ...limits, ...settings } },
      { ...ports, ...(enableWrite ? { write } : {}), ...overrides }));
  const init = async () => {
    const journal = reopen();
    await saveCheckpoint(journal.genesisCheckpoint);
    unpack(await journal.initialize());
    return journal;
  };
  const signIntent = <Body>(body: Body, signer = caller.signing) => v7Sign('live-write-intent', tenant, body, signer);
  const approve = (intent: unknown, change: Partial<Decision> = {}, signer = owner.signing) =>
    v7Sign('live-write-decision', tenant, { intent: v7Digest('live-write-intent-wire', intent), decisionId: digest(),
      issuedAt: now, expiresAt: now + 5_000, ...change }, signer);
  const request = (binding: Partial<Binding> = {}, intent: Partial<Omit<Intent, 'binding'>> = {}, decision: Partial<Decision> = {}) => {
    const signed = signIntent({ binding: { ...baseBinding, effect: makeEffect(), ...binding }, job: digest(), nonce: digest(),
      issuedAt: now, expiresAt: now + 20_000, ...intent });
    pins.set(signed.body.job, { binding: signed.body.binding, nonce: signed.body.nonce });
    return { intent: signed, decision: approve(signed, decision) };
  };
  const autoRead = () => {
    const { mode: live, ...profile } = v7CompiledStatusRead;
    expect(live).toBe('live');
    const binding = { ...scope, mode: 'auto', roster: digest(), epoch: baseBinding.epoch, secret: randomUUID(), staticVersion: 1,
      ownerSigning: owner.pub, executor: baseBinding.executor, executorSigning: executor.pub,
      executorRecipient: ports.decisionRecipient.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
      agent: baseBinding.agent, credential: baseBinding.credential, agentSigning: caller.pub, agentReply: audience.pub,
      effect: { ...profile, peer: { name: v7FixturePeerName, address: '127.0.0.1', caSha256: digest(), spki: digest(), port: 4321 },
        profile: 'fixture.status.v1' } } as const;
    const interval = { issuedAt: start, expiresAt: start + 5_000 };
    const grant = v7AutoGrantSchema.parse(v7Sign('auto-read-grant', tenant, { binding, ...interval, limit: 1 }, owner.signing));
    const grantId = v7SignedDigest(grant);
    const auto: NonNullable<V7ReusableJournalPorts['auto']> = {
      monotonicTime: () => performance.now(),
      readVerifiedCurrent: () => Promise.resolve(ok({ binding, grant: grantId, authorityExpiresAt: start + v7DeviceTimeoutMs,
        contact: { issuedAt: now, expiresAt: now + v7DeviceTimeoutMs } })),
      performRead: vi.fn(() => Promise.resolve(ok({ status: 'ok', projection: { upstreamStatus: 200, available: true } } as const))),
    };
    const deliver = (job = digest(), nonce = digest()) => wire({ grant, request: v7Sign('auto-read-request', tenant,
      { ...scope, mode: 'auto', grant: grantId, ...interval, job, nonce }, caller.signing) });
    return { auto, deliver };
  };
  const open = (receipt: Parameters<typeof openV7Approval>[0], recipient = audience.signing) =>
    openV7Approval(receipt, 'receipt', tenant, v7LiveWriteReceiptSchema, { purpose: 'executor-signing', spki: executor.pub }, recipient);
  return { baseBinding, effectLedger, post, write, compareAndCommit, readLatestAuthenticated, init, reopen,
    request, signIntent, approve, current, open, autoRead, makeEffect, executor, readCheckpoint, saveCheckpoint,
    snapshot: async () => localState.parse(JSON.parse(await readFile(join(base, 'reusable-journal.json'), 'utf8'))),
    setTime: (value: number) => { now = value; }, raceState: () => { fixtureState = { ...fixtureState, revision: fixtureState.revision + 1 }; } };
};

type Fixture = Awaited<ReturnType<typeof setup>>;
const trial = async (scenario: (fixture: Fixture) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-write-'));
  try { await scenario(await setup(directory)); }
  finally { await rm(directory, { recursive: true, force: true }); }
};
const calls = (f: Fixture, attemptCount: number, effectCount = attemptCount) => {
  expect(f.write.compareAndPostFixture).toHaveBeenCalledTimes(attemptCount);
  expect(f.effectLedger).toHaveLength(effectCount);
};

describe('v7 exact-effect live-write', () => {
  it('projects one encrypted executor receipt for the exact decision, with no inherited session authority', () => trial(async (f) => {
    const journal = await f.init();
    const session = randomUUID();
    const input = f.request({ session });
    const sealed = unpack(await journal.runWrite(wire(input)));
    const signed = unpack(await f.open(sealed));
    const { binding, job, nonce } = input.intent.body;
    const before = journal.genesisCheckpoint;
    expect(signed.body).toEqual({ installation: binding.installation, tenant: binding.tenant, pool: binding.pool,
      mode: 'live-write', policy: binding.policy, epoch: binding.epoch, grant: binding.grant, job, nonce,
      intent: input.decision.body.intent, decisionId: input.decision.body.decisionId, effect: v7Digest('live-write-effect', binding.effect),
      session, sequence: 1, previous: before.receiptDigest, signedAt: start, outcome: { status: 'applied' } });
    expect(v7Verify(signed, binding.tenant, 'executor-signing', f.executor.pub)).toBe(true);
    expect((await f.open(sealed, key(binding.tenant, 'agent-reply').signing)).ok).toBe(false);
    const state = await f.snapshot();
    expect(state.reservations).toHaveLength(1);
    const [entry] = state.reservations;
    expect(entry).toMatchObject({ mode: 'live-write', receipt: sealed });
    const head = unpack(await f.readCheckpoint());
    expect(head.receiptDigest).toBe(v7Digest('reusable-live-write-receipt-link', { previous: before.receiptDigest,
      receiptSequence: 1, coordinates: entry?.coordinates, receipt: sealed }));
    expect(head.quotaTotals).toEqual([{ grant: binding.grant, spent: 1 }]);
    expect(unpack(await f.reopen().runWrite(wire(input)))).toEqual(sealed);
    const next = f.request({ session, effect: f.makeEffect(false) });
    expect(await f.reopen().runWrite(wire({ ...next, decision: input.decision }))).toMatchObject(invalid);
    const { session: dropped, ...withoutSession } = binding;
    expect(dropped).toBe(session);
    const changed = f.signIntent({ ...input.intent.body, binding: withoutSession });
    expect(await f.reopen().runWrite(wire({ intent: changed, decision: input.decision }))).toMatchObject(invalid);
    calls(f, 1);
    const second = unpack(await f.reopen().runWrite(wire(next)));
    expect(unpack(await f.open(second)).body).toMatchObject({ sequence: 2, previous: head.receiptDigest, session });
    expect(unpack(await f.readCheckpoint()).quotaTotals).toEqual([{ grant: binding.grant, spent: 2 }]);
    expect(unpack(await f.reopen().runWrite(wire(input)))).toEqual(sealed);
    calls(f, 2);
  }));

  it('keeps auto-read and live-write replay distinct in the same authenticated checkpoint', () => trial(async (f) => {
    await f.init();
    const { auto, deliver } = f.autoRead();
    const journal = f.reopen({ auto });
    const autoJob = digest();
    const autoNonce = digest();
    const read = deliver(autoJob, autoNonce);
    const readReceipt = unpack(await journal.runAuto(read));
    const readEntry = (await f.snapshot()).reservations[0];
    expect(await journal.runWrite(wire(f.request({}, { job: autoJob })))).toMatchObject(collision);
    expect(await journal.runWrite(wire(f.request({}, { nonce: autoNonce })))).toMatchObject(collision);
    const write = f.request();
    const writeReceipt = unpack(await journal.runWrite(wire(write)));
    expect(await journal.runAuto(deliver(write.intent.body.job))).toMatchObject(collision);
    expect(await journal.runAuto(deliver(digest(), write.intent.body.nonce))).toMatchObject(collision);
    const reopened = f.reopen({ auto });
    expect(unpack(await reopened.runAuto(read))).toEqual(readReceipt);
    expect(unpack(await reopened.runWrite(wire(write)))).toEqual(writeReceipt);
    expect((await f.snapshot()).reservations).toEqual([readEntry, expect.objectContaining({ mode: 'live-write' })]);
    expect(auto.performRead).toHaveBeenCalledTimes(1);
    calls(f, 1);
  }));

  it('rejects noncanonical, unsupported and state-unguarded shapes before authority or debit', () => trial(async (f) => {
    const journal = await f.init();
    const input = f.request();
    const { body } = input.intent;
    const { effect } = body.binding;
    const alteredEffects = [{ method: 'GET' }, { origin: 'https://other.invalid' }, { path: '/different' }, { profile: 'other' },
      { body: { enabled: true, raw: true } }, { stateDigest: null }, { precondition: 'none' }];
    const alteredBindings = [...alteredEffects.map((patch) => ({ ...body.binding, effect: { ...effect, ...patch } })),
      { ...body.binding, mode: 'auto' }];
    const alteredInputs = alteredBindings.map((binding) => {
      const intent = f.signIntent({ ...body, binding });
      return wire({ intent, decision: f.approve(intent) });
    });
    for (const candidate of [input, Buffer.from(` ${Buffer.from(wire(input)).toString()}`), wire({ intent: input.intent }),
      wire({ ...input, decision: { ...input.decision, kind: 'decision' } }), ...alteredInputs]) {
      expect(await journal.runWrite(candidate)).toMatchObject(invalid);
    }
    expect(await f.reopen({}, {}, false).runWrite(wire(input))).toMatchObject(invalid);
    expect(await journal.runAuto(wire(input))).toMatchObject(invalid);
    expect(await journal.run(input)).toMatchObject(invalid);
    expect(f.write.readVerifiedCurrent).not.toHaveBeenCalled();
    expect(f.compareAndCommit).not.toHaveBeenCalled();
    calls(f, 0);
  }));

  it('rejects validly signed substitutions against independent pins, not just signatures', () => trial(async (f) => {
    const journal = await f.init();
    const original = f.request();
    const { body } = original.intent;
    const { binding } = body;
    for (const patch of [{ effect: f.makeEffect(false) }, { effect: { ...binding.effect, stateDigest: digest() } },
      { effect: { ...binding.effect, bodyDigest: digest() } }, { installation: randomUUID() }, { tenant: randomUUID() },
      { pool: randomUUID() }, { agent: randomUUID() }, { credential: randomUUID() }, { executor: randomUUID() },
      { grant: digest() }, { limit: 2 }, { grantExpiresAt: start + 40_000 }, { policy: digest() }, { epoch: 2 }, { session: randomUUID() },
      { agentReply: key(binding.tenant, 'agent-reply').pub }]) {
      const intent = f.signIntent({ ...body, binding: { ...binding, ...patch } });
      const result = await journal.runWrite(wire({ intent, decision: f.approve(intent) }));
      expect(result.ok, JSON.stringify(patch)).toBe(false);
    }
    const otherOwner = key(binding.tenant, 'owner-signing');
    const otherCaller = key(binding.tenant, 'agent-signing');
    const otherExecutor = key(binding.tenant, 'executor-signing');
    const ownKeys = f.signIntent({ ...body, binding: { ...binding, ownerSigning: otherOwner.pub, agentSigning: otherCaller.pub } }, otherCaller.signing);
    expect(await journal.runWrite(wire({ intent: ownKeys, decision: f.approve(ownKeys, {}, otherOwner.signing) }))).toMatchObject(invalid);
    const forgedIntent = f.signIntent(body, otherCaller.signing);
    expect(await journal.runWrite(wire({ intent: forgedIntent, decision: f.approve(forgedIntent) }))).toMatchObject(invalid);
    expect(await journal.runWrite(wire({ ...original, decision: f.approve(original.intent, {}, otherOwner.signing) }))).toMatchObject(invalid);
    expect(await f.reopen({ receiptSigner: otherExecutor.signing }).runWrite(wire(original))).toMatchObject(invalid);
    const invalidSpki = Buffer.alloc(91).toString('base64url');
    expect(await journal.runWrite(wire(f.request({ agentReply: invalidSpki })))).toMatchObject(invalid);
    f.write.readVerifiedCurrent.mockResolvedValueOnce(ok({ binding }));
    expect(await journal.runWrite(wire(original))).toMatchObject(invalid);
    expect(f.compareAndCommit).not.toHaveBeenCalled();
    calls(f, 0);
  }));

  it('checks time, authority and state both before the debit and again before dispatch', () => trial(async (f) => {
    const journal = await f.init();
    const short = f.request({}, {}, { expiresAt: start + 1 });
    f.setTime(start + 1);
    expect(await journal.runWrite(wire(short))).toMatchObject(invalid);
    f.setTime(0);
    expect(await journal.runWrite(wire(short))).toMatchObject(collision);
    f.setTime(start);
    expect(await journal.runWrite(wire(f.request({ grantExpiresAt: start + 1 })))).toMatchObject(invalid);
    expect(await journal.runWrite(wire(f.request({}, {}, { issuedAt: start - 1 })))).toMatchObject(invalid);
    const input = f.request();
    const observe = f.current(input.intent.body.binding);
    f.write.readVerifiedCurrent.mockResolvedValueOnce(ok({ ...observe, contact: { ...observe.contact, issuedAt: start - 1 } }));
    expect(await journal.runWrite(wire(input))).toMatchObject(invalid);
    f.write.readVerifiedCurrent.mockResolvedValueOnce(ok({ ...observe, authorityExpiresAt: start }));
    expect(await journal.runWrite(wire(input))).toMatchObject(invalid);
    expect(f.compareAndCommit).not.toHaveBeenCalled();
    f.write.readVerifiedCurrent.mockResolvedValueOnce(ok(observe)).mockResolvedValueOnce(ok({ ...observe,
      binding: { ...input.intent.body.binding, policy: digest() } }));
    expect(await journal.runWrite(wire(input))).toMatchObject(uncertain);
    const next = f.request({}, {}, { expiresAt: start + 1 });
    const save = f.compareAndCommit.getMockImplementation();
    f.compareAndCommit.mockImplementationOnce(async (before, after) => {
      const committed = await save?.(before, after);
      f.setTime(start + 1);
      return committed ?? unavailable();
    });
    expect(await f.reopen().runWrite(wire(next))).toMatchObject(uncertain);
    expect(unpack(await f.readCheckpoint()).quotaTotals).toEqual([{ grant: f.baseBinding.grant, spent: 2 }]);
    calls(f, 0);
  }));

  it('does not call the fixture if the pinned state changed after the debit', () => trial(async (f) => {
    const journal = await f.init();
    const input = f.request();
    f.compareAndCommit.mockImplementationOnce(async (_before, after) => {
      await f.saveCheckpoint(after);
      f.raceState();
      return ok(true);
    });
    expect(await journal.runWrite(wire(input))).toMatchObject(uncertain);
    expect(await f.reopen().runWrite(wire(input))).toMatchObject(uncertain);
    expect(unpack(await f.readCheckpoint()).quotaTotals).toEqual([{ grant: f.baseBinding.grant, spent: 1 }]);
    calls(f, 0);
  }));

  it('enforces the precondition at the fixture boundary even after the second current-state check', () => trial(async (f) => {
    const journal = await f.init();
    const input = f.request();
    f.write.compareAndPostFixture.mockImplementationOnce((effect, deadline) => {
      f.raceState();
      return f.post(effect, deadline);
    });
    expect(await journal.runWrite(wire(input))).toMatchObject(uncertain);
    expect(await f.reopen().runWrite(wire(input))).toMatchObject(uncertain);
    calls(f, 1, 0);
  }));

  it('never sends after a confirmed reservation whose acknowledgement or next authority observation was lost', () => trial(async (f) => {
    const journal = await f.init();
    const input = f.request();
    f.compareAndCommit.mockImplementationOnce(async (_before, after) => {
      await f.saveCheckpoint(after);
      return unavailable();
    });
    expect(await journal.runWrite(wire(input))).toMatchObject(uncertain);
    expect(await f.reopen().runWrite(wire(input))).toMatchObject(uncertain);
    const next = f.request();
    f.write.readVerifiedCurrent.mockResolvedValueOnce(ok(f.current(next.intent.body.binding))).mockRejectedValueOnce(new Error('Stopped before issue'));
    expect(await f.reopen().runWrite(wire(next))).toMatchObject(uncertain);
    expect(await f.reopen().runWrite(wire(next))).toMatchObject(uncertain);
    expect((await f.snapshot()).reservations.map(({ receipt }) => receipt)).toEqual([null, null]);
    expect(unpack(await f.readCheckpoint()).quotaTotals).toEqual([{ grant: f.baseBinding.grant, spent: 2 }]);
    calls(f, 0);
  }));

  it('never resends after the effect happened but the provider response was lost', () => trial(async (f) => {
    const journal = await f.init();
    const input = f.request();
    f.write.compareAndPostFixture.mockImplementationOnce(async (effect, deadline) => {
      unpack(await f.post(effect, deadline));
      throw new Error('Stopped after fixture state transition');
    });
    expect(await journal.runWrite(wire(input))).toMatchObject(uncertain);
    expect(await f.reopen().runWrite(wire(input))).toMatchObject(uncertain);
    expect((await f.snapshot()).reservations[0]?.receipt).toBeNull();
    calls(f, 1);
  }));

  it.each([true, false])('never sends again after losing the receipt CAS acknowledgement (committed=%s)', (committed) => trial(async (f) => {
    const journal = await f.init();
    const input = f.request();
    f.write.compareAndPostFixture.mockImplementationOnce((effect, deadline) => {
      f.compareAndCommit.mockImplementationOnce(async (_before, after) => {
        if (committed) await f.saveCheckpoint(after);
        return unavailable();
      });
      return f.post(effect, deadline);
    });
    expect(await journal.runWrite(wire(input))).toMatchObject(uncertain);
    const stored = (await f.snapshot()).reservations[0]?.receipt;
    expect(stored).not.toBeNull();
    const reopened = await f.reopen().runWrite(wire(input));
    if (committed) expect(unpack(reopened)).toEqual(stored);
    else expect(reopened).toMatchObject(uncertain);
    calls(f, 1);
  }));

  it('fences racing and substituted jobs, nonces and decision IDs without double spending', () => trial(async (f) => {
    const journal = await f.init();
    const first = f.request();
    const entered = latch();
    const release = latch();
    f.write.compareAndPostFixture.mockImplementationOnce(async (effect, deadline) => {
      entered.release();
      await release.promise;
      return f.post(effect, deadline);
    });
    const inFlight = journal.runWrite(wire(first));
    try {
      await Promise.race([entered.promise, inFlight.then(() => { throw new Error('Write stopped before its boundary'); })]);
      expect(await f.reopen().runWrite(wire(first))).toMatchObject(collision);
      calls(f, 1, 0);
    } finally {
      release.release();
      await inFlight;
    }
    const sealed = unpack(await inFlight);
    expect(unpack(await f.reopen().runWrite(wire(first)))).toEqual(sealed);
    const receipt = unpack(await f.open(sealed));
    expect(receipt.body).not.toHaveProperty('session');
    const { job, nonce } = first.intent.body;
    const { decisionId } = first.decision.body;
    const variant = { ...first, decision: f.approve(first.intent, { decisionId }) };
    expect(await f.reopen().runWrite(wire(variant))).toMatchObject(collision);
    const alternate = f.request({}, { job });
    expect(await f.reopen().runWrite(wire(alternate))).toMatchObject(collision);
    const later = f.request({}, { nonce });
    expect(await f.reopen().runWrite(wire(later))).toMatchObject(collision);
    const reused = f.request({}, {}, { decisionId });
    expect(await f.reopen().runWrite(wire(reused))).toMatchObject(collision);
    expect(unpack(await f.readCheckpoint()).quotaTotals).toEqual([{ grant: f.baseBinding.grant, spent: 1 }]);
    calls(f, 1);
  }));

  it('keeps spend and the decision tombstone across compaction, then refuses the expired decision', () => trial(async (f) => {
    const journal = await f.init();
    const first = f.request({ limit: 1, grantExpiresAt: start + 600_000_000 });
    unpack(await journal.runWrite(wire(first)));
    const expires = v7ReceiptRecoveryDeadline(first.intent.body.expiresAt);
    f.setTime(expires);
    const tight = f.reopen({}, { records: 2 });
    unpack(await tight.compact());
    expect(await tight.runWrite(wire(first))).toMatchObject(failed('credential_expired'));
    expect(await tight.runWrite(wire(f.request({ limit: 1, grantExpiresAt: first.intent.body.binding.grantExpiresAt })))).toMatchObject(collision);
    const newGrant = { grant: digest(), limit: 1, grantExpiresAt: expires + 60_000 };
    const consumed = f.request(newGrant, {}, { decisionId: first.decision.body.decisionId });
    expect(await f.reopen().runWrite(wire(consumed))).toMatchObject(collision);
    expect(await tight.runWrite(wire(f.request(newGrant)))).toMatchObject(collision);
    expect((await f.snapshot()).reservations).toHaveLength(1);
    f.setTime(first.intent.body.binding.grantExpiresAt);
    unpack(await tight.compact());
    expect((await f.snapshot()).reservations).toHaveLength(0);
    expect(await tight.runWrite(wire(first))).toMatchObject(invalid);
    calls(f, 1);
  }));

  it('does not seal unprojected results or receipts with a regressed clock', () => trial(async (f) => {
    const journal = await f.init();
    const first = f.request();
    f.write.compareAndPostFixture.mockImplementationOnce(async (effect, deadline) => {
      const actual = unpack(await f.post(effect, deadline));
      return ok({ ...actual, rawProvider: 'private' });
    });
    expect(await journal.runWrite(wire(first))).toMatchObject(uncertain);
    const next = f.request({}, {}, {});
    f.write.compareAndPostFixture.mockImplementationOnce(async (effect, deadline) => {
      const result = await f.post(effect, deadline);
      f.setTime(start - 1);
      return result;
    });
    expect(await journal.runWrite(wire(next))).toMatchObject(uncertain);
    f.setTime(start);
    expect(await f.reopen().runWrite(wire(first))).toMatchObject(uncertain);
    expect(await f.reopen().runWrite(wire(next))).toMatchObject(uncertain);
    expect((await f.snapshot()).reservations.map(({ receipt }) => receipt)).toEqual([null, null]);
    calls(f, 2);
  }));
});
