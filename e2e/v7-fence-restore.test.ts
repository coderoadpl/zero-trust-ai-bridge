import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createV7AuthorityFence, type V7AuthorityFencePorts } from '#adapters/crypto/v7-fence-restore.ts';
import { isV7FileError, replaceV7Bytes, withV7Lock, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { v7IntentMs, v7ReviewMs } from '#core/contract/v7-approval.ts';
import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { ok, type Result } from '#core/domain/result.ts';

const start = 1_000_000;
const day = 24 * 60 * 60_000;
const sha = (data: Uint8Array) => createHash('sha256').update(data).digest('base64url');
const digest = (kind: string, value: unknown) => sha(v7CanonicalBytes([v7Protocol, kind, value]));
const id = (value: string) => digest('fence-fixture', value);
const json = (bytes: Uint8Array): unknown => JSON.parse(Buffer.from(bytes).toString('utf8'));
const unwrap = <T>(result: Result<T, unknown>): T => {
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
};
const expectError = (result: unknown, code: string) => { expect(result).toMatchObject({ ok: false, error: { code } }); };
const expectRebuild = (result: unknown) => { expect(result).toMatchObject({ ok: false, error: { code: 'reauth_required', details: 'rebuild-reissue' } }); };
const keypair = () => {
  const key = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { spki: key.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'), privateKey: key.privateKey };
};
const rolePair = () => ({ executor: keypair(), writer: keypair() });
const bodyOf = (wire: Uint8Array) => z.object({ body: z.unknown() }).parse(json(wire)).body;
const headID = (wire: Uint8Array) => digest('authority-head', bodyOf(wire));
const detail = z.object({ sequence: z.number(), scope: z.object({ installation: z.string(), pool: z.string(), rootGeneration: z.number() }),
  roles: z.object({ executor: z.string(), writer: z.string() }), epoch: z.number(), policy: z.string(), namespace: z.string(),
  previous: z.string().nullable(), clockFloor: z.number(), retireAfter: z.number(),
  lease: z.object({ grant: z.string(), expiresAt: z.number() }), jobs: z.array(z.object({ id: z.string(), challenge: z.unknown() })),
  journal: z.object({ watermark: z.number(), digest: z.string(), spent: z.number() }),
  receipts: z.array(z.object({ sequence: z.number(), digest: z.string() })), restore: z.string().nullable() });
const readBytes = (file: string) => readFile(file).catch((error: unknown) => {
  if (isV7FileError(error, 'ENOENT')) return undefined;
  throw error;
});
const readRequired = (file: string) => readFile(file);
const writeBytes = async (dir: string, name: string, bytes: Uint8Array) => unwrap(await replaceV7Bytes(dir, name, bytes, () => Promise.resolve(ok(true))));
const writeJson = async (dir: string, name: string, value: unknown) => unwrap(await writeV7File(dir, name, value));
const signal = () => {
  let release: () => void = () => { throw new Error('Uninitialized signal'); };
  const waiting = new Promise<void>((resolve) => { release = () => { resolve(); }; });
  return { waiting, release: () => { release(); } };
};
type Head = Parameters<V7AuthorityFencePorts['restore']['stageWithoutIngressOrWorkers']>[0]['successor'];
type Material = Parameters<V7AuthorityFencePorts['restore']['authenticateOfflineMaterials']>[0];
type RolePair = ReturnType<typeof rolePair>;

const fixture = async (dir: string, leaseLength = day, drainMs = 25) => {
  const path = (name: string) => join(dir, name);
  const oldSeat = path('original');
  const cleanSeat = path('customer');
  const ownerDir = path('owner');
  const independentDir = path('independent');
  const kitDir = path('kit');
  const backupDir = path('separate-backup');
  const archiveDir = path('customer-archive');
  const receiptsDir = path('sealed-history');
  for (const dir of [oldSeat, cleanSeat, ownerDir, independentDir, kitDir, backupDir, archiveDir, receiptsDir]) await mkdir(dir, { mode: 0o700 });
  const scope = { installation: randomUUID(), rootGeneration: 3, pool: randomUUID() };
  const owner = keypair();
  const independent = keypair();
  const agent = keypair();
  const original = rolePair();
  const fresh = rolePair();
  const pins = (pair: RolePair) => ({ executor: pair.executor.spki, writer: pair.writer.spki });
  const signed = <T>(kind: string, body: T, key = owner.privateKey) => ({ format: 7, kind, body,
    signature: sign('sha256', v7CanonicalBytes([v7Protocol, kind, scope.installation, body]), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url') });
  const checkpoint = (body: unknown, writer = original.writer.privateKey, signingOwner = owner.privateKey) =>
    v7CanonicalBytes({ ...signed('authority-head', body, signingOwner), writerSignature: signed('authority-head', body, writer).signature });
  const lease = (issuedAt: number, duration: number, grant = id('initial grant')) => ({ issuedAt, expiresAt: issuedAt + duration,
    credentialExpiresAt: issuedAt + duration, certificateExpiresAt: issuedAt + duration + 2, policyExpiresAt: issuedAt + duration + 3,
    drainMs, agent: agent.spki, grant });
  const genesis: Head = { sequence: 1, previous: null, clockFloor: start, roles: pins(original), scope, epoch: 1, policy: id('initial policy'),
    namespace: id('initial jobs'), retireAfter: start + leaseLength + drainMs, lease: lease(start, leaseLength), retiredKeys: [],
    jobs: [], receipts: [], journal: { watermark: 0, spent: 0, digest: id('initial journal') }, restore: null };
  const put = async (wire: Uint8Array, directories = [oldSeat, ownerDir, independentDir]) => {
    for (const directory of directories) await writeBytes(directory, 'head', wire);
  };
  const genesisWire = checkpoint(genesis);
  await put(genesisWire);
  await writeJson(oldSeat, 'clock', start);
  await writeJson(cleanSeat, 'clock', 0);
  const now = { value: start };
  const log: string[] = [];
  const effects: Parameters<V7AuthorityFencePorts['runBoundedApprovedEffect']>[0][] = [];
  const sealed = Buffer.from('synthetic sealed receipt');
  const readHead = async (directory = ownerDir) => readRequired(join(directory, 'head'));
  const current = async () => detail.parse(bodyOf(await readHead()));
  const observed = async (directory: string, source: string, nonce: string, key: KeyObject) => {
    const wire = await readBytes(join(directory, 'head'));
    if (!wire) return undefined;
    const attestation = signed(`authority-observed-${source}`, { nonce, scope, checkpoint: headID(wire) }, key);
    return { signed: wire, signature: attestation.signature };
  };
  const issue = async (job = id('first job'), overrides: Record<string, unknown> = {}, key = agent.privateKey) => {
    const state = await current();
    return v7CanonicalBytes(signed('authority-intent', { scope, epoch: state.epoch, namespace: state.namespace, policy: state.policy,
      grant: state.lease.grant, job, effect: id('local compiled effect'), issuedAt: now.value, expiresAt: now.value + v7IntentMs, ...overrides }, key));
  };
  const approve = (body: unknown, key = owner.privateKey) => v7CanonicalBytes(signed('authority-approval', body, key));
  const makeUpdate = (overrides = {}) => ({ policy: id('replacement policy'), lease: lease(now.value, day, id('new grant')), method: 'direct', ...overrides });
  const makeRenewal = (overrides = {}) => ({ policy: id('renewed policy'), lease: lease(now.value, day, id('new grant')), ...overrides });
  const keyBackupBinding = v7CanonicalBytes(['fixture-offline-key-backup', scope]);
  const archiveInventory = id('archived sealed materials only');
  const makeArchive = async (overrides: Partial<Material> = {}, key = owner.privateKey) => {
    const wrappingKey = randomBytes(32);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', wrappingKey, iv).setAAD(keyBackupBinding);
    const encrypted = Buffer.concat([iv, cipher.update('fixture only; not a private key'), cipher.final(), cipher.getAuthTag()]);
    const ciphertext = Buffer.from('fixture sealed credential archive and receipt history');
    await writeBytes(kitDir, 'kit', wrappingKey);
    await writeBytes(backupDir, 'keys', encrypted);
    await writeBytes(archiveDir, 'archive', ciphertext);
    await writeJson(archiveDir, 'inventory', archiveInventory);
    const state = await current();
    const body = { scope, checkpoint: headID(await readHead()), kit: sha(wrappingKey), encryptedKeys: sha(encrypted),
      ciphertext: sha(ciphertext), inventory: archiveInventory, journal: state.journal, receipt: state.receipts.at(-1) ?? null, ...overrides };
    wrappingKey.fill(0);
    return v7CanonicalBytes(signed('authority-restore-material', body, key));
  };
  const clockRead = async (seat: string) => json(await readRequired(join(seat, 'clock')));
  const portsFor = (seat = oldSeat, pair = original): V7AuthorityFencePorts => ({
    withExclusivePoolAuthority: (task) => withV7Lock(ownerDir, task),
    readLocalCheckpoint: () => readBytes(join(seat, 'head')),
    readOwnerAuthenticatedLatest: (nonce) => observed(ownerDir, 'owner', nonce, owner.privateKey),
    readIndependentOwnerCopy: (nonce) => observed(independentDir, 'independent', nonce, independent.privateKey),
    confirmActiveRoleSeat: async (target) => {
      const stopped = await readBytes(join(oldSeat, 'stopped'));
      if (stopped && target.roles.writer === original.writer.spki) return false;
      return seat === oldSeat || await readBytes(join(seat, 'open')) !== undefined;
    },
    trustedNow: () => now.value,
    readDurableClockFloor: () => clockRead(seat),
    raiseDurableClockFloor: async (floor) => {
      if (z.number().parse(await clockRead(seat)) > floor) return false;
      return writeJson(seat, 'clock', floor);
    },
    signExactSuccessor: (proposal) => Promise.resolve(checkpoint(json(proposal), pair.writer.privateKey)),
    compareAndSwapDurableCheckpoints: async ({ previous, local, signed: next, publishBefore }) => {
      const localHead = await readBytes(join(seat, 'head'));
      if (headID(await readHead()) !== previous || headID(await readHead(independentDir)) !== previous ||
        (local === 'clean' ? localHead !== undefined : !localHead || headID(localHead) !== previous)) return false;
      if (now.value >= publishBefore) return false;
      await put(next, [seat, ownerDir, independentDir]);
      log.push('checkpoint');
      return true;
    },
    stopRolesDirectly: async (target) => {
      log.push('stop');
      await writeJson(oldSeat, 'stopped', target);
      return { ...target, executorStopped: true, writerStopped: true, inFlightDrained: true };
    },
    runBoundedApprovedEffect: async (request) => {
      expect(headID(await readHead(seat))).toBe(request.authority.checkpoint);
      expect(headID(await readHead(independentDir))).toBe(request.authority.checkpoint);
      expect((await current()).jobs.find((job) => job.id === request.job)?.challenge).toBeNull();
      expect(now.value).toBeLessThan(request.startBefore);
      effects.push(request);
      log.push('effect');
      await writeBytes(receiptsDir, sha(sealed), sealed);
      return sealed;
    },
    readStoredSealedReceipt: ({ digest }) => readBytes(join(receiptsDir, digest)),
    restore: {
      confirmCleanIsolatedSeat: async () => {
        expect(seat).toBe(cleanSeat);
        if (await readBytes(join(seat, 'staged'))) return undefined;
        return { clean: true, isolated: true, ingressOff: true, workersOff: true };
      },
      authenticateOfflineMaterials: async (expected) => {
        log.push('authenticate');
        const kit = await readBytes(join(kitDir, 'kit'));
        const encrypted = await readBytes(join(backupDir, 'keys'));
        const ciphertext = await readBytes(join(archiveDir, 'archive'));
        if (!kit || !encrypted || !ciphertext || sha(kit) !== expected.kit || sha(encrypted) !== expected.encryptedKeys ||
          sha(ciphertext) !== expected.ciphertext || json(await readRequired(join(archiveDir, 'inventory'))) !== expected.inventory) return undefined;
        try {
          const decipher = createDecipheriv('aes-256-gcm', kit, encrypted.subarray(0, 12)).setAAD(keyBackupBinding)
            .setAuthTag(encrypted.subarray(-16));
          const pending = decipher.update(encrypted.subarray(12, -16));
          pending.fill(0);
          decipher.final().fill(0);
        } finally {
          kit.fill(0);
        }
        return { ...expected, kitSource: 'offline-kit', backupSource: 'separate-customer-backup', archiveSource: 'customer-ciphertext-archive' };
      },
      stageWithoutIngressOrWorkers: async ({ expected, successor }) => {
        expect(await readBytes(join(seat, 'open'))).toBeUndefined();
        expect(successor.jobs).toEqual([]);
        const checkpoint = digest('authority-head', successor);
        await writeJson(seat, 'staged', checkpoint);
        log.push('stage');
        return { checkpoint, inventory: expected.inventory, ciphertext: expected.ciphertext,
          isolated: true, workersOff: true, ingressOff: true, pendingInvalidated: true };
      },
      openOnlyAtCheckpoint: async (checkpoint, openBefore) => {
        expect(headID(await readHead(independentDir))).toBe(checkpoint);
        expect(headID(await readHead(seat))).toBe(checkpoint);
        if (now.value >= openBefore) return false;
        await writeJson(seat, 'open', checkpoint);
        log.push('open');
        return true;
      },
    },
  });
  const anchors = (pair: RolePair) => ({ scope, owner: owner.spki, independent: independent.spki, localRoles: pins(pair) });
  const coordinator = (ports = portsFor(), pair = original) => unwrap(createV7AuthorityFence(anchors(pair), ports));
  const pending = async (ports = portsFor(), job?: string) => {
    const intent = await issue(job);
    const challenge = unwrap(await coordinator(ports).openReview(intent));
    return { intent, challenge, approval: approve(challenge) };
  };
  return { path, oldSeat, cleanSeat, ownerDir, independentDir, owner, independent, agent, scope, original, fresh, pins, genesis, genesisWire,
    checkpoint, put, now, log, effects, sealed, readHead, current, observed, issue, approve, lease, makeUpdate, makeRenewal,
    makeArchive, portsFor, coordinator, pending, clockRead, anchors };
};

type Fixture = Awaited<ReturnType<typeof fixture>>;
const isolatedRun = async (test: (world: Fixture) => Promise<void>, length = day, drain = 25) => {
  const dir = await mkdtemp(join(tmpdir(), 'v7-authority-fence-'));
  try {
    await test(await fixture(dir, length, drain));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
};

describe('v7 independent authority fence', () => {
  it('reserves once with concurrent coordinators, acknowledges after independent read-back and only replays sealed history', () => isolatedRun(async (world) => {
    const ports = world.portsFor();
    const first = await world.pending(ports);
    expect(first.challenge).toMatchObject({ issuedAt: start, expiresAt: start + v7ReviewMs });
    expectError(await world.coordinator().openReview(first.intent), 'approval_invalid');
    expectError(await world.coordinator().openReview(await world.issue(id('first job'), { effect: id('substitution') })), 'approval_invalid');
    const entered = signal();
    const finish = signal();
    const effect = ports.runBoundedApprovedEffect.bind(ports);
    ports.runBoundedApprovedEffect = async (request) => {
      entered.release();
      await finish.waiting;
      return effect(request);
    };
    const running = world.coordinator(ports).execute(first.intent, first.approval);
    try {
      await entered.waiting;
      expect((await world.current()).journal).toMatchObject({ watermark: 2, spent: 1 });
      expectError(await world.coordinator().execute(first.intent, first.approval), 'conflict');
    } finally {
      finish.release();
    }
    const pin = unwrap(await running);
    expect(world.log).toEqual(['checkpoint', 'checkpoint', 'effect', 'checkpoint']);
    expect(world.effects).toHaveLength(1);
    expect(headID(await world.readHead())).toBe(headID(await world.readHead(world.independentDir)));
    const restarted = world.coordinator();
    expectError(await restarted.execute(first.intent, first.approval), 'approval_invalid');
    expectError(await restarted.openReview(first.intent), 'approval_invalid');
    expect(unwrap(await restarted.lookupSealedReceipt(pin))).toEqual(world.sealed);
    expectError(await restarted.lookupSealedReceipt({ ...pin, digest: id('different sealed receipt') }), 'conflict');
    expectError(await restarted.lookupSealedReceipt({ digest: 'bad' }), 'approval_invalid');
    ports.readStoredSealedReceipt = () => Promise.resolve(Buffer.from('tampered'));
    expectError(await world.coordinator(ports).lookupSealedReceipt(pin), 'conflict');
  }));

  it('uses exclusive intent, lease, and review bounds; renews only the review while the original intent is live', () => isolatedRun(async (world) => {
    const pending = await world.pending();
    world.now.value = pending.challenge.expiresAt;
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'credential_expired');
    const retried = unwrap(await world.coordinator().openReview(pending.intent));
    expect(retried.nonce).not.toBe(pending.challenge.nonce);
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'approval_invalid');
    world.now.value = start + v7IntentMs - 1;
    const lastReview = unwrap(await world.coordinator().openReview(pending.intent));
    expect(lastReview.expiresAt).toBe(start + v7IntentMs);
    world.now.value += 1;
    expectError(await world.coordinator().execute(pending.intent, world.approve(lastReview)), 'credential_expired');
    expectError(await world.coordinator().openReview(pending.intent), 'credential_expired');
    expect(world.effects).toEqual([]);
  }));

  it('caps work at the earliest credential/lease boundary and refuses without current authority', () => isolatedRun(async (world) => {
    const pending = await world.pending();
    expect(pending.challenge.expiresAt).toBe(start + 1_000);
    const ports = world.portsFor();
    ports.readOwnerAuthenticatedLatest = () => Promise.resolve(undefined);
    expectError(await world.coordinator(ports).execute(pending.intent, pending.approval), 'conflict');
    world.now.value = start + 999;
    const previouslyValid = await world.pending(world.portsFor(), id('still valid'));
    unwrap(await world.coordinator().execute(previouslyValid.intent, previouslyValid.approval));
    expect(world.effects).toEqual([expect.objectContaining({ startBefore: start + 1_000, drainBy: start + 1_025 })]);
    world.now.value = start + 1_000;
    expectError(await world.coordinator().openReview(await world.issue()), 'credential_expired');
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'credential_expired');
    expect(world.effects).toHaveLength(1);
  }, 1_000));

  it('checks time after durable reservation and keeps consumption across restart after a skipped effect', () => isolatedRun(async (world) => {
    const pending = await world.pending();
    const ports = world.portsFor();
    const commit = ports.compareAndSwapDurableCheckpoints.bind(ports);
    ports.compareAndSwapDurableCheckpoints = async (input) => {
      const result = await commit(input);
      world.now.value = pending.challenge.expiresAt;
      return result;
    };
    expectError(await world.coordinator(ports).execute(pending.intent, pending.approval), 'credential_expired');
    expect(await world.clockRead(world.oldSeat)).toBe(pending.challenge.expiresAt);
    world.now.value -= 1;
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'conflict');
    world.now.value += 1;
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'approval_invalid');
    expect(world.effects).toEqual([]);
  }));

  it('invalidates pending approvals without resetting debit or rearming a job on renewal', () => isolatedRun(async (world) => {
    const done = await world.pending();
    const pin = unwrap(await world.coordinator().execute(done.intent, done.approval));
    const queued = await world.pending(world.portsFor(), id('queued'));
    const before = await world.current();
    const oldWire = await world.readHead();
    const next = unwrap(await world.coordinator().renew(world.makeRenewal()));
    const after = await world.current();
    expect(after).toMatchObject({ epoch: 2, namespace: before.namespace, previous: headID(oldWire), journal: { spent: 1 } });
    expect(next).toBe(headID(await world.readHead(world.independentDir)));
    expectError(await world.coordinator().execute(queued.intent, queued.approval), 'approval_invalid');
    expectError(await world.coordinator().openReview(await world.issue(id('queued'))), 'approval_invalid');
    expectError(await world.coordinator().openReview(await world.issue()), 'approval_invalid');
    expect(unwrap(await world.coordinator().lookupSealedReceipt(pin))).toEqual(world.sealed);
    await world.put(oldWire, [world.oldSeat]);
    expectError(await world.coordinator().execute(queued.intent, queued.approval), 'conflict');
    expect(world.effects).toHaveLength(1);
  }));

  it('directly contains withheld authority without any owner freshness connection', () => isolatedRun(async (world) => {
    const pending = await world.pending();
    const ports = world.portsFor();
    ports.readOwnerAuthenticatedLatest = () => Promise.reject(new Error('owner unreachable'));
    expectError(await world.coordinator(ports).execute(pending.intent, pending.approval), 'conflict');
    unwrap(await world.coordinator(ports).contain());
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'conflict');
    expect(world.log).toEqual(['checkpoint', 'stop']);
    expect(world.effects).toEqual([]);
  }));

  it('waits out a previous longer lease and its signed drain bound, then rotates both pins and namespace', () => isolatedRun(async (world) => {
    const pending = await world.pending();
    unwrap(await world.coordinator().renew(world.makeRenewal({ lease: world.lease(start, 1_000) })));
    const afterRenewal = await world.current();
    expect(afterRenewal.retireAfter).toBe(start + day + 25);
    const ports = world.portsFor(world.oldSeat, world.fresh);
    const next = world.coordinator(ports, world.fresh);
    world.now.value = afterRenewal.retireAfter - 1;
    expectError(await next.replace(world.makeUpdate({ method: 'elapsed' })), 'conflict');
    world.now.value += 1;
    const replaced = unwrap(await next.replace(world.makeUpdate({ method: 'elapsed' })));
    const state = await world.current();
    expect(state).toMatchObject({ epoch: 3, roles: world.pins(world.fresh), jobs: [] });
    expect(state.namespace).not.toBe(afterRenewal.namespace);
    expect(replaced).toBe(headID(await world.readHead(world.independentDir)));
    expectError(await world.coordinator().openReview(await world.issue()), 'conflict');
    expectError(await next.execute(pending.intent, pending.approval), 'approval_invalid');
    expect(world.log).not.toContain('stop');
  }));

  it('does not retry after an interrupted local-only reservation or an effect without a durable receipt', () => isolatedRun(async (world) => {
    const pending = await world.pending();
    const ports = world.portsFor();
    const commit = ports.compareAndSwapDurableCheckpoints.bind(ports);
    ports.compareAndSwapDurableCheckpoints = async (transition) => {
      await world.put(transition.signed, [world.oldSeat]);
      throw new Error('interrupted after local CAS');
    };
    expectError(await world.coordinator(ports).execute(pending.intent, pending.approval), 'conflict');
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'conflict');
    expect(world.effects).toEqual([]);
    const reservedWire = await world.readHead(world.oldSeat);
    await world.put(reservedWire);
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'approval_invalid');
    const second = await world.pending(world.portsFor(), id('another job'));
    const effect = ports.runBoundedApprovedEffect.bind(ports);
    ports.compareAndSwapDurableCheckpoints = (transition) => detail.parse(bodyOf(transition.signed)).receipts.length > 0 ?
      Promise.resolve(false) : commit(transition);
    ports.runBoundedApprovedEffect = effect;
    expectError(await world.coordinator(ports).execute(second.intent, second.approval), 'uncertain_outcome');
    expectError(await world.coordinator().execute(second.intent, second.approval), 'approval_invalid');
    expect(world.effects).toHaveLength(1);
  }));
});

describe('v7 refusal and interruption boundaries', () => {
  it('rejects a fork, ambiguous writer, foreign pool or writer key, and a relay replay of either authority', () => isolatedRun(async (world) => {
    const request = await world.issue();
    const original = world.genesis;
    const fork = world.checkpoint({ ...original, policy: id('fork policy') });
    await world.put(fork, [world.independentDir]);
    expectError(await world.coordinator().openReview(request), 'conflict');
    const foreign = { ...original, scope: { ...world.scope, pool: randomUUID() } };
    const ambiguous = { ...original, roles: { ...original.roles, writer: original.roles.executor } };
    for (const candidate of [world.checkpoint(foreign), world.checkpoint(ambiguous),
      world.checkpoint(original, world.fresh.writer.privateKey), world.checkpoint(original, world.original.writer.privateKey, world.agent.privateKey),
      world.checkpoint({ ...original, sequence: 2 }), world.checkpoint({ ...original, retireAfter: start })]) {
      await world.put(candidate);
      expectError(await world.coordinator().openReview(request), 'conflict');
    }
    await world.put(world.genesisWire);
    const ports = world.portsFor();
    ports.readIndependentOwnerCopy = (nonce) => world.observed(world.ownerDir, 'independent', nonce, world.owner.privateKey);
    expectError(await world.coordinator(ports).openReview(request), 'conflict');
    const replay = await world.observed(world.independentDir, 'independent', id('relay replay'), world.independent.privateKey);
    ports.readIndependentOwnerCopy = () => Promise.resolve(replay);
    expectError(await world.coordinator(ports).openReview(request), 'conflict');
    ports.readIndependentOwnerCopy = () => Promise.resolve({ ...replay, signed: Buffer.from('{"extra":true}') });
    expectError(await world.coordinator(ports).openReview(request), 'conflict');
    expectError(createV7AuthorityFence({ ...world.anchors(world.original), owner: 'invalid' }, ports), 'approval_invalid');
    expect(world.effects).toEqual([]);
  }));

  it('refuses malformed, foreign, invalidly signed and overlong intents before publishing review', () => isolatedRun(async (world) => {
    const fence = world.coordinator();
    for (const input of [undefined, Buffer.from('{}'), await world.issue(id('foreign'), { scope: { ...world.scope, rootGeneration: 2 } }),
      await world.issue(id('long'), { expiresAt: start + v7IntentMs + 1 }), await world.issue(id('empty interval'), { expiresAt: start }),
      await world.issue(id('wrong signature'), {}, world.fresh.writer.privateKey), await world.issue(id('foreign grant'), { grant: id('other grant') })]) {
      expectError(await fence.openReview(input), 'approval_invalid');
    }
    expectError(await fence.openReview(await world.issue(id('too early'), { issuedAt: start + 1 })), 'credential_expired');
    const pending = await world.pending();
    expectError(await fence.execute(pending.intent, world.approve(pending.challenge, world.agent.privateKey)), 'approval_invalid');
    const ports = world.portsFor();
    ports.confirmActiveRoleSeat = () => Promise.resolve(false);
    expectError(await world.coordinator(ports).execute(pending.intent, pending.approval), 'conflict');
    expect(world.effects).toEqual([]);
  }));

  it('fails closed on unreadable clock, uncertain durable floor, stale CAS and a changed signed successor', () => isolatedRun(async (world) => {
    const request = await world.issue();
    const pending = await world.pending();
    const ports = world.portsFor();
    const fence = world.coordinator(ports);
    ports.raiseDurableClockFloor = () => Promise.resolve(false);
    expectError(await fence.openReview(request), 'conflict');
    ports.raiseDurableClockFloor = () => Promise.resolve(true);
    world.now.value += 1;
    expectError(await fence.openReview(request), 'conflict');
    world.now.value -= 1;
    ports.trustedNow = () => 'time supplied by the relay';
    expectError(await fence.openReview(request), 'conflict');
    const working = world.portsFor();
    working.signExactSuccessor = () => Promise.resolve(null);
    expectError(await world.coordinator(working).execute(pending.intent, pending.approval), 'approval_invalid');
    working.signExactSuccessor = () => Promise.resolve(new Uint8Array());
    expectError(await world.coordinator(working).execute(pending.intent, pending.approval), 'approval_invalid');
    working.signExactSuccessor = () => Promise.resolve(world.genesisWire);
    expectError(await world.coordinator(working).execute(pending.intent, pending.approval), 'approval_invalid');
    working.signExactSuccessor = async (proposal) => {
      await world.put(world.genesisWire, [world.independentDir]);
      return world.checkpoint(json(proposal));
    };
    expectError(await world.coordinator(working).execute(pending.intent, pending.approval), 'conflict');
    const pinned = { sequence: 1, digest: id('unconfirmed') };
    expectError(await world.coordinator().lookupSealedReceipt(pinned), 'conflict');
    expect(world.effects).toEqual([]);
  }));

  it('does not publish an approval after its original deadline or reuse durable reservations after seat loss', () => isolatedRun(async (world) => {
    const ports = world.portsFor();
    const issue = await world.issue();
    const sign = ports.signExactSuccessor.bind(ports);
    ports.signExactSuccessor = (proposal) => {
      world.now.value += v7ReviewMs;
      return sign(proposal);
    };
    expectError(await world.coordinator(ports).openReview(issue), 'credential_expired');
    const pending = await world.pending();
    const interrupted = world.portsFor();
    interrupted.signExactSuccessor = (proposal) => {
      world.now.value -= 1;
      return sign(proposal);
    };
    expectError(await world.coordinator(interrupted).execute(pending.intent, pending.approval), 'conflict');
    world.now.value += 1;
    let confirmations = 0;
    interrupted.signExactSuccessor = sign;
    interrupted.confirmActiveRoleSeat = () => Promise.resolve(++confirmations === 1);
    expectError(await world.coordinator(interrupted).execute(pending.intent, pending.approval), 'conflict');
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'approval_invalid');
    expect(world.effects).toEqual([]);
  }));

  it.each(['unconfirmed durable floor', 'rollback immediately before I/O', 'exclusive expiry immediately before I/O'])(
    'starts zero effects on %s', (failure) => isolatedRun(async (world) => {
      const pending = await world.pending();
      const ports = world.portsFor();
      let samples = 0;
      ports.trustedNow = () => {
        samples += 1;
        if (failure === 'unconfirmed durable floor' && samples === 3) return undefined;
        if (failure === 'rollback immediately before I/O' && samples === 5) return world.now.value - 1;
        if (failure === 'exclusive expiry immediately before I/O' && samples === 5) world.now.value = pending.challenge.expiresAt;
        return world.now.value;
      };
      expectError(await world.coordinator(ports).execute(pending.intent, pending.approval),
        failure === 'exclusive expiry immediately before I/O' ? 'credential_expired' : 'conflict');
      expect(await world.clockRead(world.oldSeat)).toBe(world.now.value);
      expect((await world.current()).journal.spent).toBe(1);
      expect(world.effects).toEqual([]);
    }));

  it('withholds the effect when freshness is lost after the CAS despite successful read-back', () => isolatedRun(async (world) => {
    const pending = await world.pending();
    const ports = world.portsFor();
    const confirm = ports.confirmActiveRoleSeat.bind(ports);
    let confirmations = 0;
    ports.confirmActiveRoleSeat = async (target) => {
      if (++confirmations === 2) await world.put(world.genesisWire, [world.independentDir]);
      return confirm(target);
    };
    expectError(await world.coordinator(ports).execute(pending.intent, pending.approval), 'conflict');
    expect(world.effects).toEqual([]);
  }));

  it.each(['missing receipt', 'oversized receipt', 'lost sealed file', 'clock rollback', 'provider failure'])(
    'leaves a non-retriable reservation after %s', (failure) => isolatedRun(async (world) => {
      const pending = await world.pending();
      const ports = world.portsFor();
      const effect = ports.runBoundedApprovedEffect.bind(ports);
      ports.runBoundedApprovedEffect = async (input) => {
        const result = await effect(input);
        if (failure === 'missing receipt') return undefined;
        if (failure === 'oversized receipt') return new Uint8Array(64 * 1024 + 1);
        if (failure === 'clock rollback') world.now.value -= 1;
        if (failure === 'provider failure') throw new Error('lost effect response');
        return result;
      };
      if (failure === 'lost sealed file') ports.readStoredSealedReceipt = () => Promise.resolve(undefined);
      expectError(await world.coordinator(ports).execute(pending.intent, pending.approval), 'uncertain_outcome');
      world.now.value = start;
      expectError(await world.coordinator().execute(pending.intent, pending.approval), 'approval_invalid');
      expect(world.effects).toHaveLength(1);
      expect((await world.current()).receipts).toEqual([]);
    }));

  it('rejects widened or malformed leases, missing authority, invalid new pins, and a failed replacement CAS', () => isolatedRun(async (world) => {
    const ports = world.portsFor();
    const active = world.coordinator(ports);
    const sameGrant = world.genesis.lease.grant;
    expectError(await active.renew({}), 'approval_invalid');
    expectError(await active.renew(world.makeRenewal({ lease: world.lease(start, day + 1) })), 'approval_invalid');
    expectError(await active.renew(world.makeRenewal({ lease: { ...world.lease(start, day), certificateExpiresAt: start + 1 } })), 'approval_invalid');
    expectError(await active.renew(world.makeRenewal({ lease: { ...world.lease(start, day), policyExpiresAt: start + 1 } })), 'approval_invalid');
    expectError(await active.renew(world.makeRenewal({ lease: { ...world.lease(start, day), credentialExpiresAt: start + 1 } })), 'approval_invalid');
    expectError(await active.renew(world.makeRenewal({ lease: world.lease(start + 1, day - 1) })), 'approval_invalid');
    expectError(await active.renew(world.makeRenewal({ lease: { ...world.lease(start, day, sameGrant), agent: world.fresh.writer.spki } })), 'approval_invalid');
    await world.put(world.checkpoint({ ...world.genesis, lease: world.lease(start, 1_000), retireAfter: start + 1_025 }));
    expectError(await active.renew(world.makeRenewal({ lease: world.lease(start, 1_001, sameGrant) })), 'approval_invalid');
    ports.compareAndSwapDurableCheckpoints = () => Promise.resolve(false);
    expectError(await active.renew(world.makeRenewal()), 'conflict');
    expectError(await active.replace({}), 'approval_invalid');
    expectError(await active.replace(world.makeUpdate()), 'approval_invalid');
    const next = world.coordinator(ports, world.fresh);
    ports.readOwnerAuthenticatedLatest = () => Promise.resolve(undefined);
    expectError(await active.renew(world.makeRenewal()), 'conflict');
    expectError(await next.replace(world.makeUpdate()), 'conflict');
    const replacement = world.portsFor(world.oldSeat, world.fresh);
    replacement.compareAndSwapDurableCheckpoints = () => Promise.resolve(false);
    expectError(await world.coordinator(replacement, world.fresh).replace(world.makeUpdate()), 'conflict');
    expect(world.log).toEqual(['stop']);
  }));

  it('does not acknowledge direct containment without exact proof and never reuses a full replay journal', () => isolatedRun(async (world) => {
    const ports = world.portsFor();
    ports.stopRolesDirectly = () => Promise.resolve({ inFlightDrained: false });
    expectError(await world.coordinator(ports).contain(), 'conflict');
    ports.stopRolesDirectly = () => Promise.reject(new Error('direct stop unconfirmed'));
    expectError(await world.coordinator(ports).contain(), 'conflict');
    const journals = Array.from({ length: 64 }, (_, number) => ({ id: id(`job-${number}`), intent: id(`intent-${number}`), challenge: null }));
    await world.put(world.checkpoint({ ...world.genesis, jobs: journals }));
    expectError(await world.coordinator().openReview(await world.issue()), 'approval_invalid');
    const receipts = Array.from({ length: 64 }, (_, index) => ({ sequence: index + 1, digest: id(`receipt-${index}`) }));
    await world.put(world.checkpoint({ ...world.genesis, receipts }));
    const pending = await world.pending();
    expectError(await world.coordinator().execute(pending.intent, pending.approval), 'conflict');
    expect(world.effects).toEqual([]);
  }));
});

describe('v7 isolated customer authority restore', () => {
  it('authenticates, fences, stages no resumable work, reads back both authorities and opens only the exact new checkpoint', () => isolatedRun(async (world) => {
    const completed = await world.pending();
    const receipt = unwrap(await world.coordinator().execute(completed.intent, completed.approval));
    const queued = await world.pending(world.portsFor(), id('queued'));
    const manifest = await world.makeArchive();
    const ports = world.portsFor(world.cleanSeat, world.fresh);
    const restore = world.coordinator(ports, world.fresh);
    const before = await world.current();
    world.log.length = 0;
    const checkpoint = unwrap(await restore.restore(manifest, world.makeUpdate()));
    expect(world.log).toEqual(['authenticate', 'stop', 'stage', 'checkpoint', 'open']);
    expect(headID(await world.readHead(world.cleanSeat))).toBe(checkpoint);
    expect(headID(await world.readHead(world.independentDir))).toBe(checkpoint);
    expect(await world.current()).toMatchObject({ epoch: before.epoch + 1, roles: world.pins(world.fresh), jobs: [], journal: { spent: 1 } });
    expect((await world.current()).namespace).not.toBe(before.namespace);
    expectError(await restore.execute(queued.intent, queued.approval), 'approval_invalid');
    expectError(await world.coordinator().execute(queued.intent, queued.approval), 'conflict');
    expect(unwrap(await restore.lookupSealedReceipt(receipt))).toEqual(world.sealed);
    expect(world.effects).toHaveLength(1);
  }));

  it('keeps workers off if the independent CAS read-back fails, even if the staged local checkpoint was published', () => isolatedRun(async (world) => {
    const manifest = await world.makeArchive();
    const ports = world.portsFor(world.cleanSeat, world.fresh);
    const actual = ports.compareAndSwapDurableCheckpoints.bind(ports);
    ports.compareAndSwapDurableCheckpoints = async (input) => {
      const value = await actual(input);
      await world.put(world.genesisWire, [world.independentDir]);
      return value;
    };
    expectRebuild(await world.coordinator(ports, world.fresh).restore(manifest, world.makeUpdate()));
    expect(world.log).toEqual(['authenticate', 'stop', 'stage', 'checkpoint']);
    await world.put(await world.readHead(), [world.independentDir]);
    const restarted = world.coordinator(world.portsFor(world.cleanSeat, world.fresh), world.fresh);
    expectError(await restarted.openReview(await world.issue()), 'conflict');
    expectRebuild(await restarted.restore(manifest, world.makeUpdate()));
    expect(world.effects).toEqual([]);
  }));

  it('refuses a correctly signed archive bound to a genuine older head', () => isolatedRun(async (world) => {
    const stale = await world.makeArchive();
    await world.pending();
    const restore = world.coordinator(world.portsFor(world.cleanSeat, world.fresh), world.fresh);
    expectRebuild(await restore.restore(stale, world.makeUpdate()));
    expect(world.log).toEqual(['checkpoint']);
  }));

  it('rejects invalid manifest signatures and coordinates, unclean seats, and unfenced replacement roles', () => isolatedRun(async (world) => {
    const ports = world.portsFor(world.cleanSeat, world.fresh);
    const fence = world.coordinator(ports, world.fresh);
    const update = world.makeUpdate();
    const archive = await world.makeArchive();
    expectRebuild(await fence.restore(archive, {}));
    expectRebuild(await fence.restore(Buffer.from('{}'), update));
    expectRebuild(await fence.restore(await world.makeArchive({}, world.agent.privateKey), update));
    expectRebuild(await fence.restore(await world.makeArchive({ scope: { ...world.scope, pool: randomUUID() } }), update));
    expectRebuild(await fence.restore(await world.makeArchive({ journal: { ...world.genesis.journal, watermark: 1 } }), update));
    expectRebuild(await fence.restore(await world.makeArchive({ receipt: { sequence: 1, digest: id('foreign receipt') } }), update));
    const latest = await world.makeArchive();
    await world.put(world.genesisWire, [world.cleanSeat]);
    expectRebuild(await fence.restore(latest, update));
    await rm(world.path('customer/head'));
    const staleRoles = world.coordinator(world.portsFor(world.cleanSeat, world.original));
    expectRebuild(await staleRoles.restore(latest, update));
    const evidence = ports.restore.authenticateOfflineMaterials.bind(ports.restore);
    ports.restore.authenticateOfflineMaterials = async (expected) => ({
      ...z.looseObject({}).parse(await evidence(expected)), inventory: id('wrong verified inventory'),
    });
    expectRebuild(await fence.restore(latest, update));
    ports.restore.authenticateOfflineMaterials = evidence;
    ports.stopRolesDirectly = () => Promise.resolve({ writerStopped: false });
    expectRebuild(await fence.restore(latest, update));
    expect(world.log).not.toContain('stage');
    expect(world.effects).toEqual([]);
  }));

  it.each(['foreign stage', 'expired after read-back', 'unconfirmed open'])(
    'does not enable the isolated seat on %s', (failure) => isolatedRun(async (world) => {
      const manifest = await world.makeArchive();
      const ports = world.portsFor(world.cleanSeat, world.fresh);
      const update = world.makeUpdate();
      if (failure === 'foreign stage') ports.restore.stageWithoutIngressOrWorkers = ({ expected }) => Promise.resolve({
        checkpoint: id('other successor'), inventory: expected.inventory, ciphertext: expected.ciphertext, isolated: true,
        workersOff: true, ingressOff: true, pendingInvalidated: true,
      });
      if (failure === 'expired after read-back') {
        const observed = ports.readIndependentOwnerCopy.bind(ports);
        let reads = 0;
        ports.readIndependentOwnerCopy = (nonce) => {
          if (++reads === 4) world.now.value = update.lease.expiresAt;
          return observed(nonce);
        };
      }
      if (failure === 'unconfirmed open') ports.restore.openOnlyAtCheckpoint = () => Promise.resolve(false);
      expectRebuild(await world.coordinator(ports, world.fresh).restore(manifest, update));
      expect(world.log).not.toContain('open');
      expect(world.effects).toEqual([]);
    }));

  it.each(['lost kit', 'lost ciphertext', 'lost owner head', 'lost independent copy', 'cloud-only'])(
    'gives an offline rebuild/reissue result for %s without staging or opening', (loss) => isolatedRun(async (world) => {
      const manifest = await world.makeArchive();
      const ports = world.portsFor(world.cleanSeat, world.fresh);
      if (loss === 'lost kit') await rm(world.path('kit/kit'));
      if (loss === 'lost ciphertext') await rm(world.path('customer-archive/archive'));
      if (loss === 'lost owner head') await rm(world.path('owner/head'));
      if (loss === 'lost independent copy') await rm(world.path('independent/head'));
      if (loss === 'cloud-only') ports.restore.authenticateOfflineMaterials = (expected) => Promise.resolve({
        ...expected, kitSource: 'relay', backupSource: 'relay', archiveSource: 'relay',
      });
      expectRebuild(await world.coordinator(ports, world.fresh).restore(manifest, world.makeUpdate()));
      expect(world.log).not.toContain('stage');
      expect(world.log).not.toContain('open');
      expect(world.effects).toEqual([]);
    }));
});
