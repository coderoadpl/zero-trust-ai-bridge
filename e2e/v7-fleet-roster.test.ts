import { randomBytes, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { openV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7NewKey, v7PrivateKey, v7ProposalPin, v7Sign, v7SignedDigest } from '#adapters/crypto/v7-credentials.ts';
import { certifyV7Device, challengeV7Device, initializeV7Owner, proposeV7Device, proveV7Device, v7RosterPin } from '#adapters/crypto/v7-enrollment.ts';
import { createV7AuthorityFence, type V7AuthorityFencePorts } from '#adapters/crypto/v7-fence-restore.ts';
import { createV7FleetRoster, v7FleetJournalNamespace } from '#adapters/crypto/v7-fleet-roster.ts';
import { withV7Lock, writeV7File } from '#adapters/crypto/v7-local-store.ts';
import { createV7ReusableJournal, type V7ReusableCheckpoint } from '#adapters/crypto/v7-reusable-journal.ts';
import { v7AutoGrantSchema, v7AutoReceiptSchema, type v7AutoRequestSchema } from '#core/contract/v7-auto-read.ts';
import type { v7FleetRosterHistorySchema } from '#core/contract/v7-fleet-roster.ts';
import { v7CompiledStatusRead, v7FixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

type History = z.infer<typeof v7FleetRosterHistorySchema>;
type Issued = History['issued']['body'];
type Grant = z.infer<typeof v7AutoGrantSchema>;
type Request = z.infer<typeof v7AutoRequestSchema>;
type Head = Parameters<V7AuthorityFencePorts['restore']['stageWithoutIngressOrWorkers']>[0]['successor'];
type Ports = Parameters<typeof createV7FleetRoster>[1];
type Pin = Parameters<Ports['withCurrentRoster']>[0];
type Keys = NonNullable<ReturnType<typeof v7PrivateKey>>;
const start = 2_000_000;
const end = start + 30_000;
const digest = () => randomBytes(32).toString('base64url');
const invalid = { ok: false, error: { code: 'approval_invalid' } };
const conflict = { ok: false, error: { code: 'conflict' } };
const uncertain = { ok: false, error: { code: 'uncertain_outcome' } };
const outcome = { status: 'ok', projection: { available: true, upstreamStatus: 200 } } as const;
const value = <T>(result: Result<T, { code: string }>) => {
  if (!result.ok) throw new Error(result.error.code);
  return result.value;
};
const need = <T>(candidate: T | undefined) => {
  if (!candidate) throw new Error('Missing fixture value');
  return candidate;
};
const bound = (tenant: string, purpose: Parameters<typeof v7NewKey>[1]) => {
  const key = v7NewKey(tenant, purpose);
  return { pub: key.pub, key: need(v7PrivateKey(tenant, purpose, key.priv, key.pub)) };
};
const latch = () => {
  let release = () => {};
  const reached = new Promise<void>((resolve) => { release = resolve; });
  return { reached, release };
};
const json = (bytes: Uint8Array): unknown => JSON.parse(Buffer.from(bytes).toString('utf8'));
const fenceHeadWire = z.object({ body: z.object({ policy: z.string() }) });
const pointView = z.looseObject({ generation: z.number(), head: z.string(), quotaTotals: z.array(z.looseObject({ spent: z.number() })) });
const storedPointView = z.object({ body: z.object({ namespace: z.string(), checkpoint: pointView }) });
const unauthorized = () => Promise.resolve(err(approvalInvalid('Not a reviewed read')));
const noSeatHook: (pin: Pin | undefined) => void | Promise<void> = () => {};
const acceptCommit: (namespace: string, point: V7ReusableCheckpoint) => unknown = () => true;

const fixture = async (directory: string) => {
  const { owner, recoveryKeys } = value(initializeV7Owner(start));
  const { genesis } = owner;
  const tenant = genesis.body.tenantId;
  const scope = { tenant, installation: randomUUID(), pool: genesis.body.poolId };
  const z16Scope = { installation: scope.installation, pool: scope.pool, rootGeneration: 1 };
  const ownerSign = need(v7PrivateKey(tenant, 'owner-signing', owner.keys.signing, genesis.body.signing));
  const checkpointSigner = bound(tenant, 'owner-signing');
  const observer = bound(tenant, 'owner-signing');
  const writer = bound(tenant, 'executor-signing');
  const fencePrincipal = bound(tenant, 'agent-signing');
  const enroll = async (role: 'agent' | 'executor') => {
    const seat = value(proposeV7Device(genesis, v7SignedDigest(genesis), role, start));
    const challenge = value(await challengeV7Device(owner, seat.proposal, v7ProposalPin(seat.proposal), () => start));
    const proof = value(await proveV7Device(seat, challenge.challenge, () => start));
    const cert = value(certifyV7Device(owner, role, challenge, proof, () => start, recoveryKeys.signing));
    return { seat, cert };
  };
  const installed = await enroll('executor');
  const ep = installed.cert.body.proposal;
  const executor = { id: ep.id, signing: ep.signing, recipient: ep.recipient, writer: writer.pub, epoch: 1 };
  const roles = { executor: executor.signing, writer: writer.pub };
  const receiptSigner = need(v7PrivateKey(tenant, 'executor-signing', installed.seat.keys.signing, ep.signing));
  const decisionRecipient = need(v7PrivateKey(tenant, 'executor-recipient', installed.seat.keys.recipient, ep.recipient));
  const enrollAgent = async () => {
    const { seat, cert } = await enroll('agent');
    const { id, signing, recipient, assurance } = cert.body.proposal;
    return { cert, record: { id, signing, audience: recipient, credential: cert.body.serial, namespace: randomUUID(), assurance },
      sign: need(v7PrivateKey(tenant, 'agent-signing', seat.keys.signing, signing)),
      reply: need(v7PrivateKey(tenant, 'agent-reply', seat.keys.recipient, recipient)) };
  };
  const a = await enrollAgent();
  const b = await enrollAgent();
  const issuance: Issued['issuance'] = { scope, owner: genesis.body.signing, executor, issuedAt: start, expiresAt: end, devices: [a.record, b.record] };
  const anchor = v7Digest('fleet-roster-issuance', issuance);
  const { mode, ...compiled } = v7CompiledStatusRead;
  expect(mode).toBe('live');
  const effect = { ...compiled, profile: 'fixture.status.v1', peer: { name: v7FixturePeerName, address: '127.0.0.1',
    caSha256: digest(), spki: digest(), port: 4321 } } as const;
  const mint = (agent: typeof a, limit: number) => v7AutoGrantSchema.parse(v7Sign('auto-read-grant', tenant, {
    binding: { ...scope, mode: 'auto', roster: anchor, epoch: executor.epoch, secret: genesis.body.secretId, staticVersion: 1,
      ownerSigning: genesis.body.signing, executor: ep.id, executorSigning: ep.signing, executorRecipient: ep.recipient,
      agent: agent.record.id, credential: agent.record.credential, agentSigning: agent.record.signing, agentReply: agent.record.audience, effect },
    issuedAt: start, expiresAt: end, limit,
  }, ownerSign));
  const first = mint(a, 2);
  const second = mint(b, 3);
  const signIssued = (body: Issued, signer = ownerSign) => v7Sign('fleet-roster', tenant, body, signer);
  const enrollProof = (agent: typeof a) => v7Sign('fleet-device-enrollment', tenant, { anchor, device: agent.record }, agent.sign).signature;
  const issued = signIssued({ version: 1, revision: 1, previous: null, issuance, possession: [enrollProof(a), enrollProof(b)],
    grants: [v7SignedDigest(first), v7SignedDigest(second)] });
  const headId = v7SignedDigest(issued);
  const signSuccessor = (carriedGrant = v7SignedDigest(second), previous = headId, signer = ownerSign) =>
    v7Sign('fleet-roster', tenant, { version: 1, revision: 2, previous, carriedGrant } as const, signer);
  const successor = signSuccessor();
  const history: History = { issued, successor };
  const namespaceA = v7FleetJournalNamespace(scope, a.record, v7SignedDigest(first));
  const namespaceB = v7FleetJournalNamespace(scope, b.record, v7SignedDigest(second));
  const deliver = (grant = first, key = a.sign, coordinates: Partial<Request['body']> = {}) => ({ grant,
    request: v7Sign('auto-read-request', tenant, { ...scope, mode: 'auto', grant: v7SignedDigest(grant), job: digest(), nonce: digest(),
      issuedAt: start, expiresAt: end, ...coordinates } as const, key) });
  const open = (receipt: Parameters<typeof openV7Approval>[0], key = a.reply) => openV7Approval(receipt, 'receipt', tenant,
    v7AutoReceiptSchema, { purpose: 'executor-signing', spki: ep.signing }, key);
  const lease = { issuedAt: start, expiresAt: end, credentialExpiresAt: end, certificateExpiresAt: end, policyExpiresAt: end,
    drainMs: 1, agent: fencePrincipal.pub, grant: digest() };
  const z16Head: Head = { sequence: 1, previous: null, clockFloor: start, scope: z16Scope, roles, epoch: executor.epoch,
    policy: headId, namespace: digest(), retireAfter: end + lease.drainMs, lease, retiredKeys: [], jobs: [], receipts: [],
    journal: { watermark: 0, spent: 0, digest: digest() }, restore: null };
  const fenceSign = (head: unknown, key = writer.key) => ({ ...v7Sign('authority-head', scope.installation, head, ownerSign),
    writerSignature: v7Sign('authority-head', scope.installation, head, key).signature });
  const initial = fenceSign(z16Head);
  let current = initial;
  let floor = 0;
  let queued = Promise.resolve();
  const lock = join(directory, 'pool-lock');
  const journals = join(directory, 'journals');
  const witnesses = join(directory, 'witnesses');
  await Promise.all([lock, journals, witnesses].map((path) => mkdir(path, { mode: 0o700 })));
  const authority = (pin?: Pin, localRoles = roles) => {
    const fencePorts: V7AuthorityFencePorts = {
      withExclusivePoolAuthority: async (task) => {
        const previous = queued;
        const next = latch();
        queued = next.reached;
        try { await previous; return await withV7Lock(lock, task); }
        finally { next.release(); }
      },
      readLocalCheckpoint: () => Promise.resolve(v7CanonicalBytes(current)),
      readOwnerAuthenticatedLatest: (nonce) => observeAuthority('owner', nonce, ownerSign),
      readIndependentOwnerCopy: (nonce) => observeAuthority('independent', nonce, observer.key),
      confirmActiveRoleSeat: async (target) => {
        await controls.onSeat(pin);
        return controls.active && target.checkpoint === v7SignedDigest(current) && (!pin ||
          (fenceHeadWire.parse(current).body.policy === pin.head && target.roles.executor === pin.executor.signing));
      },
      trustedNow: () => controls.now,
      readDurableClockFloor: () => Promise.resolve(floor),
      raiseDurableClockFloor: (next) => { floor = next; return Promise.resolve(true); },
      signExactSuccessor: (proposal) => Promise.resolve(v7CanonicalBytes(fenceSign(json(proposal)))),
      compareAndSwapDurableCheckpoints: ({ previous, signed }) => {
        expect(previous).toBe(v7SignedDigest(current));
        current = z.strictObject({ format: z.literal(7), kind: z.literal('authority-head'), body: z.unknown(),
          signature: z.string(), writerSignature: z.string() }).parse(json(signed));
        return Promise.resolve(true);
      },
      stopRolesDirectly: () => Promise.resolve(undefined),
      runBoundedApprovedEffect: () => Promise.resolve(undefined),
      readStoredSealedReceipt: () => Promise.resolve(undefined),
      restore: { confirmCleanIsolatedSeat: () => Promise.resolve(undefined), authenticateOfflineMaterials: () => Promise.resolve(undefined),
        stageWithoutIngressOrWorkers: () => Promise.resolve(undefined), openOnlyAtCheckpoint: () => Promise.resolve(undefined) },
    };
    return value(createV7AuthorityFence({ scope: z16Scope, owner: genesis.body.signing, independent: observer.pub, localRoles }, fencePorts));
  };
  const observeAuthority = (source: string, nonce: string, key: Keys) => Promise.resolve({ signed: v7CanonicalBytes(current),
    signature: v7Sign(`authority-observed-${source}`, scope.installation, { nonce, scope: z16Scope, checkpoint: v7SignedDigest(current) }, key).signature });
  const checkpointPath = (ns: string) => join(witnesses, `${ns}.json`);
  const snapshotPath = (ns: string) => join(journals, ns, 'reusable-journal.json');
  const loadSaved = async (ns: string) => json(await readFile(checkpointPath(ns)));
  const loadPoint = async (ns: string) => storedPointView.parse(await loadSaved(ns)).body.checkpoint;
  const savePoint = (namespace: string, checkpoint: V7ReusableCheckpoint) =>
    writeV7File(witnesses, `${namespace}.json`, v7Sign('fleet-journal-checkpoint', tenant, { namespace, checkpoint }, checkpointSigner.key));
  const signedPoint = (namespace: string, nonce: string, saved: unknown, signer = checkpointSigner.key) =>
    v7CanonicalBytes(v7Sign('fleet-journal-observation', tenant, { namespace, nonce, saved }, signer));
  const controls = {
    now: start,
    active: true,
    localExecutor: roles.executor,
    roster: (): unknown => v7CanonicalBytes({ issued }),
    onSeat: noSeatHook,
    observe: (namespace: string, nonce: string, checkpoint: unknown): unknown => signedPoint(namespace, nonce, checkpoint),
    committed: acceptCommit,
  };
  const effects: { deadline: number }[] = [];
  const ports: Ports = {
    decisionRecipient, receiptSigner, trustedClockFloor: () => controls.now, monotonicTime: () => performance.now(),
    readRoster: () => Promise.resolve(controls.roster()),
    async withCurrentRoster(pin, task) {
      const secured = await authority(pin, { ...roles, executor: controls.localExecutor }).withCurrentWriter({ installation: pin.scope.installation, pool: pin.scope.pool,
        epoch: pin.executor.epoch, writer: pin.executor.writer }, task);
      return secured.ok ? secured.value : secured;
    },
    observeCheckpoint: async (ns, nonce) => controls.observe(ns, nonce, await loadSaved(ns)),
    commitCheckpoint: async (ns, before, after) => {
      const actual = storedPointView.parse(await loadSaved(ns)).body;
      expect(actual).toEqual({ namespace: ns, checkpoint: before });
      expect(after).toMatchObject({ generation: before.generation + 1, previous: before.head });
      value(await savePoint(ns, after));
      return controls.committed(ns, after);
    },
    performRead: (received, deadline) => {
      expect(received).toEqual(effect);
      expect(deadline.at).toBeGreaterThan(controls.now);
      effects.push({ deadline: deadline.at });
      return Promise.resolve(ok(outcome));
    },
  };
  const pins = { scope, owner: genesis.body.signing, checkpointSigner: checkpointSigner.pub, directory: journals };
  const build = (overrides: Partial<Ports> = {}) => value(createV7FleetRoster(pins, { ...ports, ...overrides }));
  const init = async (ns: string) => {
    await mkdir(join(journals, ns), { mode: 0o700 });
    let point: V7ReusableCheckpoint | null = null;
    const journal = value(createV7ReusableJournal({ scope, directory: join(journals, ns), limits: { records: 64, bytes: v7MaxWireBytes } }, {
      ...ports, readLatestAuthenticated: () => Promise.resolve(ok(point)), compareAndCommit: unauthorized,
      readVerifiedCurrent: unauthorized, performApprovedRead: unauthorized,
    }));
    point = journal.genesisCheckpoint;
    value(await savePoint(ns, point));
    value(await journal.initialize());
  };
  await init(namespaceA);
  await init(namespaceB);
  const advance = async () => {
    controls.now += 1;
    value(await authority().renew({ policy: v7SignedDigest(successor), lease }));
    controls.roster = () => v7CanonicalBytes(history);
  };
  const run = (delivery: unknown, runtime = build()) => runtime.runAuto(v7CanonicalBytes(delivery));
  const legacy = { format: 7, kind: 'enrollment-roster', genesis, agent: a.cert, executor: installed.cert } as const;
  return { a, b, scope, first, second, issued, history, legacy, signIssued, signSuccessor, deliver, open, controls, effects, ports, pins,
    build, advance, run, loadPoint, signedPoint, namespaceA, namespaceB, snapshotPath, ownerSign, checkpointPath };
};

const trial = async (test: (world: Awaited<ReturnType<typeof fixture>>) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-roster-'));
  try { await test(await fixture(directory)); }
  finally { await rm(directory, { recursive: true, force: true }); }
};

describe('v7 fleet roster', () => {
  it('interleaves two independently enrolled reads, fences revocation and preserves the surviving journal across restart', () => trial(async (f) => {
    const aFirst = f.deliver();
    const bFirst = f.deliver(f.second, f.b.sign, { job: aFirst.request.body.job, nonce: aFirst.request.body.nonce });
    const waiting = latch();
    const resume = latch();
    f.controls.committed = async (ns, point) => {
      if (ns === f.namespaceA && point.generation === 1) {
        waiting.release();
        await resume.reached;
      }
      return true;
    };
    const one = f.run(aFirst);
    await Promise.race([waiting.reached, one.then(() => { throw new Error('First journal did not reserve'); })]);
    try {
      const other = value(await f.run(bFirst));
      expect(value(await f.open(other, f.b.reply)).body).toMatchObject({ outcome, sequence: 1 });
      expect((await f.open(other)).ok).toBe(false);
      expect(f.effects).toHaveLength(1);
    } finally { resume.release(); }
    const first = value(await one);
    expect(value(await f.open(first)).body).toMatchObject({ outcome, sequence: 1 });
    expect((await f.open(first, f.b.reply)).ok).toBe(false);
    expect(await f.run(aFirst)).toEqual(ok(first));
    value(await f.run(f.deliver()));
    expect(await f.run(f.deliver())).toMatchObject(conflict);
    expect(f.effects).toHaveLength(3);
    expect(await f.loadPoint(f.namespaceA)).toMatchObject({ receiptSequence: 2, quotaTotals: [{ spent: 2 }] });
    const before = pointView.parse(await f.loadPoint(f.namespaceB));
    await f.advance();
    expect(await f.run(aFirst)).toMatchObject(invalid);
    expect(await f.run(f.deliver())).toMatchObject(invalid);
    const replay = value(await f.run(bFirst));
    expect(value(await f.open(replay, f.b.reply)).body.sequence).toBe(1);
    expect(await f.loadPoint(f.namespaceB)).toMatchObject(before);
    const surviving = value(await f.run(f.deliver(f.second, f.b.sign), f.build()));
    expect(value(await f.open(surviving, f.b.reply)).body).toMatchObject({ sequence: 2, grant: v7SignedDigest(f.second) });
    value(await f.run(f.deliver(f.second, f.b.sign)));
    expect(await f.run(f.deliver(f.second, f.b.sign))).toMatchObject(conflict);
    expect(await f.loadPoint(f.namespaceB)).toMatchObject({ receiptSequence: 3, quotaTotals: [{ spent: 3 }] });
    expect(f.effects).toHaveLength(5);
  }));

  it('rejects relay-admitted wrong signers, audience, malformed envelopes and invalid grant signatures, including replay', () => trial(async (f) => {
    const genuine = f.deliver();
    value(await f.run(genuine));
    expect(await f.run(f.deliver(f.first, f.b.sign, genuine.request.body))).toMatchObject(invalid);
    const signed = f.deliver({ ...f.first, signature: f.second.signature }, f.a.sign, genuine.request.body);
    expect(await f.run(signed)).toMatchObject(invalid);
    expect(await f.run(f.deliver(f.second, f.a.sign))).toMatchObject(invalid);
    expect(await f.run(f.deliver(f.first, f.a.sign, { grant: v7SignedDigest(f.second) }))).toMatchObject(invalid);
    expect(await f.run(f.deliver(f.first, f.a.sign, { tenant: randomUUID() }))).toMatchObject(invalid);
    expect(await f.run({ ...genuine, directory: f.pins.directory })).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(await f.build().runAuto(genuine)).toMatchObject(invalid);
    expect(f.effects).toHaveLength(1);
  }));

  it('rejects stale inputs even when correctly signed, and independently fences the executor', () => trial(async (f) => {
    const b = f.deliver(f.second, f.b.sign);
    value(await f.run(b));
    const issuedOnly = f.controls.roster;
    const { issued } = f;
    const fork = f.signIssued({ ...issued.body, grants: [digest(), v7SignedDigest(f.second)] });
    f.controls.roster = () => v7CanonicalBytes({ issued: fork });
    expect(await f.run(b)).toMatchObject(conflict);
    f.controls.roster = issuedOnly;
    f.controls.active = false;
    expect(await f.run(b)).toMatchObject(conflict);
    f.controls.active = true;
    const rival = bound(f.scope.tenant, 'executor-signing');
    expect(await f.run(b, f.build({ receiptSigner: rival.key }))).toMatchObject(invalid);
    f.controls.localExecutor = rival.pub;
    expect(await f.run(b)).toMatchObject(conflict);
    f.controls.localExecutor = issued.body.issuance.executor.signing;
    await f.advance();
    f.controls.roster = issuedOnly;
    expect(await f.run(b)).toMatchObject(conflict);
    expect(f.effects).toHaveLength(1);
  }));

  it('does not dispatch a reserved read if policy revokes its device before issue', () => trial(async (f) => {
    f.controls.committed = async (ns, point) => {
      if (ns === f.namespaceA && point.generation === 1) await f.advance();
      return true;
    };
    const pending = f.deliver();
    expect(await f.run(pending)).toMatchObject(invalid);
    expect(await f.run(pending)).toMatchObject(invalid);
    expect(await f.loadPoint(f.namespaceA)).toMatchObject({ receiptSequence: 0, quotaTotals: [{ spent: 1 }] });
    expect(f.effects).toHaveLength(0);
    value(await f.run(f.deliver(f.second, f.b.sign)));
  }));

  it('refuses mixed roster schemas, duplicate enrollment pins and unsigned or conflicting lineage', () => trial(async (f) => {
    const { issued } = f;
    const { issuance, grants, possession } = issued.body;
    const [a, b] = issuance.devices;
    const fake = bound(f.scope.tenant, 'owner-signing');
    const trialDevice = (overrides: Partial<typeof b>) => ({ issued: f.signIssued({ ...issued.body,
      issuance: { ...issuance, devices: [a, { ...b, ...overrides }] } }) });
    const rosters = [
      f.legacy,
      { issued: f.legacy },
      trialDevice({ id: a.id }),
      trialDevice({ credential: a.credential }),
      trialDevice({ namespace: a.namespace }),
      trialDevice({ signing: a.signing }),
      trialDevice({ audience: a.audience }),
      trialDevice({ signing: a.audience }),
      trialDevice({ assurance: 'hardware-required' }),
      { issued: f.signIssued({ ...issued.body, possession: [possession[1], possession[0]] }) },
      { issued: f.signIssued({ ...issued.body, grants: [grants[0], grants[0]] }) },
      { issued: f.signIssued(issued.body, fake.key) },
      { issued, successor: f.signSuccessor(grants[0], digest()) },
      { issued, successor: f.signSuccessor(grants[0], v7SignedDigest(issued), fake.key) },
      { issued, successor: { ...f.history.successor, body: { ...f.history.successor?.body, revision: 1 } } },
    ];
    const request = f.deliver();
    expect(createV7FleetRoster({ ...f.pins, directory: 'relative' }, f.ports)).toMatchObject(invalid);
    expect(await f.run(request, value(createV7FleetRoster({ ...f.pins, checkpointSigner: f.pins.owner }, f.ports)))).toMatchObject(invalid);
    for (const roster of rosters) {
      f.controls.roster = () => v7CanonicalBytes(roster);
      expect(await f.run(request)).toMatchObject(invalid);
    }
    expect(f.effects).toHaveLength(0);
  }));

  it('validates the grant mapping even if the owner signature and roster grant digest are valid', () => trial(async (f) => {
    const { issued } = f;
    const { binding } = f.first.body;
    const variants: Partial<Grant['body']['binding']>[] = [
      { roster: v7RosterPin(f.legacy) }, { tenant: randomUUID() }, { epoch: 2 }, { ownerSigning: f.b.record.signing },
      { executor: randomUUID() }, { executorSigning: f.b.record.signing }, { executorRecipient: f.b.record.audience },
      { agent: f.b.record.id }, { credential: f.b.record.credential }, { agentSigning: f.b.record.signing },
      { agentReply: f.b.record.audience },
    ];
    const refusedBeforeFence = f.build({ withCurrentRoster: () => { throw new Error('Rejected grant reached the pool fence'); } });
    for (const change of variants) {
      const grant = v7Sign('auto-read-grant', f.scope.tenant, { ...f.first.body, binding: { ...binding, ...change } }, f.ownerSign);
      f.controls.roster = () => v7CanonicalBytes({ issued: f.signIssued({ ...issued.body, grants: [v7SignedDigest(grant), issued.body.grants[1]] }) });
      expect(await f.run(f.deliver(grant), refusedBeforeFence)).toMatchObject(invalid);
    }
    f.controls.roster = () => v7CanonicalBytes({ issued });
    const unlisted = v7Sign('auto-read-grant', f.scope.tenant, { ...f.first.body, limit: 3 }, f.ownerSign);
    expect(await f.run(f.deliver(unlisted), refusedBeforeFence)).toMatchObject(invalid);
    expect(f.effects).toHaveLength(0);
  }));

  it('withholds cached ciphertext if the head moves while the journal is being read', () => trial(async (f) => {
    const job = f.deliver(f.second, f.b.sign);
    const receipt = value(await f.run(job));
    const observe = f.controls.observe;
    f.controls.observe = async (...args) => {
      f.controls.observe = observe;
      await f.advance();
      return observe(...args);
    };
    expect(await f.run(job)).toMatchObject(invalid);
    expect(await f.run(job)).toEqual(ok(receipt));
    expect(f.effects).toHaveLength(1);
  }));

  it('fails closed when the issue-time lease check or deadline expires', () => trial(async (f) => {
    const refuseLease = f.build({ withCurrentRoster: (pin, callback) => f.ports.withCurrentRoster(pin, (lease) =>
      callback({ check: unauthorized, sample: () => lease.sample() })) });
    expect(await f.run(f.deliver(), refuseLease)).toMatchObject(invalid);
    const revokeLease = f.build({ withCurrentRoster: (pin, callback) => f.ports.withCurrentRoster(pin, (lease) =>
      callback({ check: () => lease.check(), sample: () => undefined })) });
    expect(await f.run(f.deliver(), revokeLease)).toMatchObject(invalid);
    let reads = 0;
    const scoped = f.build({ readRoster: () => { reads += 1; return f.ports.readRoster(); } });
    f.controls.onSeat = () => { if (reads === 4) f.controls.now = start + 1_000; };
    expect(await f.run(f.deliver(), scoped)).toMatchObject(uncertain);
    expect(f.effects).toHaveLength(0);
  }));

  it('does not dispatch on missing checkpoint proof or unacknowledged debit', () => trial(async (f) => {
    f.controls.observe = () => undefined;
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    f.controls.observe = f.signedPoint;
    f.controls.committed = () => false;
    const pending = f.deliver();
    expect(await f.run(pending)).toMatchObject(uncertain);
    expect(await f.run(pending)).toMatchObject(uncertain);
    expect(f.effects).toHaveLength(0);
  }));

  it('refuses physical journal swaps and reversed or stale signed checkpoint observations', () => trial(async (f) => {
    value(await f.run(f.deliver()));
    const path = f.snapshotPath(f.namespaceA);
    const local = await readFile(path);
    await writeFile(path, await readFile(f.snapshotPath(f.namespaceB)), { mode: 0o600 });
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    await writeFile(path, local, { mode: 0o600 });
    f.controls.observe = (_ns, nonce, point) => f.signedPoint(f.namespaceB, nonce, point);
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    f.controls.observe = (ns, _nonce, point) => f.signedPoint(ns, digest(), point);
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    f.controls.observe = (ns, nonce, point) => f.signedPoint(ns, nonce, point, f.ownerSign);
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    f.controls.observe = f.signedPoint;
    const file = f.checkpointPath(f.namespaceA);
    await writeFile(file, await readFile(f.checkpointPath(f.namespaceB)), { mode: 0o600 });
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    await writeFile(path, await readFile(f.snapshotPath(f.namespaceB)), { mode: 0o600 });
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    const savedSchema = z.looseObject({ body: z.looseObject({ namespace: z.string() }) });
    f.controls.observe = (ns, nonce, saved) => {
      const swapped = savedSchema.parse(saved);
      return f.signedPoint(ns, nonce, { ...swapped, body: { ...swapped.body, namespace: ns } });
    };
    expect(await f.run(f.deliver())).toMatchObject(uncertain);
    expect(f.effects).toHaveLength(1);
  }));
});
