import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import { describe, expect, it, vi } from 'vitest';
import { parseAllDocuments } from 'yaml';
import { z } from 'zod';

import { v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import { reconcileV7Promotion, type V7PromotionPorts } from './v7-promotion-verifier.ts';
import { planV7StagingOverlay } from './v7-staging-overlay.ts';

const owner = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const overlaySigner = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const otherOwner = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const spki = (key: typeof owner.publicKey) => key.export({ type: 'spki', format: 'der' }).toString('base64url');
const installation = {
  origin: 'https://zero-trust-ai-bridge-v7.example.invalid', namespace: 'zero-trust-ai-bridge',
  tenantId: 'aa113cae-285c-4374-ada6-9c2e0b9668dd',
} as const;
const otherTenant = '7d862f73-ba65-43c5-9537-e93d75be2584';
const pins = { installation, ownerSpki: spki(owner.publicKey) };
const repo = 'ghcr.io/coderoadpl/ztab-control-plane-v7-staging';
const image = (hex: string) => `${repo}@sha256:${hex.repeat(64)}`;
const sha = (data: string | Uint8Array) => createHash('sha256').update(data).digest('hex');
const preparation = (image: string, active: boolean) => ({
  origin: installation.origin,
  image,
  pullRef: 'ztab-v7-staging-pull',
  identity: {
    ZTAB_V7_TENANT: installation.tenantId,
    ZTAB_V7_SIGNER_SPKI: spki(overlaySigner.publicKey),
    ZTAB_V7_READER_SHA256: Buffer.alloc(32, 1).toString('base64url'),
    ZTAB_V7_WRITER_SHA256: Buffer.alloc(32, 2).toString('base64url'),
    ZTAB_V7_MAIL_AGENT_SHA256: Buffer.alloc(32, 3).toString('base64url'),
    ZTAB_V7_MAIL_OWNER_SHA256: Buffer.alloc(32, 4).toString('base64url'),
    ZTAB_V7_MAIL_EXECUTOR_SHA256: Buffer.alloc(32, 5).toString('base64url'),
  },
  ...(active ? { activation: { S1: true, S2a: true, S3: true } } : {}),
});
type Body = {
  installation: { origin: string; namespace: string; tenantId: string };
  sequence: number;
  priorAccepted: string | null;
  sourceSha: string;
  promotionSha: string;
  renderSha256: string;
  image: string;
};
const signed = (body: Body, key = owner.privateKey) => ({
  format: 7,
  kind: 'staging-promotion',
  body,
  signature: sign('sha256', v7CanonicalBytes([v7Protocol, 'staging-promotion', body.installation.tenantId, body]),
    { key, dsaEncoding: 'ieee-p1363' }).toString('base64url'),
});
const makeCandidate = (revision: string, artifact: string, sequence = 1, priorAccepted: string | null = null, active = false) => {
  const input = preparation(image(artifact), active);
  const report = planV7StagingOverlay(input, 'https://zero-trust-ai-bridge-v7.example.invalid');
  const body = {
    installation, sequence, priorAccepted, sourceSha: artifact.repeat(40), promotionSha: revision.repeat(40),
    renderSha256: report.renderSha256, image: input.image,
  };
  const wire = v7CanonicalBytes(signed(body));
  const applied = { ...body, phase: 'accepted', manifestSha256: sha(wire) } as const;
  const checkout = { promotionSha: body.promotionSha, sourceSha: body.sourceSha, input, renderBytes: Buffer.from(report.yaml) };
  const provenance = { sourceSha: body.sourceSha, image: body.image, platform: 'linux/amd64', artifact: 'platform-manifest', installation };
  return { body, report, wire, applied, checkout, provenance };
};

const h1 = makeCandidate('a', '1');
const h2 = makeCandidate('b', '2', 2, sha(v7CanonicalBytes(h1.applied)));
const h2Fork = makeCandidate('c', '3', 2, sha(v7CanonicalBytes(h1.applied)));
const h3Rollback = makeCandidate('d', '1', 3, sha(v7CanonicalBytes(h2.applied)));
const genesis = { phase: 'genesis', installation, sequence: 0, priorAccepted: null } as const;
const allCandidates = [h1, h2, h2Fork, h3Rollback];
type Candidate = ReturnType<typeof makeCandidate>;
type Guard = Parameters<Parameters<V7PromotionPorts['checkpoint']['withExclusive']>[1]>[0];
type Checkpoint = Parameters<Guard['compareAndWriteDurably']>[0];

const latch = () => {
  let open = () => undefined;
  const wait = new Promise<void>((resolve) => { open = () => { resolve(); return undefined; }; });
  return { open, wait };
};
const checkpointStore = () => {
  let latest: Checkpoint = genesis;
  let ownerCopy: Checkpoint = genesis;
  let idle = Promise.resolve();
  let locked = false;
  const writes: Checkpoint[] = [];
  const snapshot = () => structuredClone({ latest, ownerCopy });
  const readAuthenticatedLatest = vi.fn((): Promise<unknown> => {
    expect(locked).toBe(true);
    return Promise.resolve(snapshot());
  });
  const write: Guard['compareAndWriteDurably'] = (expected, next) => {
    expect(locked).toBe(true);
    if (!isDeepStrictEqual(expected, latest) || !isDeepStrictEqual(expected, ownerCopy)) return Promise.resolve(false);
    latest = structuredClone(next);
    ownerCopy = structuredClone(next);
    writes.push(structuredClone(next));
    return Promise.resolve(true);
  };
  const compareAndWriteDurably = vi.fn(write);
  const withExclusive: V7PromotionPorts['checkpoint']['withExclusive'] = async (target, run) => {
    expect(target).toEqual(installation);
    const predecessor = idle;
    const current = latch();
    idle = current.wait;
    await predecessor;
    expect(locked).toBe(false);
    locked = true;
    try {
      return await run({ readAuthenticatedLatest, compareAndWriteDurably });
    } finally {
      locked = false;
      current.open();
    }
  };
  return { snapshot, writes, write, readAuthenticatedLatest, compareAndWriteDurably, withExclusive, locked: () => locked };
};
const objects = (yaml: string) => z.array(z.looseObject({ metadata: z.looseObject({ name: z.string() }) }))
  .parse(parseAllDocuments(yaml).map((doc): unknown => {
    const value: unknown = doc.toJS();
    return value;
  }));
const confirmed = (candidate: Candidate) => ({
  state: 'present', promotionSha: candidate.body.promotionSha, ready: true, resources: objects(candidate.report.yaml),
  imageIds: { plane: candidate.body.image, 'prepare-data': candidate.body.image },
});
const disposable = () => ({ state: 'empty-disposable', resources: [] });
const rig = (store = checkpointStore(), candidates = allCandidates) => {
  let live: unknown = disposable();
  const workloadWrites: { bytes: Buffer; checkpoint: Checkpoint }[] = [];
  const checkoutExact = vi.fn((revision: string): Promise<unknown> =>
    Promise.resolve(candidates.find((candidate) => candidate.body.promotionSha === revision)?.checkout));
  const observeCompatiblePlatformImage = vi.fn<V7PromotionPorts['pull']['observeCompatiblePlatformImage']>((target, image) => {
    expect(target).toEqual(installation);
    return Promise.resolve(candidates.find((candidate) => candidate.body.image === image)?.provenance);
  });
  const readBack = vi.fn<V7PromotionPorts['workload']['readBack']>((target) => {
    expect(store.locked()).toBe(true);
    expect(target).toEqual(installation);
    return Promise.resolve(structuredClone(live));
  });
  const apply: V7PromotionPorts['workload']['applyVerified'] = (target, bytes) => {
    expect(store.locked()).toBe(true);
    expect(target).toEqual(installation);
    const { latest, ownerCopy } = store.snapshot();
    expect(ownerCopy).toEqual(latest);
    expect(latest.phase).not.toBe('genesis');
    const match = latest.phase === 'genesis' ? undefined : candidates.find(({ body }) => body.promotionSha === latest.promotionSha);
    if (!match) throw new Error('Missing fixture for scoped write');
    expect(Buffer.from(bytes)).toEqual(match.checkout.renderBytes);
    workloadWrites.push({ bytes: Buffer.from(bytes), checkpoint: latest });
    live = { ...confirmed(match), resources: objects(Buffer.from(bytes).toString('utf8')) };
    return Promise.resolve();
  };
  const applyVerified = vi.fn(apply);
  const ports: V7PromotionPorts = {
    checkpoint: { withExclusive: store.withExclusive }, pull: { checkoutExact, observeCompatiblePlatformImage },
    workload: { readBack, applyVerified },
  };
  const reconcile = (wire: Uint8Array, authority: unknown = pins) => reconcileV7Promotion(authority, wire, ports);
  return { store, checkoutExact, observeCompatiblePlatformImage, applyVerified, readBack, apply, reconcile, workloadWrites,
    snapshot: () => structuredClone(live), setLive: (data: unknown) => { live = data; } };
};
const receipt = (candidate: Candidate, state: 'accepted' | 'rematerialized' | 'unchanged' = 'accepted') => ({
  state, sequence: candidate.body.sequence, manifestSha256: sha(candidate.wire), renderSha256: candidate.body.renderSha256,
  inventory: candidate.report.inventory,
});
const refusal = (reason: string) => ({ state: 'suspended', reason });
const expectNoWrites = (fixture: ReturnType<typeof rig>, before: unknown = disposable()) => {
  expect(fixture.applyVerified).not.toHaveBeenCalled();
  expect(fixture.workloadWrites).toEqual([]);
  expect(fixture.store.compareAndWriteDurably).not.toHaveBeenCalled();
  expect(fixture.store.writes).toEqual([]);
  expect(fixture.snapshot()).toEqual(before);
};

const unsigned = { format: 7, kind: 'staging-promotion', body: h1.body };

describe('detached staging promotion', () => {
  it.each([
    ['unsigned', v7CanonicalBytes(unsigned)],
    ['empty signature', v7CanonicalBytes({ ...unsigned, signature: '' })],
    ['bad signature', v7CanonicalBytes({ ...unsigned, signature: Buffer.alloc(64).toString('base64url') })],
    ['wrong signer', v7CanonicalBytes(signed(h1.body, otherOwner.privateKey))],
    ['noncanonical envelope', Buffer.concat([h1.wire, Buffer.from('\n')])],
    ['unknown envelope field', v7CanonicalBytes({ ...signed(h1.body), ownerSpki: pins.ownerSpki })],
    ['wrong installation', v7CanonicalBytes(signed({ ...h1.body, installation: { ...installation, tenantId: otherTenant } }))],
    ['wrong namespace', v7CanonicalBytes(signed({ ...h1.body, installation: { ...installation, namespace: 'a1' } }))],
    ['unsafe sequence', v7CanonicalBytes(signed({ ...h1.body, sequence: Number.MAX_SAFE_INTEGER + 1 }))],
    ['non-genesis null predecessor', v7CanonicalBytes(signed({ ...h1.body, sequence: 2 }))],
    ['bad Git SHA', v7CanonicalBytes(signed({ ...h1.body, promotionSha: 'A'.repeat(40) }))],
    ['mutable image tag', v7CanonicalBytes(signed({ ...h1.body, image: `${repo}:staging` }))],
    ['different repository', v7CanonicalBytes(signed({ ...h1.body, image: h1.body.image.replace('-staging@', '@') }))],
  ])('refuses %s before reading owner state or releasing a write', async (_label, wire) => {
    const fixture = rig();
    expect(await fixture.reconcile(wire)).toEqual(refusal('invalid-approval'));
    expect(fixture.store.readAuthenticatedLatest).not.toHaveBeenCalled();
    expectNoWrites(fixture);
  });

  it.each([spki(otherOwner.publicKey), Buffer.alloc(91).toString('base64url')])('refuses an incorrect or invalid independent owner pin', async (ownerSpki) => {
    const fixture = rig();
    expect(await fixture.reconcile(h1.wire, { ...pins, ownerSpki })).toEqual(refusal('invalid-approval'));
    expectNoWrites(fixture);
  });

  it.each([
    ['observed promotion SHA', { ...h1.checkout, promotionSha: h2.body.promotionSha }, h1.provenance, h1.body],
    ['observed source SHA', { ...h1.checkout, sourceSha: h2.body.sourceSha }, h1.provenance, h1.body],
    ['independent provenance source', h1.checkout, h2.provenance, h1.body],
    ['provenance image', h1.checkout, { ...h1.provenance, image: h2.body.image }, h1.body],
    ['provenance installation', h1.checkout, { ...h1.provenance, installation: { ...installation, tenantId: otherTenant } }, h1.body],
    ['manifest index', h1.checkout, { ...h1.provenance, artifact: 'index' }, h1.body],
    ['wrong platform', h1.checkout, { ...h1.provenance, platform: 'linux/arm64' }, h1.body],
    ['missing provenance', h1.checkout, undefined, h1.body],
    ['render input image different from approval', h2.checkout, h1.provenance, { ...h1.body, promotionSha: h2.body.promotionSha, sourceSha: h2.body.sourceSha }],
    ['render input tenant', { ...h1.checkout, input: { ...h1.checkout.input, identity: { ...h1.checkout.input.identity, ZTAB_V7_TENANT: otherTenant } } }, h1.provenance, h1.body],
    ['render input origin', { ...h1.checkout, input: { ...h1.checkout.input, origin: 'https://not-staging.invalid' } }, h1.provenance, h1.body],
    ['signed digest not matching bytes', h1.checkout, h1.provenance, { ...h1.body, renderSha256: h2.body.renderSha256 }],
  ] as const)('refuses %s even with fresh owner approval', async (_label, checkout, provenance, body) => {
    const fixture = rig();
    fixture.checkoutExact.mockResolvedValueOnce(checkout);
    fixture.observeCompatiblePlatformImage.mockResolvedValueOnce(provenance);
    expect(await fixture.reconcile(v7CanonicalBytes(signed(body)))).toEqual(refusal('candidate-mismatch'));
    expectNoWrites(fixture);
  });

  it.each([
    ['object spec', h1.report.yaml.replace('replicas: 1', 'replicas: 2')],
    ['wrong namespace', h1.report.yaml.replace('namespace: zero-trust-ai-bridge', 'namespace: a1')],
    ['alternate object', h1.report.yaml.replace('kind: Service', 'kind: Secret')],
    ['missing object', h1.report.yaml.slice(0, h1.report.yaml.lastIndexOf('---\n'))],
    ['duplicate object', `${h1.report.yaml}---\n${h1.report.yaml.split('---\n')[0] ?? ''}`],
    ['duplicate YAML key', h1.report.yaml.replace('kind: Service', 'kind: Service\nkind: Service')],
    ['unsigned activation flags', planV7StagingOverlay(preparation(h1.body.image, true), 'https://zero-trust-ai-bridge-v7.example.invalid').yaml],
    ['equivalent but noncanonical YAML', `\n${h1.report.yaml}`],
  ])('refuses a signed render containing %s', async (_label, yaml) => {
    const fixture = rig();
    expect(yaml).not.toBe(h1.report.yaml);
    fixture.checkoutExact.mockResolvedValueOnce({ ...h1.checkout, renderBytes: Buffer.from(yaml) });
    expect(await fixture.reconcile(v7CanonicalBytes(signed({ ...h1.body, renderSha256: sha(yaml) })))).toEqual(refusal('candidate-mismatch'));
    expectNoWrites(fixture);
  });
});

describe('independent checkpoint and scoped workload', () => {
  it('accepts genesis → H1 → H2; a fresh reconciler refuses authentic H1, rematerializes only exact H2, and retries with no writes', async () => {
    const original = rig();
    expect(await original.reconcile(h1.wire)).toEqual(receipt(h1));
    expect(await original.reconcile(h2.wire)).toEqual(receipt(h2));
    expect(original.store.writes).toEqual([{ ...h1.applied, phase: 'pending' }, h1.applied, { ...h2.applied, phase: 'pending' }, h2.applied]);
    expect(original.workloadWrites.map(({ checkpoint }) => checkpoint)).toEqual([{ ...h1.applied, phase: 'pending' }, { ...h2.applied, phase: 'pending' }]);
    expect(original.snapshot()).toEqual(confirmed(h2));
    const fresh = rig(original.store);
    original.store.compareAndWriteDurably.mockClear();
    expect(await fresh.reconcile(h1.wire)).toEqual(refusal('not-current-or-next'));
    expect(fresh.checkoutExact).not.toHaveBeenCalled();
    expect(await fresh.reconcile(h3Rollback.wire)).toEqual(refusal('live-mismatch'));
    expect(fresh.applyVerified).not.toHaveBeenCalled();
    expect(fresh.snapshot()).toEqual(disposable());
    expect(await fresh.reconcile(h2.wire)).toEqual(receipt(h2, 'rematerialized'));
    expect(fresh.snapshot()).toEqual(confirmed(h2));
    expect(fresh.workloadWrites).toEqual([{ bytes: h2.checkout.renderBytes, checkpoint: h2.applied }]);
    const observed = confirmed(h2);
    fresh.setLive({ ...observed, resources: observed.resources.reverse().map((resource) => ({
      ...resource, metadata: { ...resource.metadata, uid: 'owned-by-server', resourceVersion: '17', generation: 1,
        creationTimestamp: '2026-01-02T03:04:05Z', managedFields: [] }, status: { observedGeneration: 1 },
    })) });
    expect(await fresh.reconcile(h2.wire)).toEqual(receipt(h2, 'unchanged'));
    expect(fresh.applyVerified).toHaveBeenCalledTimes(1);
    expect(original.store.compareAndWriteDurably).not.toHaveBeenCalled();
  });

  it.each([
    ['missing', undefined],
    ['forked copies', { latest: h2.applied, ownerCopy: h2Fork.applied }],
    ['stale mirror', { latest: h2.applied, ownerCopy: h1.applied }],
    ['ambiguous copies', { latest: [h1.applied, h2.applied], ownerCopy: h2.applied }],
    ['wrong installation', { latest: { ...genesis, installation: { ...installation, tenantId: otherTenant } }, ownerCopy: genesis }],
    ['genesis with candidate fields', { latest: { ...genesis, image: h1.body.image }, ownerCopy: genesis }],
  ])('suspends on %s independent state without mutations', async (_label, state) => {
    const fixture = rig();
    fixture.store.readAuthenticatedLatest.mockResolvedValueOnce(state);
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('checkpoint-unavailable'));
    expectNoWrites(fixture);
  });

  it('does not bootstrap from a signed stale checkpoint when the independent channel cannot witness freshness', async () => {
    const fixture = rig();
    fixture.store.readAuthenticatedLatest.mockRejectedValueOnce(new Error('Current owner witness unavailable'));
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('checkpoint-unavailable'));
    expectNoWrites(fixture);
  });

  it('checks durable pending write and owner-copy confirmation before releasing the candidate', async () => {
    const denied = rig();
    denied.store.compareAndWriteDurably.mockResolvedValueOnce(false);
    expect(await denied.reconcile(h1.wire)).toEqual(refusal('checkpoint-unconfirmed'));
    expect(denied.store.compareAndWriteDurably).toHaveBeenCalledWith(genesis, { ...h1.applied, phase: 'pending' });
    expect(denied.store.writes).toEqual([]);
    expect(denied.applyVerified).not.toHaveBeenCalled();
    expect(denied.snapshot()).toEqual(disposable());

    const unconfirmed = rig();
    unconfirmed.store.readAuthenticatedLatest.mockResolvedValueOnce(unconfirmed.store.snapshot()).mockResolvedValueOnce({
      latest: { ...h1.applied, phase: 'pending' }, ownerCopy: genesis,
    });
    expect(await unconfirmed.reconcile(h1.wire)).toEqual(refusal('checkpoint-unconfirmed'));
    expect(unconfirmed.store.writes).toEqual([{ ...h1.applied, phase: 'pending' }]);
    expect(unconfirmed.applyVerified).not.toHaveBeenCalled();
    expect(unconfirmed.snapshot()).toEqual(disposable());
  });

  it('suspends on restart after durable pending but before release', async () => {
    const fixture = rig();
    fixture.store.compareAndWriteDurably.mockImplementationOnce(async (expected, next) => {
      await fixture.store.write(expected, next);
      throw new Error('Stopped after durable write, before confirmation');
    });
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('checkpoint-unconfirmed'));
    expect(fixture.applyVerified).not.toHaveBeenCalled();
    expect(fixture.snapshot()).toEqual(disposable());
    const restarted = rig(fixture.store);
    expect(await restarted.reconcile(h1.wire)).toEqual(refusal('pending-owner-resolution'));
    expect(restarted.applyVerified).not.toHaveBeenCalled();
    expect(restarted.snapshot()).toEqual(disposable());
    expect(fixture.store.writes).toEqual([{ ...h1.applied, phase: 'pending' }]);
  });

  it('suspends on restart after apply and forbids retrying either the pending candidate or prior accepted head', async () => {
    const fixture = rig();
    expect(await fixture.reconcile(h1.wire)).toEqual(receipt(h1));
    fixture.applyVerified.mockImplementationOnce(async (...args) => {
      await fixture.apply(...args);
      throw new Error('Stopped after apply, before read-back');
    });
    expect(await fixture.reconcile(h2.wire)).toEqual(refusal('apply-unconfirmed'));
    expect(fixture.snapshot()).toEqual(confirmed(h2));
    const restarted = rig(fixture.store);
    restarted.setLive(fixture.snapshot());
    expect(await restarted.reconcile(h1.wire)).toEqual(refusal('pending-owner-resolution'));
    expect(await restarted.reconcile(h2.wire)).toEqual(refusal('pending-owner-resolution'));
    expect(restarted.applyVerified).not.toHaveBeenCalled();
    expect(restarted.snapshot()).toEqual(confirmed(h2));
    expect(fixture.store.writes).toEqual([{ ...h1.applied, phase: 'pending' }, h1.applied, { ...h2.applied, phase: 'pending' }]);
  });

  it.each([
    ['wrong revision', { ...confirmed(h1), promotionSha: h2.body.promotionSha }],
    ['wrong plane image', { ...confirmed(h1), imageIds: { plane: h2.body.image, 'prepare-data': h1.body.image } }],
    ['wrong init image', { ...confirmed(h1), imageIds: { plane: h1.body.image, 'prepare-data': h2.body.image } }],
    ['not ready', { ...confirmed(h1), ready: false }],
    ['different object spec', { ...confirmed(h1), resources: objects(h1.report.yaml.replace('replicas: 1', 'replicas: 2')) }],
    ['missing object', { ...confirmed(h1), resources: confirmed(h1).resources.slice(0, -1) }],
    ['unexpected live object', { ...confirmed(h1), resources: objects(planV7StagingOverlay(preparation(h1.body.image, true), 'https://zero-trust-ai-bridge-v7.example.invalid').yaml) }],
    ['duplicate live object', { ...confirmed(h1), resources: [...confirmed(h1).resources, ...confirmed(h1).resources.slice(0, 1)] }],
    ['unexpected annotation', { ...confirmed(h1), resources: confirmed(h1).resources.map((item) => ({ ...item, metadata: { ...item.metadata, annotations: { unexpected: 'true' } } })) }],
    ['terminating object', { ...confirmed(h1), resources: confirmed(h1).resources.map((item) => ({ ...item, metadata: { ...item.metadata, deletionTimestamp: '2026-01-02T03:04:05Z' } })) }],
  ])('leaves pending and performs no second write on %s after apply', async (_label, observed) => {
    const fixture = rig();
    fixture.readBack.mockResolvedValueOnce(disposable()).mockResolvedValueOnce(observed);
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('live-mismatch'));
    expect(fixture.workloadWrites).toHaveLength(1);
    expect(fixture.store.writes).toEqual([{ ...h1.applied, phase: 'pending' }]);
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('pending-owner-resolution'));
    expect(fixture.applyVerified).toHaveBeenCalledTimes(1);
  });

  it('does not report accepted without successful durable acceptance and exact owner read-back', async () => {
    const fixture = rig();
    fixture.store.compareAndWriteDurably.mockImplementationOnce(fixture.store.write).mockResolvedValueOnce(false);
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('checkpoint-unconfirmed'));
    expect(fixture.workloadWrites).toHaveLength(1);
    expect(fixture.store.writes).toEqual([{ ...h1.applied, phase: 'pending' }]);
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('pending-owner-resolution'));
  });

  it('requires exact accepted read-back, even when the owner port reports that the acceptance CAS succeeded', async () => {
    const fixture = rig();
    const pending = { ...h1.applied, phase: 'pending' } as const;
    fixture.store.readAuthenticatedLatest.mockResolvedValueOnce(fixture.store.snapshot())
      .mockResolvedValueOnce({ latest: pending, ownerCopy: pending })
      .mockResolvedValueOnce({ latest: h1.applied, ownerCopy: pending });
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('checkpoint-unconfirmed'));
    expect(fixture.workloadWrites).toHaveLength(1);
    expect(fixture.snapshot()).toEqual(confirmed(h1));
    expect(fixture.store.compareAndWriteDurably).toHaveBeenLastCalledWith(pending, h1.applied);
  });

  it('refuses to adopt live resources under genesis even when they match the signed initial candidate', async () => {
    const fixture = rig();
    const preexisting = confirmed(h1);
    fixture.setLive(preexisting);
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('live-mismatch'));
    expectNoWrites(fixture, preexisting);
  });

  it('serializes competing signed next promotions through read-back and acceptance', async () => {
    const fixture = rig();
    expect(await fixture.reconcile(h1.wire)).toEqual(receipt(h1));
    const entered = latch();
    const resume = latch();
    fixture.applyVerified.mockImplementationOnce(async (...args) => {
      entered.open();
      await resume.wait;
      return fixture.apply(...args);
    });
    const first = fixture.reconcile(h2.wire);
    const second = fixture.reconcile(h2Fork.wire);
    await entered.wait;
    try {
      expect(fixture.workloadWrites).toHaveLength(1);
      expect(fixture.store.snapshot().latest).toEqual({ ...h2.applied, phase: 'pending' });
      expect(fixture.checkoutExact).not.toHaveBeenCalledWith(h2Fork.body.promotionSha);
    } finally {
      resume.open();
    }
    expect(await Promise.all([first, second])).toEqual([receipt(h2), refusal('not-current-or-next')]);
    expect(fixture.workloadWrites).toHaveLength(2);
    expect(fixture.snapshot()).toEqual(confirmed(h2));
    expect(fixture.store.snapshot().latest).toEqual(h2.applied);
  });

  it('requires the exact predecessor and reconciles a compatible old digest only as newly signed forward rollback', async () => {
    const fixture = rig();
    expect(await fixture.reconcile(h1.wire)).toEqual(receipt(h1));
    expect(await fixture.reconcile(h2.wire)).toEqual(receipt(h2));
    expect(await fixture.reconcile(h1.wire)).toEqual(refusal('not-current-or-next'));
    const wrongAncestor = signed({ ...h3Rollback.body, priorAccepted: h2.body.renderSha256 });
    expect(await fixture.reconcile(v7CanonicalBytes(wrongAncestor))).toEqual(refusal('not-current-or-next'));
    fixture.setLive({ ...confirmed(h2), ready: false });
    expect(await fixture.reconcile(h2.wire)).toEqual(refusal('live-mismatch'));
    expect(fixture.workloadWrites).toHaveLength(2);
    expect(await fixture.reconcile(h3Rollback.wire)).toEqual(receipt(h3Rollback));
    expect(fixture.snapshot()).toEqual(confirmed(h3Rollback));
    expect(fixture.store.snapshot().latest).toEqual(h3Rollback.applied);
    expect(fixture.workloadWrites).toHaveLength(3);
  });

  it('accepts signed activation, but suspends rather than pruning or leaving an unexpected ingress', async () => {
    const active = makeCandidate('e', '4', 1, null, true);
    const closed = makeCandidate('f', '4', 2, sha(v7CanonicalBytes(active.applied)));
    const fixture = rig(checkpointStore(), [active, closed]);
    expect(await fixture.reconcile(active.wire)).toEqual(receipt(active));
    expect(fixture.snapshot()).toEqual(confirmed(active));
    expect(await fixture.reconcile(closed.wire)).toEqual(refusal('live-mismatch'));
    expect(fixture.workloadWrites).toHaveLength(1);
    expect(fixture.store.writes).toHaveLength(2);
    expect(fixture.snapshot()).toEqual(confirmed(active));
  });
});
