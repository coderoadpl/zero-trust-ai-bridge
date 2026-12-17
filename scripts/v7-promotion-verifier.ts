import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

import { parseAllDocuments, stringify } from 'yaml';
import { z } from 'zod';

import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7MaxWireBytes, v7Protocol } from '#core/contract/v7-wire.ts';
import { jsonObjectSchema } from '#core/domain/canonical-json.ts';
import { uuidSchema } from '#core/domain/primitives.ts';

import { verifyV7StagingOverlay } from './v7-staging-overlay.ts';

const namespace = 'zero-trust-ai-bridge';
const origin = z.url().refine((value) => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return url.protocol === 'https:' && url.origin === value && url.hostname.includes('.');
});
const repository = 'ghcr.io/coderoadpl/ztab-control-plane-v7-staging';
const platform = 'linux/amd64';
const sha256 = z.string().regex(/^[0-9a-f]{64}$/u);
const gitSha = z.string().regex(/^[0-9a-f]{40}$/u);
const image = z.string().refine((value) => {
  const prefix = `${repository}@sha256:`;
  return value.startsWith(prefix) && sha256.safeParse(value.slice(prefix.length)).success;
});
const installation = z.strictObject({ origin, namespace: z.literal(namespace), tenantId: uuidSchema }).readonly();
const pinsSchema = z.strictObject({ installation, ownerSpki: v7Base64url(91) });
const coordinates = { sourceSha: gitSha, promotionSha: gitSha, renderSha256: sha256, image };
const nextSequence = {
  sequence: z.int().positive(), priorAccepted: sha256.nullable(),
};
const validPredecessor = ({ sequence, priorAccepted }: z.infer<z.ZodObject<typeof nextSequence>>) =>
  (sequence === 1) === (priorAccepted === null);
const body = z.strictObject({ installation, ...nextSequence, ...coordinates }).refine(validPredecessor);
const approvalSchema = z.strictObject({
  format: z.literal(7), kind: z.literal('staging-promotion'), body, signature: v7Base64url(64),
});
const genesis = z.strictObject({ phase: z.literal('genesis'), installation, sequence: z.literal(0), priorAccepted: z.null() });
const candidateCheckpoint = {
  installation, ...nextSequence, ...coordinates, manifestSha256: sha256,
};
const pending = z.strictObject({ phase: z.literal('pending'), ...candidateCheckpoint }).refine(validPredecessor);
const accepted = z.strictObject({ phase: z.literal('accepted'), ...candidateCheckpoint }).refine(validPredecessor);
const checkpoint = z.discriminatedUnion('phase', [genesis, pending, accepted]);
const ownerState = z.strictObject({ latest: checkpoint, ownerCopy: checkpoint });

const tuple = (apiVersion: string, kind: string, name: string) =>
  z.strictObject({ apiVersion: z.literal(apiVersion), kind: z.literal(kind), name: z.literal(name) });
const networking = 'networking.k8s.io/v1';
const name = 'ztab-control-plane-v7';
const policySchema = z.strictObject({
  version: z.literal(1), namespace: z.literal(namespace), imageRepository: z.literal(repository), platform: z.literal(platform),
  resources: z.tuple([
    tuple('apps/v1', 'Deployment', name),
    tuple('v1', 'Service', name),
    tuple('v1', 'PersistentVolumeClaim', 'ztab-v7-staging-data'),
    tuple(networking, 'NetworkPolicy', 'ztab-v7-staging-traefik-only'),
  ]),
  activationResource: tuple(networking, 'Ingress', name),
});
const yamlDocuments = (text: string) => parseAllDocuments(text, { uniqueKeys: true }).map((doc): unknown => {
  if (doc.errors.length || doc.warnings.length) throw new Error('Invalid promotion YAML');
  const value: unknown = doc.toJS({ maxAliasCount: 0 });
  return value;
});
const readPolicy = () => {
  const policyFile = new URL('../ops/k8s/overlays/staging-1/v7/promotion-policy.yaml', import.meta.url);
  return z.tuple([policySchema]).parse(yamlDocuments(readFileSync(policyFile, 'utf8')))[0];
};
const checkoutSchema = z.strictObject({
  promotionSha: gitSha, sourceSha: gitSha,
  input: z.looseObject({ origin: z.string(), image, identity: z.looseObject({ ZTAB_V7_TENANT: uuidSchema }) }),
  renderBytes: z.instanceof(Uint8Array).refine((bytes) => bytes.byteLength <= v7MaxWireBytes),
});
const provenanceSchema = z.strictObject({
  sourceSha: gitSha, image, platform: z.string(), artifact: z.literal('platform-manifest'), installation,
});
const resource = z.looseObject({
  apiVersion: z.string(), kind: z.string(),
  metadata: z.looseObject({ name: z.string(), namespace: z.literal(namespace) }),
  spec: jsonObjectSchema,
});
const liveState = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('empty-disposable'), resources: z.tuple([]) }),
  z.strictObject({
    state: z.literal('present'), promotionSha: gitSha, ready: z.boolean(),
    resources: z.array(resource).min(1).max(5),
    imageIds: z.strictObject({ plane: image, 'prepare-data': image }),
  }),
]);

type Installation = z.infer<typeof installation>;
type Approval = z.infer<typeof approvalSchema>;
type Checkpoint = z.infer<typeof checkpoint>;
type Accepted = z.infer<typeof accepted>;
type Policy = z.infer<typeof policySchema>;
type Live = z.infer<typeof liveState>;
type Pull = V7PromotionPorts['pull'];
type CheckpointGuard = {
  // why: Authenticity of a saved record does not establish that it is still the latest owner state.
  readAuthenticatedLatest: () => Promise<unknown>;
  compareAndWriteDurably: (expected: Checkpoint, next: Exclude<Checkpoint, { phase: 'genesis' }>) => Promise<boolean>;
};

type Inventory = ReturnType<typeof verifyV7StagingOverlay>['inventory'];
type Suspension = 'invalid-approval' | 'checkpoint-unavailable' | 'pending-owner-resolution' | 'not-current-or-next'
  | 'candidate-mismatch' | 'live-mismatch' | 'checkpoint-unconfirmed' | 'apply-unconfirmed';
type Outcome = { state: 'suspended'; reason: Suspension } | {
  state: 'accepted' | 'rematerialized' | 'unchanged'; sequence: number; manifestSha256: string;
  renderSha256: string; inventory: Inventory;
};

export type V7PromotionPorts = {
  pull: {
    checkoutExact: (promotionSha: string) => Promise<unknown>;
    observeCompatiblePlatformImage: (installation: Installation, image: string) => Promise<unknown>;
  };
  checkpoint: {
    // why: A CAS alone cannot fence supersession during an awaited workload write.
    withExclusive: (installation: Installation, run: (guard: CheckpointGuard) => Promise<Outcome>) => Promise<Outcome>;
  };
  workload: {
    readBack: (installation: Installation) => Promise<unknown>;
    applyVerified: (installation: Installation, renderBytes: Uint8Array) => Promise<void>;
  };
};

const suspend = (reason: Suspension): Outcome => ({ state: 'suspended', reason });
const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const hashRecord = (record: unknown) => digest(v7CanonicalBytes(record));
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const encoder = new TextEncoder();

const verifyApproval = (pins: z.infer<typeof pinsSchema>, envelope: Uint8Array): Approval | undefined => {
  const parsed = parseV7Wire(approvalSchema, envelope);
  if (!parsed.ok) return undefined;
  const approval = parsed.value;
  if (!isDeepStrictEqual(approval.body.installation, pins.installation)) return undefined;
  const bytes = Buffer.from(pins.ownerSpki, 'base64url');
  const key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
  if (key.export({ format: 'jwk' }).crv !== 'P-256' || !key.export({ type: 'spki', format: 'der' }).equals(bytes)) return undefined;
  const message = v7CanonicalBytes([v7Protocol, approval.kind, pins.installation.tenantId, approval.body]);
  return verify('sha256', message, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(approval.signature, 'base64url'))
    ? approval : undefined;
};

const parseExact = <T>(schema: z.ZodType<T>, value: unknown): T => {
  const parsed = schema.parse(value);
  if (!isDeepStrictEqual(parsed, value)) throw new Error('Non-exact promotion input');
  return parsed;
};

const verifyCandidate = async (coordinates: Accepted, pull: Pull) => {
  const { installation: target, image, promotionSha, sourceSha, renderSha256 } = coordinates;
  const policy = readPolicy();
  const checked = parseExact(checkoutSchema, await pull.checkoutExact(promotionSha));
  if (checked.promotionSha !== promotionSha || checked.sourceSha !== sourceSha || checked.input.image !== image
    || checked.input.identity.ZTAB_V7_TENANT !== target.tenantId || checked.input.origin !== target.origin) return undefined;
  const text = utf8.decode(checked.renderBytes);
  if (digest(checked.renderBytes) !== renderSha256) return undefined;
  const report = verifyV7StagingOverlay(checked.input, text, target.origin);
  const closed = policy.resources.map((item) => ({ ...item, namespace: policy.namespace }));
  const active = [...closed, { ...policy.activationResource, namespace: policy.namespace }];
  if (text !== report.yaml || (!isDeepStrictEqual(report.inventory, closed) && !isDeepStrictEqual(report.inventory, active))) return undefined;
  const provenance = parseExact(provenanceSchema, await pull.observeCompatiblePlatformImage(target, image));
  if (provenance.sourceSha !== sourceSha || provenance.image !== image || provenance.platform !== policy.platform
    || !isDeepStrictEqual(provenance.installation, target)) return undefined;
  return { text, inventory: report.inventory, policy };
};

type VerifiedCandidate = NonNullable<Awaited<ReturnType<typeof verifyCandidate>>>;

const resourceIdentity = ({ apiVersion, kind, metadata }: z.infer<typeof resource>) => ({
  apiVersion, kind, name: metadata.name, namespace: metadata.namespace,
});
const serverOwnedMetadata = new Set(['uid', 'generation', 'resourceVersion', 'creationTimestamp', 'managedFields']);
const normalizeResource = (object: z.infer<typeof resource>) => ({
  ...Object.fromEntries(Object.entries(object).filter(([field]) => field !== 'status')),
  metadata: Object.fromEntries(Object.entries(object.metadata).filter(([field]) => !serverOwnedMetadata.has(field))),
});
const matchesLiveCandidate = (live: Live, expected: Accepted, policy: Policy) => {
  if (live.state !== 'present' || live.promotionSha !== expected.promotionSha
    || live.imageIds.plane !== expected.image || live.imageIds['prepare-data'] !== expected.image) return false;
  const allowed = [...policy.resources, policy.activationResource];
  const ordered = new Map<number, z.infer<typeof resource>>();
  for (const object of live.resources) {
    const index = allowed.findIndex((entry) => isDeepStrictEqual(resourceIdentity(object), { ...entry, namespace: policy.namespace }));
    if (index < 0 || ordered.has(index)) return false;
    ordered.set(index, object);
  }
  const yaml = [...ordered.entries()].sort(([a], [b]) => a - b).map(([, object]) =>
    stringify(normalizeResource(object), { aliasDuplicateObjects: false, sortMapEntries: true, lineWidth: 0 })).join('---\n');
  return digest(encoder.encode(yaml)) === expected.renderSha256;
};

const readCurrent = async (guard: CheckpointGuard, target: Installation) => {
  const { latest, ownerCopy } = parseExact(ownerState, await guard.readAuthenticatedLatest());
  return isDeepStrictEqual(latest, ownerCopy) && isDeepStrictEqual(latest.installation, target) ? latest : undefined;
};
const persistAndConfirm = async (guard: CheckpointGuard, current: Checkpoint, next: Exclude<Checkpoint, { phase: 'genesis' }>) => {
  try {
    const persisted: unknown = await guard.compareAndWriteDurably(structuredClone(current), structuredClone(next));
    return persisted === true && isDeepStrictEqual(await readCurrent(guard, next.installation), next);
  } catch {
    return false;
  }
};
const readWorkload = async (workload: V7PromotionPorts['workload'], target: Installation) => {
  try {
    return liveState.parse(parseExact(jsonObjectSchema, await workload.readBack(target)));
  } catch {
    return undefined;
  }
};
const preflight = (live: Live, current: Exclude<Checkpoint, { phase: 'pending' }>, candidate: VerifiedCandidate, same: boolean) => {
  if (live.state === 'empty-disposable') return same || current.phase === 'genesis';
  return current.phase === 'accepted' && (!same || live.ready) && matchesLiveCandidate(live, current, candidate.policy)
    && live.resources.every((object) => candidate.inventory.some((entry) => isDeepStrictEqual(resourceIdentity(object), entry)));
};

const underGuard = async (guard: CheckpointGuard, next: Accepted, ports: V7PromotionPorts): Promise<Outcome> => {
  const current = await readCurrent(guard, next.installation);
  if (!current) return suspend('checkpoint-unavailable');
  if (current.phase === 'pending') return suspend('pending-owner-resolution');
  const same = isDeepStrictEqual(current, next);
  const predecessor = current.phase === 'genesis' ? null : hashRecord(current);
  if (!same && (next.sequence !== current.sequence + 1 || next.priorAccepted !== predecessor)) return suspend('not-current-or-next');

  const verified = await verifyCandidate(next, ports.pull).catch(() => undefined);
  if (!verified) return suspend('candidate-mismatch');
  const live = await readWorkload(ports.workload, next.installation);
  if (!live || !preflight(live, current, verified, same)) return suspend('live-mismatch');
  const receipt = { sequence: next.sequence, manifestSha256: next.manifestSha256, renderSha256: next.renderSha256, inventory: verified.inventory };
  if (same && live.state === 'present') return { state: 'unchanged', ...receipt };

  const inFlight = { ...next, phase: 'pending' } as const;
  if (!same && !await persistAndConfirm(guard, current, inFlight)) return suspend('checkpoint-unconfirmed');
  try {
    await ports.workload.applyVerified(next.installation, encoder.encode(verified.text));
  } catch {
    return suspend('apply-unconfirmed');
  }
  const applied = await readWorkload(ports.workload, next.installation);
  if (applied?.state !== 'present' || !applied.ready || !matchesLiveCandidate(applied, next, verified.policy)) return suspend('live-mismatch');
  if (same) return { state: 'rematerialized', ...receipt };
  if (!await persistAndConfirm(guard, inFlight, next)) return suspend('checkpoint-unconfirmed');
  return { state: 'accepted', ...receipt };
};

export const reconcileV7Promotion = async (untrustedPins: unknown, envelope: Uint8Array, ports: V7PromotionPorts): Promise<Outcome> => {
  let approval: Approval | undefined;
  try {
    approval = verifyApproval(pinsSchema.parse(untrustedPins), envelope);
  } catch {
    return suspend('invalid-approval');
  }
  if (!approval) return suspend('invalid-approval');
  const next = { ...approval.body, phase: 'accepted', manifestSha256: hashRecord(approval) } as const;
  try {
    return await ports.checkpoint.withExclusive(next.installation, (guard) => underGuard(guard, next, ports));
  } catch {
    return suspend('checkpoint-unavailable');
  }
};
