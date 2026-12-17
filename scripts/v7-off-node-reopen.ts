import { createHash, type KeyObject } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import { parseAllDocuments } from 'yaml';
import { z } from 'zod';

import { v7Base64url, v7DigestSchema } from '#core/contract/v7-wire.ts';

import { connectV7OffNodeRepository, openV7OffNodeArchive, v7ExportEvidence, v7OffNodeLocator, v7OffNodeSha256 } from './v7-off-node-repository.ts';
import { reconcileV7Promotion, type V7PromotionPorts } from './v7-promotion-verifier.ts';

const positiveTime = v7ExportEvidence.unwrap().shape.archivedAt;
const receiptSchema = z.strictObject({ locator: v7OffNodeLocator, evidence: v7ExportEvidence, verifiedAt: positiveTime }).readonly();
const maxAge = 8 * 60 * 60 * 1000;

export const verifyV7OffNodeCopy = async (input: {
  readCapability: unknown; ownerEvidence: unknown; ownerLocator: unknown; recipientPin: string; outerKey: KeyObject; now: number;
}, record: (receipt: z.infer<typeof receiptSchema>) => Promise<void>) => {
  const evidence = v7ExportEvidence.parse(input.ownerEvidence);
  const locator = v7OffNodeLocator.parse(input.ownerLocator);
  const verifiedAt = positiveTime.parse(input.now);
  if (verifiedAt < evidence.archivedAt) throw new Error('Invalid v7 off-node copy clock');
  const wire = await connectV7OffNodeRepository(input.readCapability).read(locator);
  const archive = openV7OffNodeArchive(wire, locator, evidence, input.recipientPin, input.outerKey);
  const receipt = receiptSchema.parse({ locator, evidence, verifiedAt });
  await record(receipt);
  return { archive, receipt };
};

const utcDay = (t: number) => new Date(t).toISOString().slice(0, 10);
const epochWeek = (t: number) => Math.floor((t / 86_400_000 + 3) / 7);
const generations = [[utcDay, 7], [epochWeek, 4], [(t: number) => utcDay(t).slice(0, 7), 3]] as const;

export const planV7OffNodeRetention = (freshlyVerifiedReceipts: unknown, nowInput: number, expectedNewest?: unknown) => {
  const now = positiveTime.parse(nowInput);
  const latest = expectedNewest === undefined ? undefined : v7OffNodeLocator.parse(expectedNewest);
  const records = z.array(receiptSchema).max(4096).parse(freshlyVerifiedReceipts)
    .sort((a, b) => b.evidence.archivedAt - a.evidence.archivedAt || a.locator.version.localeCompare(b.locator.version));
  const first = records[0];
  const scope = (record: NonNullable<typeof first>) => {
    const { namespace, context: { origin, tenantId } } = record.evidence;
    return { repository: record.locator.repository, namespace, origin, tenantId };
  };
  if (first && records.some(record => !isDeepStrictEqual(scope(record), scope(first)) || record.verifiedAt !== now || record.evidence.archivedAt > now)) {
    throw new Error('Invalid v7 off-node retention inventory');
  }
  if (!first || !latest || !isDeepStrictEqual(first.locator, latest) || now - first.evidence.archivedAt > maxAge) {
    return { alert: true, lossExposure: 'unbounded', keep: records.map(record => record.locator), eligible: [] } as const;
  }
  const keep = new Set([first.locator.version]);
  for (const [bucket, limit] of generations) {
    const buckets = new Set<number | string>();
    for (const record of records) {
      const period = bucket(record.evidence.archivedAt);
      if (buckets.has(period)) continue;
      buckets.add(period);
      keep.add(record.locator.version);
      if (buckets.size === limit) break;
    }
  }
  const unique = [...new Map(records.map(record => [record.locator.version, record.locator])).values()];
  return { alert: false, lossExposure: now - first.evidence.archivedAt, keep: unique.filter(({ version }) => keep.has(version)),
    eligible: unique.filter(({ version }) => !keep.has(version)) } as const;
};

const sha256 = z.string().regex(/^[0-9a-f]{64}$/u);
const source = z.string().regex(/^[0-9a-f]{40}$/u);
const approved = z.strictObject({
  phase: z.literal('accepted'), sequence: z.int().positive(), priorAccepted: sha256.nullable(), manifestSha256: sha256, sourceSha: source,
  promotionSha: source, renderSha256: sha256, image: z.string().max(256), installation: z.json(),
});
const ownerState = z.strictObject({ latest: approved, ownerCopy: approved });
const candidate = z.strictObject({
  candidateDirectory: z.string().startsWith('/'), sha256,
  context: v7ExportEvidence.unwrap().shape.context, count: z.int().nonnegative(), totalBytes: z.int().nonnegative(),
});
const transport = z.strictObject({
  ZTAB_V7_READER_SHA256: v7DigestSchema, ZTAB_V7_WRITER_SHA256: v7DigestSchema, ZTAB_V7_MAIL_AGENT_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_OWNER_SHA256: v7DigestSchema, ZTAB_V7_MAIL_EXECUTOR_SHA256: v7DigestSchema,
}).readonly();
const envEntry = z.strictObject({ name: z.string(), value: z.string() });
const deployment = z.looseObject({ spec: z.looseObject({ template: z.looseObject({ spec: z.looseObject({ containers:
  z.tuple([z.looseObject({ name: z.literal('plane'), image: z.string(), env: z.array(envEntry) })]),
}) }) }) });
const deploymentId = z.looseObject({ kind: z.literal('Deployment') });
const failure = () => new Error('V7 cold reopen not confirmed');
const tokenDigest = (token: string) => createHash('sha256').update(Buffer.from(token, 'base64url')).digest('base64url');
const signerDigest = (pin: string) => createHash('sha256').update(Buffer.from(v7Base64url(91).parse(pin), 'base64url')).digest('base64url');

type Installation = Parameters<V7PromotionPorts['workload']['readBack']>[0];
type Guard = Parameters<Parameters<V7PromotionPorts['checkpoint']['withExclusive']>[1]>[0];
type Candidate = z.infer<typeof candidate>;
type Transport = z.infer<typeof transport>;
type DrillPorts = Pick<V7PromotionPorts, 'checkpoint' | 'pull'> & {
  workload: {
    readBack: V7PromotionPorts['workload']['readBack'];
    applyIsolated: (input: { installation: Installation; renderBytes: Uint8Array; image: string; candidate: Candidate; freshTokens: Transport }) => Promise<void>;
  };
  traffic: {
    blockAndConfirm: (installation: Installation) => Promise<void>;
    activate: (installation: Installation, head: z.infer<typeof approved>) => Promise<void>;
  };
};

const acceptedHead = async (guard: Guard, installation: Installation) => {
  const { latest, ownerCopy } = ownerState.parse(await guard.readAuthenticatedLatest());
  if (!isDeepStrictEqual(latest, ownerCopy) || !isDeepStrictEqual(latest.installation, installation)) throw failure();
  return latest;
};
const readRenderEnvironment = (bytes: Uint8Array, head: z.infer<typeof approved>) => {
  if (v7OffNodeSha256(bytes) !== head.renderSha256) throw failure();
  const matches = parseAllDocuments(new TextDecoder('utf-8', { fatal: true }).decode(bytes)).map((doc): unknown => {
    if (doc.errors.length || doc.warnings.length) throw failure();
    const value: unknown = doc.toJS({ maxAliasCount: 0 });
    return value;
  }).filter(doc => deploymentId.safeParse(doc).success);
  const [workload] = z.tuple([deployment]).parse(matches);
  const [plane] = workload.spec.template.spec.containers;
  if (plane.image !== head.image) throw failure();
  return Object.fromEntries(plane.env.map(({ name, value }) => [name, value]));
};
const bindTransport = (environment: Record<string, unknown>, fresh: Transport, previous: string[]) => {
  const next = Object.values(fresh).map(tokenDigest);
  if (new Set(next).size !== next.length || next.some(digest => previous.includes(digest))
    || Object.entries(fresh).some(([name, value]) => tokenDigest(value) !== environment[name])) throw failure();
};

export const rehearseV7OffNodeReopen = async (input: {
  pins: unknown; exactHeadApproval: Uint8Array; candidate: unknown; ownerEvidence: unknown; freshTokens: unknown; previousTransportDigests: unknown;
}, ports: DrillPorts) => {
  const restored = candidate.parse(input.candidate);
  const evidence = v7ExportEvidence.parse(input.ownerEvidence);
  const freshTokens = transport.parse(input.freshTokens);
  const previous = z.array(v7DigestSchema).length(5).parse(input.previousTransportDigests);
  if (restored.sha256 !== evidence.archiveSha256 || !isDeepStrictEqual(restored.context, evidence.context)) throw failure();
  const exactHeadApproval = Buffer.from(input.exactHeadApproval);
  let startingHead: z.infer<typeof approved> | undefined;
  let applied = false;
  const result = await reconcileV7Promotion(input.pins, exactHeadApproval, {
    pull: ports.pull,
    checkpoint: { withExclusive: (installation, run) => ports.checkpoint.withExclusive(installation, async guard => {
      await ports.traffic.blockAndConfirm(installation);
      const head = await acceptedHead(guard, installation);
      if (head.manifestSha256 !== v7OffNodeSha256(exactHeadApproval) || head.sourceSha !== restored.context.sourceSha
        || installation.origin !== restored.context.origin || installation.tenantId !== restored.context.tenantId
        || installation.namespace !== evidence.namespace) throw failure();
      startingHead = head;
      const unchanged = async () => {
        if (!isDeepStrictEqual(await acceptedHead(guard, installation), head)) throw failure();
      };
      const outcome = await run({
        readAuthenticatedLatest: async () => { await unchanged(); return { latest: head, ownerCopy: head }; },
        compareAndWriteDurably: () => Promise.resolve(false),
      });
      if (outcome.state !== 'rematerialized' || !outcome.inventory.some(({ kind }) => kind === 'Ingress')) throw failure();
      await unchanged();
      try {
        await ports.traffic.activate(installation, head);
      } catch {
        await ports.traffic.blockAndConfirm(installation);
        throw failure();
      }
      return outcome;
    }) },
    workload: {
      readBack: async installation => {
        const live = await ports.workload.readBack(installation);
        if (!applied && !isDeepStrictEqual(live, { state: 'empty-disposable', resources: [] })) throw failure();
        return live;
      },
      applyVerified: async (installation, renderBytes) => {
        if (!startingHead || applied) throw failure();
        const environment = readRenderEnvironment(renderBytes, startingHead);
        const signer = v7Base64url(91).parse(environment.ZTAB_V7_SIGNER_SPKI);
        if (signerDigest(signer) !== restored.context.signerKid) throw failure();
        bindTransport(environment, freshTokens, previous);
        await ports.workload.applyIsolated({ installation, renderBytes, image: startingHead.image, candidate: restored, freshTokens });
        applied = true;
      },
    },
  });
  if (result.state !== 'rematerialized') throw failure();
  return result;
};
