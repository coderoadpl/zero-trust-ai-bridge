import { randomBytes } from 'node:crypto';
import { isAbsolute, join } from 'node:path';

import { z } from 'zod';

import { v7AutoDeliverySchema } from '#core/contract/v7-auto-read.ts';
import { v7FleetRosterHistorySchema } from '#core/contract/v7-fleet-roster.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid, uncertainOutcome, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7PublicKey, v7SignedDigest, v7Verify } from './v7-credentials.ts';
import { createV7ReusableJournal, type V7ReusableCheckpoint, type V7ReusableJournalPorts } from './v7-reusable-journal.ts';

const issuedSchema = v7FleetRosterHistorySchema.shape.issued;
const issuanceSchema = issuedSchema.shape.body.shape.issuance;
const scopeSchema = issuanceSchema.shape.scope;
const spki = issuanceSchema.shape.owner;
const time = z.int().positive();
const count = z.int().nonnegative();
const digest = v7DigestSchema;
const config = z.strictObject({ scope: scopeSchema, owner: spki, checkpointSigner: spki,
  directory: z.string().max(4096).refine(isAbsolute) });
const journalPoint = z.strictObject({ scope: scopeSchema, generation: count, previous: digest.nullable(), head: digest,
  floor: count, receiptSequence: count, receiptDigest: digest,
  quotaTotals: z.array(z.strictObject({ grant: digest, spent: time })).max(64), quotaDigest: digest, replayDigest: digest });
const savedPoint = z.strictObject({ format: z.literal(7), kind: z.literal('fleet-journal-checkpoint'), signature: v7Base64url(64),
  body: z.strictObject({ namespace: digest, checkpoint: journalPoint }) });
const observedPoint = z.strictObject({ format: z.literal(7), kind: z.literal('fleet-journal-observation'), signature: v7Base64url(64),
  body: z.strictObject({ namespace: digest, nonce: digest, saved: savedPoint }) });
const wire = z.instanceof(Uint8Array);

const denied = () => err(approvalInvalid('Invalid v7 fleet authority'));
const denyAsync = () => Promise.resolve(denied());
const lost = () => err(uncertainOutcome('V7 fleet checkpoint cannot be authenticated'));
const decode = <T>(schema: z.ZodType<T>, candidate: unknown) => {
  const parsed = wire.safeParse(candidate);
  return parsed.success ? parseV7Wire(schema, parsed.data) : denied();
};

type R<T> = Result<T, AppError>;
type Scope = z.infer<typeof scopeSchema>;
type Issuance = z.infer<typeof issuanceSchema>;
type Delivery = z.infer<typeof v7AutoDeliverySchema>;
type Executor = Issuance['executor'];
type FencePin = Readonly<{ scope: Readonly<Scope>; executor: Readonly<Executor>; head: string }>;
type Lease = { check(): Promise<R<number>>; sample(): number | undefined };
type Auto = NonNullable<V7ReusableJournalPorts['auto']>;
type Ports = Pick<V7ReusableJournalPorts, 'decisionRecipient' | 'receiptSigner' | 'trustedClockFloor'> &
  Pick<Auto, 'monotonicTime' | 'performRead'> & {
    readRoster: () => Promise<unknown>;
    withCurrentRoster<T>(expected: FencePin, task: (lease: Lease) => Promise<R<T>>): Promise<R<T>>;
    observeCheckpoint(namespace: string, nonce: string): Promise<unknown>;
    commitCheckpoint(namespace: string, before: V7ReusableCheckpoint, after: V7ReusableCheckpoint): Promise<unknown>;
  };

export const v7FleetJournalNamespace = (scope: Scope, device: Issuance['devices'][number], grant: string) =>
  v7Digest('fleet-journal-namespace', { scope, device, grant });

const scopeMatches = (a: Scope, b: Scope) => a.installation === b.installation && a.tenant === b.tenant && a.pool === b.pool;
const keySpki = (key: Ports['receiptSigner']) => key.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');

export const createV7FleetRoster = (input: unknown, dependencies: Ports) => {
  const parsed = config.safeParse(input);
  if (!parsed.success) return denied();
  const { directory, scope, owner, checkpointSigner } = parsed.data;
  const { tenant } = scope;
  const ports = { ...dependencies };
  const signing = keySpki(ports.receiptSigner);
  const recipient = keySpki(ports.decisionRecipient);

  const resolveGrant = async (delivery: Delivery) => {
    const roster = decode(v7FleetRosterHistorySchema, await ports.readRoster());
    if (!roster.ok) return denied();
    const { issued, successor } = roster.value;
    const { issuance, grants, possession } = issued.body;
    const { executor, devices, issuedAt, expiresAt } = issuance;
    if (!scopeMatches(scope, issuance.scope) || issuance.owner !== owner ||
      executor.signing !== signing || executor.recipient !== recipient ||
      [owner, executor.signing, executor.recipient, executor.writer, ...devices.flatMap((d) => [d.signing, d.audience])].includes(checkpointSigner) ||
      !v7Verify(issued, tenant, 'owner-signing', owner)) return denied();
    const anchor = v7Digest('fleet-roster-issuance', issuance);
    const enrolled = ([[devices[0], possession[0]], [devices[1], possession[1]]] as const).every(([device, signature]) =>
      v7PublicKey(tenant, 'agent-reply', device.audience) !== undefined &&
      v7Verify({ format: 7, kind: 'fleet-device-enrollment', body: { anchor, device }, signature }, tenant, 'agent-signing', device.signing));
    if (!enrolled) return denied();
    const { grant, request } = delivery;
    const grantId = v7SignedDigest(grant);
    const issuedHead = v7SignedDigest(issued);
    const current = successor ?? issued;
    if (successor && (successor.body.previous !== issuedHead || successor.body.carriedGrant !== grantId ||
      !v7Verify(successor, tenant, 'owner-signing', owner))) return denied();
    const index = grants.findIndex((allowed) => allowed === grantId);
    const device = devices[index];
    if (!device) return denied();
    const { binding } = grant.body;
    if (!scopeMatches(scope, binding) || !scopeMatches(scope, request.body) || request.body.grant !== grantId ||
      binding.roster !== anchor || binding.epoch !== executor.epoch ||
      binding.ownerSigning !== owner || binding.executor !== executor.id || binding.executorSigning !== executor.signing ||
      binding.executorRecipient !== executor.recipient || binding.agent !== device.id || binding.credential !== device.credential ||
      binding.agentSigning !== device.signing || binding.agentReply !== device.audience ||
      grant.body.issuedAt < issuedAt || grant.body.expiresAt > expiresAt ||
      !v7Verify(grant, tenant, 'owner-signing', owner) ||
      !v7Verify(request, tenant, 'agent-signing', device.signing)) return denied();
    const pin = Object.freeze({ scope: Object.freeze({ ...scope }), head: v7SignedDigest(current),
      executor: Object.freeze({ ...executor, epoch: executor.epoch + (current.body.revision - 1) }) });
    return ok({ pin, namespace: v7FleetJournalNamespace(scope, device, grantId), grantId, expiresAt });
  };

  const runAuto = async (input: unknown) => {
    const parsedDelivery = decode(v7AutoDeliverySchema, input);
    if (!parsedDelivery.ok) return parsedDelivery;
    const delivery = parsedDelivery.value;
    const admitted = await resolveGrant(delivery);
    if (!admitted.ok) return admitted;
    const { pin, namespace, grantId, expiresAt } = admitted.value;
    const { grant } = delivery;
    const withCurrent = <T>(task: (now: number) => Promise<R<T>>) => ports.withCurrentRoster(pin, async (lease) => {
      const checked = await lease.check();
      if (!checked.ok) return checked;
      const now = time.safeParse(lease.sample());
      if (!now.success || now.data < checked.value || now.data < grant.body.issuedAt || now.data >= grant.body.expiresAt) return denied();
      return task(now.data);
    });
    const stillCurrent = async <T>(task: (now: number) => Promise<R<T>>) => {
      const current = await resolveGrant(delivery);
      if (!current.ok || current.value.pin.head !== pin.head) return denied();
      return withCurrent(task);
    };
    const ready = await withCurrent(() => Promise.resolve(ok(true)));
    if (!ready.ok) return ready;
    const journal = createV7ReusableJournal({ scope, directory: join(directory, namespace), limits: { records: 64, bytes: v7MaxWireBytes } }, {
      decisionRecipient: ports.decisionRecipient,
      receiptSigner: ports.receiptSigner,
      trustedClockFloor: ports.trustedClockFloor,
      readVerifiedCurrent: denyAsync,
      performApprovedRead: denyAsync,
      readLatestAuthenticated: async () => {
        const nonce = randomBytes(32).toString('base64url');
        const observed = decode(observedPoint, await ports.observeCheckpoint(namespace, nonce));
        if (!observed.ok) return lost();
        const { body } = observed.value;
        const { checkpoint } = body.saved.body;
        return body.nonce === nonce && body.namespace === namespace && body.saved.body.namespace === namespace &&
          scopeMatches(scope, checkpoint.scope) && v7Verify(body.saved, tenant, 'owner-signing', checkpointSigner) &&
          v7Verify(observed.value, tenant, 'owner-signing', checkpointSigner) ? ok(checkpoint) : lost();
      },
      compareAndCommit: async (before, after) => await ports.commitCheckpoint(namespace, before, after) === true ? ok(true) : lost(),
      auto: {
        monotonicTime: ports.monotonicTime,
        readVerifiedCurrent: () => stillCurrent((now) => Promise.resolve(ok({ binding: grant.body.binding, grant: grantId,
          authorityExpiresAt: expiresAt, contact: { issuedAt: now, expiresAt: Math.min(now + 1_000, expiresAt) } }))),
        performRead: (effect, deadline) => stillCurrent((now) =>
          now < deadline.at ? ports.performRead(effect, deadline) : denyAsync()),
      },
    });
    if (!journal.ok) return journal;
    const result = await journal.value.runAuto(v7CanonicalBytes(delivery));
    return result.ok ? stillCurrent(() => Promise.resolve(result)) : result;
  };
  return ok({ runAuto });
};
