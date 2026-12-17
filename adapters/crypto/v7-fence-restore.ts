import { createHash, randomBytes } from 'node:crypto';
import { z } from 'zod';

import { v7IntentMs, v7ReviewMs } from '#core/contract/v7-approval.ts';
import { parseV7Wire, v7Base64url, v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { approvalInvalid, conflict, credentialExpired, reauthRequired, uncertainOutcome, type AppError } from '#core/domain/errors.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { v7Digest, v7PublicKey, v7Verify } from './v7-credentials.ts';

const leaseMs = 24 * 60 * 60_000;
const capacity = 64;
const digest = v7DigestSchema;
const positive = z.int().positive();
const count = z.int().nonnegative();
const spki = v7Base64url(91);
const scope = z.strictObject({ installation: uuidSchema, rootGeneration: positive, pool: uuidSchema });
const roles = z.strictObject({ executor: spki, writer: spki });
const window = { issuedAt: positive, expiresAt: positive };
const lease = z.strictObject({ ...window, credentialExpiresAt: positive, certificateExpiresAt: positive,
  policyExpiresAt: positive, drainMs: count.max(v7ReviewMs), agent: spki, grant: digest });
const epochPin = { epoch: positive, policy: digest, namespace: digest };
const challenge = z.strictObject({ ...window, nonce: digest });
const job = z.strictObject({ id: digest, intent: digest, challenge: challenge.nullable() });
const receipt = z.strictObject({ sequence: positive, digest });
const head = z.strictObject({ scope, ...epochPin, sequence: positive, previous: digest.nullable(), roles, lease,
  clockFloor: positive, retireAfter: positive, retiredKeys: z.array(spki).max(capacity), jobs: z.array(job).max(capacity),
  journal: z.strictObject({ watermark: count, digest, spent: count }), receipts: z.array(receipt).max(capacity), restore: digest.nullable() });
const signed = <K extends string, S extends z.ZodType>(kind: K, body: S) => z.strictObject({
  format: z.literal(7), kind: z.literal(kind), body, signature: v7Base64url(64),
});
const checkpoint = signed('authority-head', head).extend({ writerSignature: v7Base64url(64) });
const intent = signed('authority-intent', z.strictObject({ scope, ...epochPin, ...window, grant: digest, job: digest, effect: digest }));
const approval = signed('authority-approval', z.strictObject({ scope, ...epochPin, ...challenge.shape, intent: digest }));
const material = z.strictObject({ scope, checkpoint: digest, kit: digest, encryptedKeys: digest, ciphertext: digest, inventory: digest,
  journal: head.shape.journal, receipt: receipt.nullable() });
const archive = signed('authority-restore-material', material);
const inspected = material.extend({ kitSource: z.literal('offline-kit'), backupSource: z.literal('separate-customer-backup'),
  archiveSource: z.literal('customer-ciphertext-archive') });
const trust = z.strictObject({ scope, owner: spki, independent: spki, localRoles: roles });
const bytes = z.instanceof(Uint8Array);
const sealedBytes = bytes.refine((value) => value.byteLength > 0 && value.byteLength <= 64 * 1024);
const observed = z.strictObject({ signed: bytes, signature: v7Base64url(64) });
const writerRequest = z.strictObject({ installation: uuidSchema, pool: uuidSchema, epoch: positive, writer: spki });
const writerWindowMs = 30_000;
const policyUpdate = z.strictObject({ policy: digest, lease });
const replacement = policyUpdate.extend({ method: z.enum(['direct', 'elapsed']) });
const stopped = z.strictObject({ scope, roles, checkpoint: digest.nullable(), executorStopped: z.literal(true),
  writerStopped: z.literal(true), inFlightDrained: z.literal(true) });
const isolated = z.strictObject({ clean: z.literal(true), isolated: z.literal(true), ingressOff: z.literal(true), workersOff: z.literal(true) });
const staged = isolated.omit({ clean: true }).extend({ checkpoint: digest, inventory: digest, ciphertext: digest,
  pendingInvalidated: z.literal(true) });

type Head = z.infer<typeof head>;
type Trust = z.infer<typeof trust>;
type Intent = z.infer<typeof intent>;
type Material = z.infer<typeof material>;
type Receipt = z.infer<typeof receipt>;
type RolePins = z.infer<typeof roles>;
type StopTarget = Pick<z.infer<typeof stopped>, 'scope' | 'roles' | 'checkpoint'>;
type AuthorityHead = { head: Head; id: string };
type Outcome<T> = Result<T, AppError>;
type LocalMode = 'active' | 'clean';
type Effect = { authority: ReturnType<typeof targetOf>; intent: string; job: string; effect: string; namespace: string;
  startBefore: number; drainBy: number };

export interface V7AuthorityFencePorts {
  withExclusivePoolAuthority<T>(task: () => Promise<Outcome<T>>): Promise<Outcome<T>>;
  readLocalCheckpoint(): Promise<unknown>;
  readOwnerAuthenticatedLatest(nonce: string): Promise<unknown>;
  readIndependentOwnerCopy(nonce: string): Promise<unknown>;
  confirmActiveRoleSeat(target: StopTarget): Promise<unknown>;
  trustedNow(): unknown;
  readDurableClockFloor(): Promise<unknown>;
  raiseDurableClockFloor(floor: number): Promise<unknown>;
  signExactSuccessor(proposal: Uint8Array): Promise<unknown>;
  compareAndSwapDurableCheckpoints(input: { previous: string; local: LocalMode; signed: Uint8Array; publishBefore: number }): Promise<unknown>;
  stopRolesDirectly(target: StopTarget): Promise<unknown>;
  runBoundedApprovedEffect(input: Effect): Promise<unknown>;
  readStoredSealedReceipt(pin: Receipt): Promise<unknown>;
  restore: {
    confirmCleanIsolatedSeat(): Promise<unknown>;
    authenticateOfflineMaterials(expected: Material): Promise<unknown>;
    stageWithoutIngressOrWorkers(input: { expected: Material; successor: Head }): Promise<unknown>;
    openOnlyAtCheckpoint(checkpoint: string, openBefore: number): Promise<unknown>;
  };
}

export interface V7CurrentWriterLease {
  check(): Promise<Outcome<number>>;
  sample(): number | undefined;
}

const refused = () => err(conflict('Current v7 authority continuity cannot be confirmed'));
const rebuild = () => err(reauthRequired('V7 restore stopped: rebuild offline and revoke/reissue upstream as required', 'rebuild-reissue'));
const expired = () => err(credentialExpired('V7 authority deadline passed or window is not yet valid'));
const invalid = () => err(approvalInvalid('Invalid v7 authority approval or transition'));
const uncertain = () => err(uncertainOutcome('V7 reservation cannot be retried; recover only a checkpointed sealed receipt'));
const equal = (left: unknown, right: unknown) => v7Digest('authority-equality', left) === v7Digest('authority-equality', right);
const hashBytes = (data: Uint8Array) => createHash('sha256').update(data).digest('base64url');
const nonce = () => randomBytes(32).toString('base64url');
const readWire = <T>(schema: z.ZodType<T>, candidate: unknown) => {
  const parsed = bytes.safeParse(candidate);
  if (!parsed.success) return undefined;
  const wire = parseV7Wire(schema, parsed.data);
  return wire.ok ? wire.value : undefined;
};
const leaseEnd = (grant: Head['lease']) => Math.min(grant.expiresAt, grant.credentialExpiresAt, grant.certificateExpiresAt, grant.policyExpiresAt);
const drainBy = (deadline: number, grant: Head['lease']) => Math.min(Number.MAX_SAFE_INTEGER, deadline + grant.drainMs);
const validLease = (grant: Head['lease']) => grant.issuedAt < grant.expiresAt && grant.expiresAt === leaseEnd(grant) &&
  grant.expiresAt - grant.issuedAt <= leaseMs;
const exceedsGrant = (proposed: Head['lease'], previous: Head['lease']) => proposed.grant === previous.grant &&
  (proposed.agent !== previous.agent || leaseEnd(proposed) > leaseEnd(previous));
const live = (interval: { issuedAt: number; expiresAt: number }, now: number) => interval.issuedAt <= now && now < interval.expiresAt;
const epochOf = ({ epoch, policy, namespace }: Pick<Head, 'epoch' | 'policy' | 'namespace'>) => ({ epoch, policy, namespace });
const roleKeys = (pins: RolePins) => [pins.executor, pins.writer];
const matchesRoleKeys = (state: Head, pins: RolePins) => equal(state.roles, pins);
const targetOf = ({ head: { scope: coordinates, roles: pins }, id }: AuthorityHead) => ({ scope: coordinates, roles: pins, checkpoint: id });

const parseHead = (anchors: Trust, input: unknown): AuthorityHead | undefined => {
  const signedHead = readWire(checkpoint, input);
  if (!signedHead) return undefined;
  const { body, writerSignature } = signedHead;
  const installation = anchors.scope.installation;
  const keys = [anchors.owner, anchors.independent, body.lease.agent, ...roleKeys(body.roles), ...body.retiredKeys];
  if (!equal(body.scope, anchors.scope) || new Set(keys).size !== keys.length || !validLease(body.lease) ||
    body.retireAfter < drainBy(leaseEnd(body.lease), body.lease) ||
    (body.sequence === 1) !== (body.previous === null) ||
    !v7PublicKey(installation, 'executor-signing', body.roles.executor) ||
    !v7PublicKey(installation, 'agent-signing', body.lease.agent) ||
    !v7Verify(signedHead, installation, 'owner-signing', anchors.owner) ||
    !v7Verify({ ...signedHead, signature: writerSignature }, installation, 'executor-signing', body.roles.writer)) return undefined;
  return { head: body, id: v7Digest(signedHead.kind, body) };
};

const observeHead = (anchors: Trust, input: unknown, fresh: string, source: 'owner' | 'independent') => {
  const proof = observed.safeParse(input);
  if (!proof.success) return undefined;
  const current = parseHead(anchors, proof.data.signed);
  if (!current) return undefined;
  const observation = { kind: `authority-observed-${source}`, format: 7 as const, signature: proof.data.signature,
    body: { nonce: fresh, scope: anchors.scope, checkpoint: current.id } };
  return v7Verify(observation, anchors.scope.installation, 'owner-signing', anchors[source]) ? current : undefined;
};

const advance = (current: AuthorityHead, now: number, event: string, changes: Partial<Head>, debit = 0): Head => ({
  ...current.head, ...changes, sequence: current.head.sequence + 1, previous: current.id, clockFloor: now,
  journal: { watermark: current.head.journal.watermark + 1, spent: current.head.journal.spent + debit,
    digest: v7Digest('authority-journal', [current.head.journal.digest, current.id, event, changes]) },
});

class AuthorityFence {
  constructor(private readonly anchors: Trust, private readonly ports: V7AuthorityFencePorts) {}

  private async exclusive<T>(task: () => Promise<Outcome<T>>): Promise<Outcome<T>> {
    try {
      return await this.ports.withExclusivePoolAuthority(task);
    } catch {
      return refused();
    }
  }

  private async current(mode: LocalMode): Promise<Outcome<AuthorityHead>> {
    const fresh = nonce();
    const latest = observeHead(this.anchors, await this.ports.readOwnerAuthenticatedLatest(fresh), fresh, 'owner');
    const independent = observeHead(this.anchors, await this.ports.readIndependentOwnerCopy(fresh), fresh, 'independent');
    const local = await this.ports.readLocalCheckpoint();
    if (!latest || latest.id !== independent?.id) return refused();
    const matchesLocal = mode === 'clean' ? local === undefined : latest.id === parseHead(this.anchors, local)?.id;
    return matchesLocal ? ok(latest) : refused();
  }

  private async clock(minimum: number): Promise<Outcome<number>> {
    const floor = count.safeParse(await this.ports.readDurableClockFloor());
    const now = positive.safeParse(this.ports.trustedNow());
    if (!floor.success || !now.success || now.data < Math.max(floor.data, minimum)) return refused();
    if (await this.ports.raiseDurableClockFloor(now.data) !== true || await this.ports.readDurableClockFloor() !== now.data) return refused();
    return ok(now.data);
  }

  private async publish(previous: AuthorityHead, mode: LocalMode, next: Head, deadline = Number.MAX_SAFE_INTEGER): Promise<Outcome<AuthorityHead>> {
    if (!head.safeParse(next).success) return invalid();
    const signed = bytes.safeParse(await this.ports.signExactSuccessor(v7CanonicalBytes(next)));
    if (!signed.success) return invalid();
    const wire = Uint8Array.from(signed.data);
    const candidate = parseHead(this.anchors, wire);
    if (!candidate || !equal(candidate.head, next)) return invalid();
    const current = await this.current(mode);
    if (!current.ok || current.value.id !== previous.id) return refused();
    const now = await this.clock(next.clockFloor);
    if (!now.ok) return now;
    if (now.value >= deadline) return expired();
    const saved = await this.ports.compareAndSwapDurableCheckpoints({ previous: previous.id, local: mode, signed: wire, publishBefore: deadline });
    const confirmed = await this.current('active');
    if (saved !== true || !confirmed.ok || confirmed.value.id !== candidate.id) return refused();
    if (deadline === Number.MAX_SAFE_INTEGER) return confirmed;
    const acknowledgedAt = await this.clock(now.value);
    if (!acknowledgedAt.ok) return acknowledgedAt;
    return acknowledgedAt.value < deadline ? confirmed : expired();
  }

  private async admit(mode: LocalMode): Promise<Outcome<AuthorityHead & { now: number }>> {
    const current = await this.current(mode);
    if (!current.ok) return current;
    const clock = await this.clock(current.value.head.clockFloor);
    return clock.ok ? ok({ ...current.value, now: clock.value }) : clock;
  }

  withCurrentWriter<T>(input: unknown, task: (lease: V7CurrentWriterLease) => Promise<T>) {
    return this.exclusive(async () => {
      const requested = writerRequest.safeParse(input);
      if (!requested.success) return invalid();
      const active = await this.admit('active');
      if (!active.ok) return active;
      const { installation, pool, epoch, writer } = requested.data;
      const { head: state, id, now } = active.value;
      if (state.scope.installation !== installation || state.scope.pool !== pool || state.epoch !== epoch ||
        state.roles.writer !== writer || !matchesRoleKeys(state, this.anchors.localRoles)) return refused();
      if (!live(state.lease, now)) return expired();
      const deadline = Math.min(now + writerWindowMs, leaseEnd(state.lease));
      let floor = now;
      let held = true;
      const revoke = () => { held = false; };
      const sample = () => {
        if (!held) return undefined;
        try {
          const time = positive.safeParse(this.ports.trustedNow());
          if (time.success && time.data >= floor && time.data < deadline) {
            floor = time.data;
            return floor;
          }
        } catch {
          revoke();
        }
        revoke();
        return undefined;
      };
      const check = async (): Promise<Outcome<number>> => {
        if (!held) return refused();
        try {
          const current = await this.current('active');
          if (current.ok && current.value.id === id && await this.ports.confirmActiveRoleSeat(targetOf(current.value)) === true) {
            const time = await this.clock(floor);
            if (time.ok && time.value >= floor) {
              floor = time.value;
              const confirmed = sample();
              if (confirmed !== undefined) return ok(confirmed);
            }
          }
        } catch {
          held = false;
        }
        held = false;
        return refused();
      };
      try {
        const ready = await check();
        return ready.ok ? ok(await task(Object.freeze({ check, sample }))) : ready;
      } finally {
        held = false;
      }
    });
  }

  private verifyIntent(current: Head, wire: unknown): Outcome<{ intent: Intent['body']; id: string }> {
    const input = readWire(intent, wire);
    if (!input || !equal(input.body.scope, current.scope) || !equal(epochOf(input.body), epochOf(current)) ||
      input.body.grant !== current.lease.grant ||
      !v7Verify(input, current.scope.installation, 'agent-signing', current.lease.agent)) return invalid();
    if (input.body.expiresAt <= input.body.issuedAt || input.body.expiresAt - input.body.issuedAt > v7IntentMs) return invalid();
    return ok({ intent: input.body, id: v7Digest(input.kind, input.body) });
  }

  openReview(wire: unknown) {
    return this.exclusive(async () => {
      const admitted = await this.admit('active');
      if (!admitted.ok) return admitted;
      const { head: state, now } = admitted.value;
      if (!matchesRoleKeys(state, this.anchors.localRoles) || await this.ports.confirmActiveRoleSeat(targetOf(admitted.value)) !== true) return refused();
      const verified = this.verifyIntent(state, wire);
      if (!verified.ok) return verified;
      const { intent: request, id } = verified.value;
      if (!live(state.lease, now) || !live(request, now)) return expired();
      const existing = state.jobs.find((entry) => entry.id === request.job);
      if (existing && (existing.intent !== id || existing.challenge === null || live(existing.challenge, now))) return invalid();
      const issued = { issuedAt: now, expiresAt: Math.min(now + v7ReviewMs, request.expiresAt, leaseEnd(state.lease)),
        nonce: nonce() };
      const next = advance(admitted.value, now, 'review', { jobs: [...state.jobs.filter((entry) => entry.id !== request.job),
        { id: request.job, intent: id, challenge: issued }] });
      const saved = await this.publish(admitted.value, 'active', next, issued.expiresAt);
      return saved.ok ? ok({ scope: state.scope, ...epochOf(state), ...issued, intent: id }) : saved;
    });
  }

  execute(intentWire: unknown, approvalWire: unknown) {
    return this.exclusive(async () => {
      const admitted = await this.admit('active');
      if (!admitted.ok) return admitted;
      const { head: state, now } = admitted.value;
      if (!matchesRoleKeys(state, this.anchors.localRoles) || await this.ports.confirmActiveRoleSeat(targetOf(admitted.value)) !== true) return refused();
      const verified = this.verifyIntent(state, intentWire);
      if (!verified.ok) return verified;
      const { intent: request, id } = verified.value;
      const entry = state.jobs.find((candidate) => candidate.id === request.job);
      const proof = readWire(approval, approvalWire);
      if (!entry?.challenge || entry.intent !== id || !proof ||
        !equal(proof.body, { scope: state.scope, ...epochOf(state), ...entry.challenge, intent: id }) ||
        !v7Verify(proof, state.scope.installation, 'owner-signing', this.anchors.owner)) return invalid();
      if (!live(state.lease, now) || !live(request, now) || !live(entry.challenge, now)) return expired();
      const startBefore = Math.min(leaseEnd(state.lease), request.expiresAt, entry.challenge.expiresAt);
      if (state.receipts.length === capacity) return refused();
      const next = advance(admitted.value, now, 'reserve', { jobs: state.jobs.map((candidate) => candidate.id === entry.id ?
        { ...candidate, challenge: null } : candidate) }, 1);
      const reserved = await this.publish(admitted.value, 'active', next, startBefore);
      if (!reserved.ok) return reserved;
      if (await this.ports.confirmActiveRoleSeat(targetOf(reserved.value)) !== true) return refused();
      const last = await this.admit('active');
      if (!last.ok || last.value.id !== reserved.value.id) return refused();
      const immediatelyBeforeEffect = positive.safeParse(this.ports.trustedNow());
      if (!immediatelyBeforeEffect.success || immediatelyBeforeEffect.data < last.value.now) return refused();
      if (immediatelyBeforeEffect.data >= startBefore) {
        const expiredAt = await this.clock(immediatelyBeforeEffect.data);
        return expiredAt.ok ? expired() : expiredAt;
      }
      try {
        const sealed = sealedBytes.safeParse(await this.ports.runBoundedApprovedEffect({ authority: targetOf(reserved.value),
          intent: id, job: request.job, effect: request.effect, namespace: state.namespace, startBefore, drainBy: drainBy(startBefore, state.lease) }));
        if (!sealed.success) return uncertain();
        const pin = { sequence: state.receipts.length + 1, digest: hashBytes(sealed.data) };
        if (!(await this.sealedReceipt(pin)).ok) return uncertain();
        const time = await this.clock(immediatelyBeforeEffect.data);
        if (!time.ok) return uncertain();
        const finished = advance(reserved.value, time.value, 'receipt', { receipts: [...state.receipts, pin] });
        return (await this.publish(reserved.value, 'active', finished)).ok ? ok(pin) : uncertain();
      } catch {
        return uncertain();
      }
    });
  }

  private async stop(target: StopTarget) {
    const proof = stopped.safeParse(await this.ports.stopRolesDirectly(target));
    return proof.success && equal(proof.data, { ...target, executorStopped: true, writerStopped: true, inFlightDrained: true });
  }

  async contain() {
    try {
      const confirmed = await this.stop({ scope: this.anchors.scope, roles: this.anchors.localRoles, checkpoint: null });
      return confirmed ? ok(true) : refused();
    } catch {
      return refused();
    }
  }

  private async authorizeReplacement(current: AuthorityHead & { now: number }, method: 'direct' | 'elapsed') {
    if (method === 'elapsed') return current.now >= current.head.retireAfter;
    return this.stop(targetOf(current));
  }

  private policySuccessor(current: AuthorityHead & { now: number }, update: z.infer<typeof policyUpdate>, kind: 'renew' | 'replace' | 'restore',
    restoreDigest: string | null): Outcome<Head> {
    const state = current.head;
    const nextRoles = this.anchors.localRoles;
    const isRenewal = kind === 'renew';
    const retiredKeys = isRenewal ? state.retiredKeys : [...state.retiredKeys, ...roleKeys(state.roles)];
    if (!validLease(update.lease) || !live(update.lease, current.now) || exceedsGrant(update.lease, state.lease) ||
      (isRenewal && !matchesRoleKeys(state, nextRoles)) ||
      roleKeys(nextRoles).some((key) => retiredKeys.includes(key))) return invalid();
    const epoch = state.epoch + 1;
    const newBound = drainBy(leaseEnd(update.lease), update.lease);
    return ok(advance(current, current.now, kind, { roles: nextRoles, retiredKeys, epoch, policy: update.policy, lease: update.lease,
      namespace: isRenewal ? state.namespace : v7Digest('authority-namespace', [current.id, epoch, nextRoles]),
      jobs: isRenewal ? state.jobs.map((entry) => ({ ...entry, challenge: null })) : [],
      retireAfter: isRenewal ? Math.max(state.retireAfter, newBound) : newBound, restore: restoreDigest }));
  }

  renew(input: unknown) {
    return this.exclusive(async () => {
      const update = policyUpdate.safeParse(input);
      if (!update.success) return invalid();
      const current = await this.admit('active');
      if (!current.ok) return current;
      const next = this.policySuccessor(current.value, update.data, 'renew', current.value.head.restore);
      if (!next.ok) return next;
      const saved = await this.publish(current.value, 'active', next.value, leaseEnd(next.value.lease));
      return saved.ok ? ok(saved.value.id) : saved;
    });
  }

  replace(input: unknown) {
    return this.exclusive(async () => {
      const update = replacement.safeParse(input);
      if (!update.success) return invalid();
      const current = await this.admit('active');
      if (!current.ok) return current;
      const next = this.policySuccessor(current.value, update.data, 'replace', current.value.head.restore);
      if (!next.ok) return next;
      if (!await this.authorizeReplacement(current.value, update.data.method)) return refused();
      const saved = await this.publish(current.value, 'active', next.value, leaseEnd(next.value.lease));
      return saved.ok ? ok(saved.value.id) : saved;
    });
  }

  async restore(manifestWire: unknown, input: unknown) {
    const result = await this.exclusive(async () => {
      const update = replacement.safeParse(input);
      const manifest = readWire(archive, manifestWire);
      if (!update.success || !manifest || !v7Verify(manifest, this.anchors.scope.installation, 'owner-signing', this.anchors.owner)) return rebuild();
      if (!isolated.safeParse(await this.ports.restore.confirmCleanIsolatedSeat()).success) return rebuild();
      const current = await this.admit('clean');
      if (!current.ok) return rebuild();
      const { head: state, id } = current.value;
      const expected = manifest.body;
      if (!equal(expected.scope, state.scope) || expected.checkpoint !== id || !equal(expected.journal, state.journal) ||
        !equal(expected.receipt, state.receipts.at(-1) ?? null)) return rebuild();
      const evidence = inspected.safeParse(await this.ports.restore.authenticateOfflineMaterials(structuredClone(expected)));
      if (!evidence.success || !equal(evidence.data, { ...expected, kitSource: 'offline-kit', backupSource: 'separate-customer-backup',
        archiveSource: 'customer-ciphertext-archive' })) return rebuild();
      const next = this.policySuccessor(current.value, update.data, 'restore', v7Digest(manifest.kind, expected));
      if (!next.ok) return rebuild();
      if (!await this.authorizeReplacement(current.value, update.data.method)) return rebuild();
      const successor = v7Digest('authority-head', next.value);
      const proof = staged.safeParse(await this.ports.restore.stageWithoutIngressOrWorkers(structuredClone({ expected, successor: next.value })));
      if (!proof.success || !equal(proof.data, { checkpoint: successor, inventory: expected.inventory, ciphertext: expected.ciphertext,
        isolated: true, ingressOff: true, workersOff: true, pendingInvalidated: true })) return rebuild();
      const saved = await this.publish(current.value, 'clean', next.value, leaseEnd(next.value.lease));
      if (!saved.ok) return rebuild();
      const confirmed = await this.admit('active');
      if (!confirmed.ok || confirmed.value.id !== successor || !live(confirmed.value.head.lease, confirmed.value.now)) return rebuild();
      return await this.ports.restore.openOnlyAtCheckpoint(successor, leaseEnd(confirmed.value.head.lease)) === true ? ok(successor) : rebuild();
    });
    return result.ok ? result : rebuild();
  }

  private async sealedReceipt(pin: Receipt) {
    const sealed = sealedBytes.safeParse(await this.ports.readStoredSealedReceipt(pin));
    return sealed.success && hashBytes(sealed.data) === pin.digest ? ok(sealed.data) : refused();
  }

  lookupSealedReceipt(input: unknown) {
    return this.exclusive(async () => {
      const pin = receipt.safeParse(input);
      if (!pin.success) return invalid();
      const current = await this.admit('active');
      if (!current.ok) return current;
      if (!current.value.head.receipts.some((entry) => equal(entry, pin.data))) return refused();
      return this.sealedReceipt(pin.data);
    });
  }
}

export const createV7AuthorityFence = (pins: unknown, ports: V7AuthorityFencePorts) => {
  const parsed = trust.safeParse(pins);
  if (!parsed.success) return invalid();
  return ok(new AuthorityFence(parsed.data, ports));
};
