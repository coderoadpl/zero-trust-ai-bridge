import { z } from 'zod';

import { v7ApprovalChallengeSchema, v7ApprovalDecisionSchema, v7ApprovalReceiptSchema, v7DeviceTimeoutMs, v7EffectDeadline,
  v7IntentMs, v7JobIntentSchema, v7ReceiptRecoveryDeadline, v7ReviewMs, type V7EffectDeadline } from '#core/contract/v7-approval.ts';
import { v7AutoCurrentSchema, v7AutoDeliverySchema, v7AutoOutcomeSchema, v7AutoReceiptSchema,
  v7HaAutoCurrentSchema, v7HaAutoDeliverySchema, v7HaAutoReceiptSchema } from '#core/contract/v7-auto-read.ts';
import { v7GrantSchema, v7RosterSchema } from '#core/contract/v7-enrollment.ts';
import { v7HaReadOutcomeMatches, v7HaReportAcceptedSchema } from '#core/contract/v7-ha-fleet-rest.ts';
import { v7HaWriteCurrentSchema, v7HaWriteDeliverySchema, v7HaWriteReceiptSchema,
  v7LiveWriteCurrentSchema, v7LiveWriteDeliverySchema, v7LiveWriteOutcomeSchema, v7LiveWriteReceiptSchema } from '#core/contract/v7-live-write.ts';
import { v7MailRecordSchema, v7ReceiptDispatchSchema } from '#core/contract/v7-mailbox.ts';
import { parseV7Canonical, parseV7Wire, v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { approvalInvalid, conflict, credentialExpired, uncertainOutcome, type AppError } from '#core/domain/errors.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { checkV7ApprovalWindow, v7ApprovalAuthority, v7ApprovalCurrent, v7ApprovalEffectDigest, v7MatchesReceiptOutcome,
  verifyV7ApprovalBinding } from './v7-approval.ts';
import { openV7Approval, sealV7Approval } from './v7-approval-seal.ts';
import { v7Digest, type v7PrivateKey, v7PublicKey, v7Sign, v7SignedDigest, v7Verify } from './v7-credentials.ts';
import { readV7File, replaceV7Bytes, withV7Lock, type V7HeldDirectory } from './v7-local-store.ts';

const digest = v7DigestSchema;
const time = z.int().positive();
const count = z.int().nonnegative();
const recordLimit = 64;
const pendingReceiptBytes = 6 * 1024;
const filename = 'reusable-journal.json';
const scopeSchema = z.strictObject({ installation: uuidSchema, tenant: uuidSchema, pool: uuidSchema });
const configSchema = z.strictObject({ scope: scopeSchema, directory: z.string().min(1).max(4096),
  limits: z.strictObject({ records: z.int().positive().max(recordLimit), bytes: z.int().positive().max(v7MaxWireBytes) }) });
const grantCoordinates = z.strictObject({ tenant: uuidSchema, pool: uuidSchema, epoch: time, agent: uuidSchema,
  grant: digest, profile: digest, reply: digest });
const coordinates = grantCoordinates.extend({ job: digest, intentDigest: digest, intentFingerprint: digest, nonce: digest, decisionDigest: digest });
const spend = z.strictObject({ scope: grantCoordinates, expiresAt: time, limit: time, spent: time });
const receiptSchema = v7ReceiptDispatchSchema.shape.receipt;
const retention = { replayUntil: time, retainUntil: time, receipt: receiptSchema.nullable() };
const liveReservation = z.strictObject({ coordinates, ...retention });
const autoReservation = z.strictObject({ mode: z.literal('auto'), ...retention,
  coordinates: grantCoordinates.extend({ job: digest, nonce: digest, requestFingerprint: digest, grantFingerprint: digest }) });
const writeReservation = z.strictObject({ mode: z.literal('live-write'), ...retention, haTarget: digest.optional(),
  coordinates: grantCoordinates.extend({ job: digest, nonce: digest, intentFingerprint: digest, decisionFingerprint: digest, decisionId: digest }) });
const reservation = z.union([liveReservation, autoReservation, writeReservation]);
const snapshotSchema = z.strictObject({ format: z.literal(1), scope: scopeSchema, generation: count, previous: digest.nullable(),
  floor: count, receiptSequence: count, receiptDigest: digest, quota: z.array(spend).max(recordLimit),
  reservations: z.array(reservation).max(recordLimit) });
const quotaTotals = z.array(z.strictObject({ grant: digest, spent: time }).readonly()).max(recordLimit).readonly();
const checkpointSchema = z.strictObject({ scope: scopeSchema, generation: count, previous: digest.nullable(), head: digest, floor: count,
  receiptSequence: count, receiptDigest: digest, quotaTotals, quotaDigest: digest, replayDigest: digest });
const authoritySchema = z.strictObject({ roster: v7RosterSchema, grant: v7GrantSchema, limit: time,
  object: digest, intentId: digest, challengeId: digest, effect: v7ApprovalChallengeSchema.shape.effect });
const delivery = z.strictObject({ intent: v7JobIntentSchema, decision: v7MailRecordSchema.extend({ kind: z.literal('decision') }) });
const autoDelivery = z.union([v7AutoDeliverySchema, v7HaAutoDeliverySchema]);
const maxHaWriteWire = v7MaxWireBytes + 4096;

type R<T> = Result<T, AppError>;
type Scope = Readonly<z.infer<typeof scopeSchema>>;
type Snapshot = z.infer<typeof snapshotSchema>;
export type V7ReusableCheckpoint = Readonly<z.infer<typeof checkpointSchema>> & { readonly scope: Scope };
type CurrentAuthority = z.infer<typeof authoritySchema>;
type LiveRead = Extract<CurrentAuthority['effect'], { mode: 'live' }>;
type Delivery = z.infer<typeof delivery>;
type Receipt = z.infer<typeof receiptSchema>;
type Outcome = Exclude<z.infer<typeof v7ApprovalReceiptSchema.shape.outcome>, { status: 'denied' }>;
type Keys = NonNullable<ReturnType<typeof v7PrivateKey>>;
type Reservation = z.infer<typeof reservation>;
type AutoCurrent = z.infer<typeof v7AutoCurrentSchema>;
type AutoDelivery = z.infer<typeof v7AutoDeliverySchema>;
type AutoSelector = Readonly<Pick<AutoDelivery['request']['body'], 'grant' | 'job' | 'nonce'>>;
type AutoPorts = {
  monotonicTime: () => number;
  readVerifiedCurrent: (scope: Scope, selector: AutoSelector, signal: AbortSignal) => Promise<R<unknown>>;
  performRead: (effect: AutoCurrent['binding']['effect'], deadline: V7EffectDeadline) => Promise<R<z.infer<typeof v7AutoOutcomeSchema>>>;
};
type WriteDelivery = z.infer<typeof v7LiveWriteDeliverySchema>;
type WriteIntent = WriteDelivery['intent']['body'];
type WriteSelector = Readonly<Pick<WriteIntent, 'job' | 'nonce'> & Pick<WriteIntent['binding'], 'grant'>>;
type WritePorts = {
  readVerifiedCurrent: (scope: Scope, selector: WriteSelector) => Promise<R<unknown>>;
  compareAndPostFixture: (effect: WriteIntent['binding']['effect'], deadline: V7EffectDeadline) => Promise<R<z.infer<typeof v7LiveWriteOutcomeSchema>>>;
};
type HaAuto = z.infer<typeof v7HaAutoCurrentSchema>['binding'];
type HaWrite = z.infer<typeof v7HaWriteCurrentSchema>['binding'];
type HaReadOutcome = z.infer<typeof v7HaAutoReceiptSchema>['body']['outcome'];
type HaWriteOutcome = z.infer<typeof v7HaWriteReceiptSchema>['body']['outcome'];
type HaPorts = {
  auto: Omit<AutoPorts, 'performRead'> & {
    performRead: (binding: HaAuto, deadline: V7EffectDeadline, request: AutoSelector) => Promise<R<HaReadOutcome>>;
  };
  write: Omit<WritePorts, 'compareAndPostFixture'> & {
    performWrite: (binding: HaWrite, deadline: V7EffectDeadline, request: WriteSelector) => Promise<R<HaWriteOutcome>>;
  };
};
export type V7ReusableJournalPorts = {
  readLatestAuthenticated: (scope: Scope) => Promise<R<V7ReusableCheckpoint | null>>;
  compareAndCommit: (previous: V7ReusableCheckpoint, next: V7ReusableCheckpoint) => Promise<R<true>>;
  readVerifiedCurrent: (scope: Scope, request: Readonly<{ grant: string; job: string }>) => Promise<R<CurrentAuthority>>;
  trustedClockFloor: () => number;
  decisionRecipient: Keys;
  receiptSigner: Keys;
  performApprovedRead: (effect: LiveRead) => Promise<R<Outcome>>;
  auto?: AutoPorts;
  write?: WritePorts;
  ha?: HaPorts;
};

const equal = (left: unknown, right: unknown) => Buffer.from(v7CanonicalBytes(left)).equals(v7CanonicalBytes(right));
const continuityLost = () => err(uncertainOutcome('V7 reusable journal checkpoint cannot be confirmed'));
const effectUncertain = () => err(uncertainOutcome('V7 reusable read outcome cannot be confirmed'));
const refused = () => err(approvalInvalid('Invalid v7 reusable read approval'));
const writeRefused = () => err(approvalInvalid('Invalid v7 exact live-write approval'));
const writeUncertain = () => err(uncertainOutcome('V7 exact live-write outcome cannot be confirmed'));
const writeMode = (entry: Reservation) => 'mode' in entry && entry.mode === 'live-write';
const reservationUncertain = (entry: Reservation) => writeMode(entry) ? writeUncertain() : effectUncertain();
const pendingHaTarget = (entry: Reservation) => writeMode(entry) && entry.receipt === null ? entry.haTarget : undefined;
const receiptLinkDomain = (entry: Reservation) => {
  if (!('mode' in entry)) return 'reusable-receipt-link';
  return entry.mode === 'auto' ? 'reusable-auto-receipt-link' : 'reusable-live-write-receipt-link';
};
const consumedDecision = (left: Reservation, right: Reservation) =>
  writeMode(left) && writeMode(right) && left.coordinates.decisionId === right.coordinates.decisionId;
const capacity = () => err(conflict('V7 reusable journal capacity exhausted'));
const quotaExhausted = () => err(conflict('V7 reusable grant quota exhausted'));
const tupleConflict = () => err(conflict('V7 reusable job or nonce already binds a different tuple'));
const replayExpired = () => err(credentialExpired('V7 reusable receipt replay window passed'));
const invalidClock = () => err(conflict('V7 reusable trusted clock floor regressed or is invalid'));
const contactLost = () => err(conflict('V7 reusable auto-read authority contact expired'));
const sameScope = (left: Scope, right: Scope) =>
  left.installation === right.installation && left.tenant === right.tenant && left.pool === right.pool;

const beforeTimeout = async <T>(readCurrent: (signal: AbortSignal) => Promise<R<T>>, elapsed: () => R<number>) => {
  const began = elapsed();
  if (!began.ok) return began;
  const controller = new AbortController();
  const deadline = began.value + v7DeviceTimeoutMs;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<R<T>>((resolve) => {
    timer = setTimeout(() => { resolve(contactLost()); controller.abort(); }, v7DeviceTimeoutMs);
  });
  try {
    const response = await Promise.race([timeout, readCurrent(controller.signal)]);
    const ended = elapsed();
    if (!ended.ok) return ended;
    if (ended.value >= deadline) return contactLost();
    return response.ok ? ok({ observed: response.value, deadline }) : response;
  } finally {
    clearTimeout(timer);
  }
};

const checkpoint = (state: Snapshot): V7ReusableCheckpoint => Object.freeze({ scope: Object.freeze({ ...state.scope }),
  generation: state.generation, previous: state.previous, head: v7Digest('reusable-snapshot', state), floor: state.floor,
  receiptSequence: state.receiptSequence, receiptDigest: state.receiptDigest,
  quotaTotals: Object.freeze(state.quota.map(({ scope: { grant }, spent }) => Object.freeze({ grant, spent }))),
  quotaDigest: v7Digest('reusable-quota', state.quota), replayDigest: v7Digest('reusable-replay', state.reservations) });
const empty = (scope: Scope): Snapshot => ({ format: 1, scope, generation: 0, previous: null, floor: 0, receiptSequence: 0,
  receiptDigest: v7Digest('reusable-receipt-genesis', scope), quota: [], reservations: [] });
const nextSnapshot = (previous: Snapshot, floor: number, patch: Partial<Pick<Snapshot, 'quota' | 'reservations' | 'receiptSequence' | 'receiptDigest'>>): Snapshot =>
  ({ ...previous, ...patch, floor, generation: previous.generation + 1, previous: checkpoint(previous).head });
const admittedTuple = (input: Delivery) => ({ job: input.intent.body.job, intentDigest: v7SignedDigest(input.intent),
  intentFingerprint: v7Digest('reusable-intent-wire', input.intent), decisionDigest: v7Digest('reusable-decision-wire', input.decision) });
const keyMatches = (key: Keys, spki: string) => key.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') === spki;
const replayReceipt = (entry: Reservation, now: number) => {
  if (now >= entry.replayUntil) return replayExpired();
  return entry.receipt ? ok(entry.receipt) : reservationUncertain(entry);
};

export const createV7ReusableJournal = (input: z.input<typeof configSchema>, dependencies: V7ReusableJournalPorts) => {
  const parsed = configSchema.safeParse(input);
  if (!parsed.success) return refused();
  const { directory, limits } = parsed.data;
  const scope = Object.freeze(parsed.data.scope);
  const ports = { ...dependencies };
  const auto = dependencies.auto && { ...dependencies.auto };
  const write = dependencies.write && { ...dependencies.write };
  const ha = dependencies.ha && { auto: { ...dependencies.ha.auto }, write: { ...dependencies.ha.write } };
  const genesis = empty(scope);
  const genesisCheckpoint = checkpoint(genesis);
  const sample = (minimum: number) => {
    const now = time.safeParse(ports.trustedClockFloor());
    return now.success && now.data >= minimum ? ok(now.data) : invalidClock();
  };
  const guarded = <T>(task: (dir: V7HeldDirectory) => Promise<R<T>>) => withV7Lock(directory, task).catch(continuityLost);
  const read = (dir: V7HeldDirectory) => readV7File(`${dir}/${filename}`, snapshotSchema);
  const confirm = async (expected: V7ReusableCheckpoint) => {
    const incoming = await ports.readLatestAuthenticated(scope);
    if (!incoming.ok) return continuityLost();
    const checked = checkpointSchema.safeParse(incoming.value);
    return checked.success && equal(checked.data, expected) ? ok(true) : continuityLost();
  };
  const load = async (dir: V7HeldDirectory): Promise<R<Snapshot>> => {
    const local = await read(dir);
    if (!local.ok || !local.value || !equal(local.value.scope, scope)) return continuityLost();
    const confirmed = await confirm(checkpoint(local.value));
    return confirmed.ok ? ok(local.value) : confirmed;
  };
  const persist = async (dir: V7HeldDirectory, before: Snapshot | undefined, after: Snapshot, admit?: () => R<true>) => {
    const checked = snapshotSchema.safeParse(after);
    if (!checked.success || after.quota.length + after.reservations.length > limits.records) return capacity();
    const bytes = v7CanonicalBytes(checked.data);
    const pending = after.reservations.filter((entry) => entry.receipt === null).length;
    if (bytes.byteLength + pending * pendingReceiptBytes > limits.bytes) return capacity();
    const prior = before ? checkpoint(before) : genesisCheckpoint;
    const saved = await replaceV7Bytes(dir, filename, bytes, async () => {
      const verified = await confirm(prior);
      if (!verified.ok) return verified;
      const current = await read(dir);
      if (!current.ok) return continuityLost();
      const unchanged = current.value && before ? equal(current.value, before) : current.value === before;
      return unchanged ? ok(true) : continuityLost();
    }, admit);
    if (!saved.ok) return saved;
    const expected = checkpoint(after);
    if (before) {
      const committed = await ports.compareAndCommit(checkpoint(before), expected);
      if (!committed.ok) return continuityLost();
    }
    const confirmed = await load(dir);
    return confirmed.ok && equal(confirmed.value, after) ? ok(true) : continuityLost();
  };
  const authorize = async (request: Delivery, minimum: number) => {
    const { grant, job } = request.intent.body;
    const current = await ports.readVerifiedCurrent(scope, Object.freeze({ grant, job }));
    if (!current.ok) return current;
    const parsedAuthority = authoritySchema.safeParse(current.value);
    if (!parsedAuthority.success) return refused();
    const authority = parsedAuthority.data;
    const trust = v7ApprovalAuthority(authority.roster, authority.grant);
    const { effect } = authority;
    const checkedScope = grantCoordinates.parse({ tenant: trust.request.tenant, pool: trust.request.pool, epoch: trust.request.epoch,
      agent: trust.request.agent, grant: trust.request.grant, profile: trust.request.profile, reply: trust.request.reply });
    if (checkedScope.tenant !== scope.tenant || checkedScope.pool !== scope.pool || checkedScope.grant !== grant || !('mode' in effect) ||
      !keyMatches(ports.decisionRecipient, trust.executor.recipient) || !keyMatches(ports.receiptSigner, trust.executor.signing)) return refused();
    const recipient = v7PublicKey(scope.tenant, 'agent-reply', trust.agent.recipient);
    if (!recipient || recipient.kid !== checkedScope.reply) return refused();
    const opened = await openV7Approval(request.decision, 'decision', scope.tenant, v7ApprovalDecisionSchema,
      { purpose: 'owner-signing', spki: trust.genesis.signing }, ports.decisionRecipient);
    if (!opened.ok) return opened;
    const { binding, challengeId, decidedAt, decision } = opened.value;
    const effectDigest = v7ApprovalEffectDigest(effect);
    if (decision !== 'approve' || challengeId !== authority.challengeId ||
      effectDigest !== v7ApprovalEffectDigest({ ...trust.effect, peer: effect.peer })) return refused();
    const expected = { object: authority.object, intentId: authority.intentId, effectDigest };
    const historical = verifyV7ApprovalBinding(binding, request.intent, trust, expected, decidedAt);
    if (!historical.ok) return historical;
    const liveAt = (floor: number) => {
      const now = sample(floor);
      if (!now.ok) return now;
      if (decidedAt > now.value || !v7ApprovalCurrent(trust, now.value)) return refused();
      const live = checkV7ApprovalWindow(binding, now.value, v7ReviewMs, trust.deadline);
      return live.ok ? now : live;
    };
    const now = liveAt(minimum);
    return now.ok ? ok({ binding, effect, receiptCoordinates: trust.request, scope: checkedScope, now: now.value, liveAt, recipient,
      limit: authority.limit, expiresAt: authority.grant.body.header.expiresAt }) : now;
  };
  const reserve = async (dir: V7HeldDirectory, state: Snapshot, entry: Reservation,
    approval: { scope: z.infer<typeof grantCoordinates>; limit: number; expiresAt: number; now: number }, admit: () => R<true>) => {
    const { limit, expiresAt, now } = approval;
    if (state.reservations.some((item) => item.coordinates.nonce === entry.coordinates.nonce || consumedDecision(item, entry))) return tupleConflict();
    const used = state.quota.find((item) => item.scope.grant === entry.coordinates.grant);
    if (used && (!equal(used.scope, approval.scope) || used.limit !== limit || used.expiresAt !== expiresAt)) return continuityLost();
    if (used && used.spent >= limit) return quotaExhausted();
    const debit = { scope: approval.scope, expiresAt, limit, spent: (used?.spent ?? 0) + 1 };
    const reserved = nextSnapshot(state, now, { quota: used ? state.quota.map((item) => item === used ? debit : item) : [...state.quota, debit],
      reservations: [...state.reservations, entry] });
    const saved = await persist(dir, state, reserved, admit);
    return saved.ok ? ok(reserved) : saved;
  };
  const complete = async (dir: V7HeldDirectory, reserved: Snapshot, entry: Reservation, receipt: Receipt, signedAt: number) => {
    const receiptSequence = reserved.receiptSequence + 1;
    const receiptDigest = v7Digest(receiptLinkDomain(entry),
      { previous: reserved.receiptDigest, receiptSequence, coordinates: entry.coordinates, receipt });
    const finished = nextSnapshot(reserved, signedAt, { receiptSequence, receiptDigest,
      reservations: [...reserved.reservations.slice(0, -1), { ...entry, receipt }] });
    const completed = await persist(dir, reserved, finished);
    return completed.ok ? ok(receipt) : reservationUncertain(entry);
  };
  const initialize = () => guarded(async (dir) => {
    const confirmed = await confirm(genesisCheckpoint);
    return confirmed.ok ? persist(dir, undefined, genesis) : confirmed;
  });
  const compact = () => guarded(async (dir) => {
    const state = await load(dir);
    if (!state.ok) return state;
    const floor = sample(state.value.floor);
    if (!floor.ok) return floor;
    const quota = state.value.quota.filter((entry) => entry.expiresAt > floor.value);
    const reservations = state.value.reservations.filter((entry) => entry.retainUntil > floor.value || pendingHaTarget(entry) !== undefined);
    return persist(dir, state.value, nextSnapshot(state.value, floor.value, { quota, reservations }));
  });
  const run = (input: unknown) => guarded<Receipt>(async (dir) => {
    const checked = delivery.safeParse(input);
    if (!checked.success) return refused();
    const request = checked.data;
    const tuple = admittedTuple(request);
    const loaded = await load(dir);
    if (!loaded.ok) return loaded;
    const state = loaded.value;
    const floor = sample(state.floor);
    if (!floor.ok) return floor;
    const replay = state.reservations.find((entry) => entry.coordinates.job === tuple.job);
    if (replay) {
      if ('mode' in replay || replay.coordinates.intentFingerprint !== tuple.intentFingerprint ||
        replay.coordinates.decisionDigest !== tuple.decisionDigest) return tupleConflict();
      return replayReceipt(replay, floor.value);
    }
    const admitted = await authorize(request, floor.value);
    if (!admitted.ok) return admitted;
    const exact = { ...admitted.value.scope, ...tuple, nonce: admitted.value.binding.nonce };
    const { limit, expiresAt, now } = admitted.value;
    const replayUntil = v7ReceiptRecoveryDeadline(request.intent.body.expiresAt);
    const entry = { coordinates: exact, replayUntil, retainUntil: Math.max(expiresAt, replayUntil), receipt: null };
    const saved = await reserve(dir, state, entry, admitted.value, () => {
      const live = admitted.value.liveAt(now);
      return live.ok ? ok(true) : live;
    });
    if (!saved.ok) return saved;
    const current = await authorize(request, now);
    if (!current.ok) return current;
    if (current.value.limit !== limit || current.value.expiresAt !== expiresAt) return continuityLost();
    const confirmed = await load(dir);
    if (!confirmed.ok || !equal(confirmed.value, saved.value)) return continuityLost();
    const preEffect = current.value.liveAt(current.value.now);
    if (!preEffect.ok) return preEffect;
    const outcome = await ports.performApprovedRead(current.value.effect);
    if (!outcome.ok) return effectUncertain();
    const projected = v7ApprovalReceiptSchema.shape.outcome.safeParse(outcome.value);
    if (!projected.success || projected.data.status === 'denied' || !v7MatchesReceiptOutcome(exact.profile, projected.data)) return effectUncertain();
    const signedAt = sample(preEffect.value);
    if (!signedAt.ok || signedAt.value >= replayUntil) return effectUncertain();
    const receipt = receiptSchema.parse(await sealV7Approval('receipt', scope.tenant, v7ApprovalReceiptSchema.parse({
      ...current.value.receiptCoordinates, job: exact.job, intentId: current.value.binding.intentId, intentDigest: exact.intentDigest,
      decisionId: request.decision.id, sequence: 1, previous: null, signedAt: signedAt.value, outcome: projected.data,
    }), ports.receiptSigner, current.value.recipient));
    return complete(dir, saved.value, entry, receipt, signedAt.value);
  });
  const runAuto = (input: unknown, passDeadline?: V7EffectDeadline) => guarded<Receipt>(async (dir) => {
    if ((!auto && !ha) || !(input instanceof Uint8Array)) return refused();
    const checked = parseV7Wire(autoDelivery, input);
    if (!checked.ok) return refused();
    const { grant, request } = checked.value;
    const { binding, limit, expiresAt } = grant.body;
    const isHa = 'purpose' in binding;
    const reader = isHa ? ha?.auto : auto;
    if (!reader || (isHa && binding.purpose === 'rest-exact-snapshot' && !passDeadline)) return refused();
    const requestDeadline = v7EffectDeadline(request.body.expiresAt, passDeadline?.at ?? request.body.expiresAt);
    const { grant: grantId, job, nonce } = request.body;
    if (!sameScope(scope, request.body) || !sameScope(scope, binding) || grantId !== v7SignedDigest(grant)) return refused();
    const requestFingerprint = v7Digest('reusable-auto-request-wire', request);
    const grantFingerprint = v7Digest('reusable-auto-grant-wire', grant);
    const loaded = await load(dir);
    if (!loaded.ok) return loaded;
    const state = loaded.value;
    const floor = sample(state.floor);
    if (!floor.ok) return floor;
    const replay = state.reservations.find((entry) => entry.coordinates.job === job);
    if (replay) {
      if (!('mode' in replay) || replay.mode !== 'auto' || replay.coordinates.requestFingerprint !== requestFingerprint ||
        replay.coordinates.grantFingerprint !== grantFingerprint) return tupleConflict();
      if (!isHa) return replayReceipt(replay, floor.value);
    }
    if (!v7Verify(grant, scope.tenant, 'owner-signing', binding.ownerSigning) ||
      !v7Verify(request, scope.tenant, 'agent-signing', binding.agentSigning) ||
      !keyMatches(ports.decisionRecipient, binding.executorRecipient) || !keyMatches(ports.receiptSigner, binding.executorSigning)) return refused();
    const recipient = v7PublicKey(scope.tenant, 'agent-reply', binding.agentReply);
    if (!recipient) return refused();
    let last = floor.value;
    const observe = () => {
      const now = sample(last);
      if (now.ok) last = now.value;
      return now;
    };
    let lastElapsed = 0;
    const elapsed = () => {
      const now = reader.monotonicTime();
      if (!Number.isFinite(now) || now < lastElapsed) return invalidClock();
      lastElapsed = now;
      return ok(now);
    };
    const selector = Object.freeze({ grant: grantId, job, nonce });
    const readCurrent = async () => {
      const earliest = last;
      const current = await beforeTimeout((signal) => reader.readVerifiedCurrent(scope, selector, signal), elapsed);
      if (!current.ok) return current;
      const pinned = (isHa ? v7HaAutoCurrentSchema : v7AutoCurrentSchema).safeParse(current.value.observed);
      if (!pinned.success || pinned.data.grant !== grantId || !equal(pinned.data.binding, binding)) return refused();
      const { contact, authorityExpiresAt } = pinned.data;
      if (contact.issuedAt < earliest) return contactLost();
      const at = () => {
        const now = observe();
        if (!now.ok) return now;
        const local = elapsed();
        if (!local.ok) return local;
        if (local.value >= current.value.deadline ||
          !checkV7ApprovalWindow(contact, now.value, v7DeviceTimeoutMs, authorityExpiresAt).ok) return contactLost();
        const grantWindow = checkV7ApprovalWindow(grant.body, now.value, v7IntentMs, authorityExpiresAt);
        if (!grantWindow.ok) return grantWindow;
        return now.value < requestDeadline.at && checkV7ApprovalWindow(request.body, now.value, v7IntentMs, expiresAt).ok &&
          request.body.issuedAt >= grant.body.issuedAt ? now : refused();
      };
      const now = at();
      return now.ok ? ok({ now: now.value, at, expiresAt: contact.expiresAt }) : now;
    };
    const admitted = await readCurrent();
    if (!admitted.ok) return admitted;
    if (replay) return replayReceipt(replay, admitted.value.now);
    const quotaScope = { tenant: scope.tenant, pool: scope.pool, epoch: binding.epoch, agent: binding.agent,
      grant: grantId, profile: v7Digest('auto-read-profile', binding.effect), reply: recipient.kid };
    const replayUntil = v7ReceiptRecoveryDeadline(request.body.expiresAt);
    const entry = { mode: 'auto', coordinates: { ...quotaScope, job, nonce, requestFingerprint, grantFingerprint },
      replayUntil, retainUntil: Math.max(expiresAt, replayUntil), receipt: null } as const;
    const saved = await reserve(dir, state, entry, { scope: quotaScope, limit, expiresAt, now: admitted.value.now }, () => {
      const current = admitted.value.at();
      return current.ok ? ok(true) : current;
    });
    if (!saved.ok) return saved;
    const current = await readCurrent();
    if (!current.ok) return current;
    const dispatch = admitted.value.at();
    if (!dispatch.ok) return dispatch;
    const deadline = v7EffectDeadline(requestDeadline.at, admitted.value.expiresAt, current.value.expiresAt);
    if (dispatch.value >= deadline.at) return contactLost();
    const receiptBody = { ...scope, mode: 'auto' as const, grant: grantId, job, nonce, request: requestFingerprint,
      sequence: saved.value.receiptSequence + 1, previous: saved.value.receiptDigest };
    if (isHa && ha) {
      const outcome = await ha.auto.performRead(binding, deadline, selector).catch(effectUncertain);
      if (!outcome.ok) return effectUncertain();
      const projected = v7HaAutoReceiptSchema.shape.body.shape.outcome.safeParse(outcome.value);
      if (!projected.success || !v7HaReadOutcomeMatches(binding.effect, projected.data)) return effectUncertain();
      const release = await readCurrent();
      if (!release.ok || release.value.now >= deadline.at) return effectUncertain();
      const signedAt = release.value.now;
      const signed = v7HaAutoReceiptSchema.parse(v7Sign('ha-auto-read-receipt', scope.tenant,
        { ...receiptBody, signedAt, profile: quotaScope.profile, outcome: projected.data }, ports.receiptSigner));
      const receipt = await sealV7Approval('receipt', scope.tenant, signed, ports.receiptSigner, recipient, 2048)
        .then((sealed) => ok(receiptSchema.parse(sealed))).catch(effectUncertain);
      if (!receipt.ok) return receipt;
      const completed = await complete(dir, saved.value, entry, receipt.value, signedAt);
      if (!completed.ok) return completed;
      const publish = await readCurrent();
      return publish.ok && publish.value.now < deadline.at ? completed : effectUncertain();
    }
    if (isHa || !auto) return refused();
    const outcome = await auto.performRead(binding.effect, deadline);
    if (!outcome.ok) return effectUncertain();
    const projected = v7AutoOutcomeSchema.safeParse(outcome.value);
    if (!projected.success) return effectUncertain();
    const signedAt = observe();
    if (!signedAt.ok || signedAt.value >= deadline.at) return effectUncertain();
    const signed = v7AutoReceiptSchema.parse(v7Sign('auto-read-receipt', scope.tenant,
      { ...receiptBody, signedAt: signedAt.value, outcome: projected.data }, ports.receiptSigner));
    const receipt = receiptSchema.parse(await sealV7Approval('receipt', scope.tenant, signed, ports.receiptSigner, recipient));
    return complete(dir, saved.value, entry, receipt, signedAt.value);
  });
  const runWrite = (input: unknown) => guarded<Receipt>(async (dir) => {
    if ((!write && !ha) || !(input instanceof Uint8Array)) return writeRefused();
    const legacy = parseV7Wire(v7LiveWriteDeliverySchema, input);
    const checked = legacy.ok ? legacy : parseV7Canonical(v7HaWriteDeliverySchema, input, maxHaWriteWire);
    if (!checked.ok) return writeRefused();
    const { intent, decision } = checked.value;
    const { binding, job, nonce } = intent.body;
    const isHa = 'purpose' in binding;
    const writer = isHa ? ha?.write : write;
    if (!writer) return writeRefused();
    const { effect, grant, grantExpiresAt: expiresAt, limit, session } = binding;
    const { decisionId } = decision.body;
    const intentFingerprint = v7Digest('live-write-intent-wire', intent);
    const decisionFingerprint = v7Digest('live-write-decision-wire', decision);
    if (!sameScope(scope, binding) || decision.body.intent !== intentFingerprint ||
      effect.bodyDigest !== v7Digest('live-write-body', effect.body)) return writeRefused();
    const loaded = await load(dir);
    if (!loaded.ok) return loaded;
    const state = loaded.value;
    const floor = sample(state.floor);
    if (!floor.ok) return floor;
    const replay = state.reservations.find((entry) => entry.coordinates.job === job);
    if (replay) {
      if (!writeMode(replay) || replay.coordinates.intentFingerprint !== intentFingerprint ||
        replay.coordinates.decisionFingerprint !== decisionFingerprint) return tupleConflict();
      if (!isHa) return replayReceipt(replay, floor.value);
    }
    if (!v7Verify(intent, scope.tenant, 'agent-signing', binding.agentSigning) ||
      !v7Verify(decision, scope.tenant, 'owner-signing', binding.ownerSigning) ||
      !keyMatches(ports.receiptSigner, binding.executorSigning)) return writeRefused();
    const recipient = v7PublicKey(scope.tenant, 'agent-reply', binding.agentReply);
    if (!recipient) return writeRefused();
    const selector = Object.freeze({ grant, job, nonce });
    const authorizeWrite = async (minimum: number) => {
      const current = await writer.readVerifiedCurrent(scope, selector);
      if (!current.ok) return current;
      const pinned = (isHa ? v7HaWriteCurrentSchema : v7LiveWriteCurrentSchema).safeParse(current.value);
      if (!pinned.success || !equal(pinned.data.binding, binding)) return writeRefused();
      const { contact, authorityExpiresAt } = pinned.data;
      if (contact.issuedAt < minimum || decision.body.issuedAt < intent.body.issuedAt) return writeRefused();
      const deadline = v7EffectDeadline(contact.expiresAt, decision.body.expiresAt);
      const at = (since: number) => {
        const now = sample(since);
        if (!now.ok) return now;
        return checkV7ApprovalWindow(contact, now.value, v7DeviceTimeoutMs, authorityExpiresAt).ok &&
          checkV7ApprovalWindow(intent.body, now.value, v7IntentMs, expiresAt).ok &&
          checkV7ApprovalWindow(decision.body, now.value, v7ReviewMs, intent.body.expiresAt).ok ? now : writeRefused();
      };
      const now = at(minimum);
      return now.ok ? ok({ now: now.value, at, deadline }) : now;
    };
    const admitted = await authorizeWrite(floor.value);
    if (!admitted.ok) return admitted;
    const { now } = admitted.value;
    if (replay) return replayReceipt(replay, now);
    const quotaScope = { tenant: scope.tenant, pool: scope.pool, epoch: binding.epoch, agent: binding.agent, grant,
      profile: v7Digest('live-write-profile', isHa ? { profile: effect.profile, manifest: binding.effect.manifest,
        policy: binding.policy, session: session ?? null, purpose: binding.purpose } : effect.profile), reply: recipient.kid };
    const replayUntil = v7ReceiptRecoveryDeadline(intent.body.expiresAt);
    const haTarget = isHa ? v7Digest('ha-fixture-write-target', binding.effect.profile === 'ha.rest.report-submit.v1'
      ? binding.effect.body.host : binding.effect.body.target.entity_id) : undefined;
    if (haTarget !== undefined && state.reservations.some((item) => pendingHaTarget(item) === haTarget)) return writeUncertain();
    const entry = { mode: 'live-write', coordinates: { ...quotaScope, job, nonce, intentFingerprint, decisionFingerprint, decisionId },
      ...(haTarget === undefined ? {} : { haTarget }), replayUntil, retainUntil: Math.max(expiresAt, replayUntil), receipt: null } as const;
    const saved = await reserve(dir, state, entry, { scope: quotaScope, limit, expiresAt, now }, () => {
      const live = admitted.value.at(now);
      return live.ok ? ok(true) : live;
    });
    if (!saved.ok) return saved;
    const confirmed = await load(dir);
    if (!confirmed.ok || !equal(confirmed.value, saved.value)) return writeUncertain();
    const issueFloor = sample(now);
    if (!issueFloor.ok) return writeUncertain();
    const current = await authorizeWrite(issueFloor.value);
    if (!current.ok) return writeUncertain();
    const dispatch = current.value.at(current.value.now);
    if (!dispatch.ok) return writeUncertain();
    const receiptBody = { ...scope, mode: 'live-write' as const, policy: binding.policy, epoch: binding.epoch,
      grant, job, nonce, intent: intentFingerprint, decisionId, effect: v7Digest('live-write-effect', effect),
      ...(session === undefined ? {} : { session }), sequence: saved.value.receiptSequence + 1, previous: saved.value.receiptDigest };
    if (isHa && ha) {
      const deadline = v7EffectDeadline(current.value.deadline.at, intent.body.expiresAt, expiresAt);
      if (dispatch.value >= deadline.at) return writeUncertain();
      const outcome = await ha.write.performWrite(binding, deadline, selector).catch(writeUncertain);
      if (!outcome.ok) return writeUncertain();
      const projected = v7HaWriteReceiptSchema.shape.body.shape.outcome.safeParse(outcome.value);
      if (!projected.success) return writeUncertain();
      if (projected.data.status === 'ok' && v7HaReportAcceptedSchema.safeParse(projected.data).success !==
        (binding.effect.profile === 'ha.rest.report-submit.v1')) return writeUncertain();
      const release = await authorizeWrite(dispatch.value);
      if (!release.ok || release.value.now >= deadline.at) return writeUncertain();
      const signedAt = release.value.now;
      const signed = v7HaWriteReceiptSchema.parse(v7Sign('ha-live-write-receipt', scope.tenant,
        { ...receiptBody, signedAt, outcome: projected.data }, ports.receiptSigner));
      const receipt = receiptSchema.parse(await sealV7Approval('receipt', scope.tenant, signed, ports.receiptSigner, recipient, 2048));
      const completed = await complete(dir, saved.value, entry, receipt, signedAt);
      if (!completed.ok) return completed;
      const publish = await authorizeWrite(signedAt);
      return publish.ok && publish.value.now < deadline.at ? completed : writeUncertain();
    }
    if (isHa || !write) return writeRefused();
    const outcome = await write.compareAndPostFixture(binding.effect, current.value.deadline);
    if (!outcome.ok) return writeUncertain();
    const projected = v7LiveWriteOutcomeSchema.safeParse(outcome.value);
    if (!projected.success) return writeUncertain();
    const signedAt = sample(dispatch.value);
    if (!signedAt.ok || signedAt.value >= replayUntil) return writeUncertain();
    const signed = v7LiveWriteReceiptSchema.parse(v7Sign('live-write-receipt', scope.tenant,
      { ...receiptBody, signedAt: signedAt.value, outcome: projected.data }, ports.receiptSigner));
    const receipt = receiptSchema.parse(await sealV7Approval('receipt', scope.tenant, signed, ports.receiptSigner, recipient));
    return complete(dir, saved.value, entry, receipt, signedAt.value);
  });
  return ok({ genesisCheckpoint, initialize, compact, run, runAuto, runWrite });
};
