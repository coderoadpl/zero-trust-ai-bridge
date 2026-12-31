import { createHash, randomUUID, X509Certificate } from 'node:crypto';
import { constants, lstatSync, type BigIntStats } from 'node:fs';
import { link, lstat, open, unlink, type FileHandle } from 'node:fs/promises';
import { dirname, join } from 'node:path';

import type { z } from 'zod';

import { v7DeviceTimeoutMs, v7DeliveryRejectionSchema, v7EffectDeadline, v7ReceiptRecoveryDeadline, v7ReviewOpenSchema,
  type V7ApprovalJournal, type V7DeliveryRejection, type V7EffectDeadline, type V7ReceiptOutbox } from '#core/contract/v7-approval.ts';
import { v7TrialStaticHeader, type V7StaticHeader } from '#core/contract/v7-record.ts';
import { EXIT_CODE_BY_ERROR_CODE, HTTP_STATUS_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7InboxRule, v7MailAckSchema, v7MailPollSchema, v7MailRecordSchema, v7MailSendSchema, v7MailStatusSchema,
  type V7Inbox, type V7MailRecord, type V7MailSend } from '#core/contract/v7-mailbox.ts';
import { v7ExecutorRelayConfigMaxBytes, v7ExecutorRelayConfigSchema, v7RelayErrorSchema, v7ScheduledArgsSchema } from '#core/contract/v7-relay.ts';
import { classifyV7EffectTime, v7CompiledRead, v7FixtureAddress, v7FixturePeerName, v7FixturePeerSchema, v7HaFixturePeerName,
  type V7FixturePeer, type V7FixturePeerIdentity, type V7ReadOutcome, type V7ReadProfileId } from '#core/contract/v7-scoped-read.ts';
import { v7MaxSeatBytes, v7PollRotationSlots, v7SeatFile, v7SeatFormat, v7SeatKind, v7SeatSchema,
  type V7AgentSeat, type V7IntentExport, type V7SeatBody, type V7SeatIdentity, type V7SeatState } from '#core/contract/v7-seat.ts';
import { parseV7Canonical, parseV7Wire, v7CanonicalBytes, v7ConsoleStatus, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { appError, conflict, internal, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { isV7JournalOccupied, isV7OutboxCapacity } from '#adapters/crypto/v7-approval-journal.ts';
import { matchesV7Coordinates, v7ApprovalAuthority, v7ApprovalChallengeDeadline, v7ApprovalConflict, v7ApprovalEffectDigest, v7ApprovalExpired,
  v7ApprovalInvalid } from '#adapters/crypto/v7-approval.ts';
import { openV7Approval } from '#adapters/crypto/v7-approval-seal.ts';
import { v7Digest, v7PrivateKey, v7PublicKey, v7Sign, v7SignedDigest, v7SigningPurpose, v7Verify } from '#adapters/crypto/v7-credentials.ts';
import { v7Refused, v7RosterPin } from '#adapters/crypto/v7-enrollment.ts';
import { confirmV7PublishedOutput, isV7FileError, isV7IrregularFile, publishV7Bytes, readV7Bytes, replaceV7Bytes, seatDestination, syncV7Directory,
  v7ApprovalStateInvalid, withV7Lock, writeV7ProofFile, type V7HeldDirectory, type V7IssueGate, type V7PublishedOutput, type V7UnheldDirectory } from '#adapters/crypto/v7-local-store.ts';
import { v7ObjectId } from '#adapters/crypto/v7-object-id.ts';
import { openV7StaticObject, verifyV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { sendV7RelayRequest, type V7RelayAnswer } from '#adapters/http/v7-relay-transport.ts';
import { sendV7ScopedRead } from '#adapters/http/v7-scoped-read.ts';

import { sealV7EffectPermit, type V7AuthorizeSocket, type V7EffectPermit } from './effect-permit.ts';
import { handleFor, maxObservationCoverageMs, signingBody, signingKey, validBody, type V7SeatHandle } from './seat-record.ts';

type Refusal = Extract<Result<never, AppError>, { ok: false }>;

export const seatClockConflict = () => err(conflict('Local v7 clock would roll back'));

export const finalizeV7Refusal = async (sample: () => number | undefined,
  commit: (observed?: number) => Promise<Result<V7EffectPermit, AppError>>, failure: () => Refusal,
  highWater?: () => number, onUnconfirmed?: () => void): Promise<Refusal> => {
  const durable = await commit();
  if (!durable.ok) return durable;
  const latest = sample();
  const observed = highWater?.() ?? latest;
  if (observed !== undefined && observed > durable.value.clockFloor) {
    onUnconfirmed?.();
    const stored = await commit(observed);
    return stored.ok ? unstableClock() : stored;
  }
  return latest === undefined ? seatClockConflict() : failure();
};

const staleV7Seat = () => err(conflict('Local v7 seat state changed'));
const sameSeat = (actual: V7SeatHandle, expected: V7SeatHandle) =>
  actual.generation === expected.generation && actual.pin === expected.pin;

const missing = (error: unknown) => isV7FileError(error, 'ENOENT');
const invalidPath = (error: unknown) => isV7FileError(error, 'ELOOP') || isV7FileError(error, 'ENOTDIR');

type SeatRead = { handle: V7SeatHandle; stat: BigIntStats };
type SeatConfirmation = { handle: V7SeatHandle; copy?: true | BigIntStats };
const sameFile = (left: BigIntStats, right: BigIntStats) => left.dev === right.dev && left.ino === right.ino &&
  left.ctimeNs === right.ctimeNs && left.mtimeNs === right.mtimeNs && left.size === right.size;

const confirmSeatName = (file: string, stat: BigIntStats): Result<true, AppError> => {
  try {
    const present = lstatSync(file, { bigint: true });
    if (!present.isFile()) return v7ApprovalStateInvalid();
    return sameFile(present, stat) ? ok(true) : staleV7Seat();
  } catch (failure) {
    if (missing(failure) || invalidPath(failure)) return v7ApprovalStateInvalid();
    throw failure;
  }
};

const readSeat = async (file: string, expected?: SeatConfirmation, synced = false): Promise<Result<SeatRead | undefined, AppError>> => {
  const opened = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    .then(ok, async (error: unknown) => {
      if (missing(error)) return ok(undefined);
      if (invalidPath(error) || (isV7FileError(error, 'ENXIO') && await isV7IrregularFile(file))) return v7ApprovalStateInvalid();
      throw error;
    });
  if (!opened.ok || !opened.value) return opened.ok ? ok(undefined) : opened;
  const descriptor: FileHandle = opened.value;
  const buffer = Buffer.alloc(v7MaxSeatBytes + 1);
  try {
    const stat = await descriptor.stat({ bigint: true });
    if (!stat.isFile() || stat.size > BigInt(v7MaxSeatBytes) || (stat.mode & 0o077n) !== 0n) return v7ApprovalStateInvalid();
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await descriptor.read(buffer, length, buffer.length - length, length);
      if (!bytesRead) break;
      length += bytesRead;
    }
    const parsed = parseV7Canonical(v7SeatSchema, buffer.subarray(0, length), v7MaxSeatBytes);
    if (!parsed.ok) return v7ApprovalStateInvalid();
    const { kind, signature, body } = parsed.value;
    const { genesis, proposal } = body.identity;
    if (!v7Verify({ format: 7, kind, body: signingBody(body), signature }, genesis.body.tenantId,
      v7SigningPurpose(proposal.role), proposal.signing) || !signingKey(body.identity) || !await validBody(body)) return v7ApprovalStateInvalid();
    const actual = handleFor(parsed.value);
    if (expected && !sameSeat(actual, expected.handle)) return staleV7Seat();
    const copy = expected?.copy;
    if (expected && copy) {
      const canonical = v7CanonicalBytes(expected.handle.record);
      try {
        if (!buffer.subarray(0, length).equals(canonical)) return staleV7Seat();
      } finally {
        canonical.fill(0);
      }
      if (copy !== true && !sameFile(stat, copy)) return staleV7Seat();
    }
    if (expected && !synced && (copy === undefined || copy === true)) {
      await descriptor.sync();
      await syncV7Directory(dirname(file));
    }
    const current = await lstat(file, { bigint: true }).catch((error: unknown) => {
      if (missing(error) || invalidPath(error)) return undefined;
      throw error;
    });
    if (!current?.isFile()) return v7ApprovalStateInvalid();
    return sameFile(current, stat) ? ok({ handle: actual, stat }) : staleV7Seat();
  } finally {
    buffer.fill(0);
    await descriptor.close();
  }
};

const inspectV7Seat = async (file: string): Promise<Result<V7SeatHandle | undefined, AppError>> => {
  const read = await readSeat(file);
  return read.ok ? ok(read.value?.handle) : read;
};

export const loadV7Seat = async (file: string): Promise<Result<V7SeatHandle, AppError>> => {
  const seat = await inspectV7Seat(file);
  if (!seat.ok) return seat;
  return seat.value ? ok(seat.value) : v7ApprovalStateInvalid();
};

export const checkV7Seat = async (directory: string, expected: V7SeatHandle): Promise<Result<true, AppError>> => {
  const file = join(directory, v7SeatFile);
  const current = await readSeat(file, { handle: expected }, true);
  if (!current.ok) return current;
  return current.value ? confirmSeatName(file, current.value.stat) : v7ApprovalStateInvalid();
};

const confirmV7Seat = async (file: string, expected: V7SeatHandle): Promise<Result<true, AppError>> => {
  const current = await readSeat(file, { handle: expected });
  if (!current.ok) return current;
  return current.value ? confirmSeatName(file, current.value.stat) : v7ApprovalStateInvalid();
};

const isSettled = ({ record }: V7SeatHandle) => record.body.state.phase === 'executor' || record.body.state.phase === 'agent';

export const verifyV7Archive = async (archive: string, ownerPin: string) => {
  const loaded = await loadV7Seat(archive);
  if (!loaded.ok) return loaded;
  return loaded.value.pin === ownerPin && isSettled(loaded.value) ? loaded : v7ApprovalStateInvalid();
};

const publishSnapshot = async (source: string, destination: string, original: V7SeatHandle) => {
  const staged = join(dirname(destination), `.pending-${randomUUID()}`);
  const descriptor = await open(staged, 'wx', 0o600);
  let linked: boolean;
  try {
    const bytes = v7CanonicalBytes(original.record);
    try {
      await descriptor.writeFile(bytes);
      await descriptor.sync();
    } finally {
      bytes.fill(0);
      await descriptor.close();
    }
    const confirmed = await confirmV7Seat(source, original);
    if (!confirmed.ok) return confirmed;
    linked = await link(staged, destination).then(() => true, (error: unknown) => {
      if (!isV7FileError(error, 'EEXIST')) throw error;
      return false;
    });
  } finally {
    await unlink(staged);
  }
  const copied = await readSeat(destination, { handle: original, copy: true });
  if (copied.ok && copied.value) return ok(copied.value.stat);
  if (!linked) return err(conflict('Local v7 output already exists'));
  return copied.ok ? v7ApprovalStateInvalid() : copied;
};

type SnapshotCommand = ['checkpoint', string] | ['backup', string, string, string] | ['verify-backup', string, string];

export const runV7SnapshotCommand = async (args: SnapshotCommand, terminal?: V7Terminal) => {
  if (terminal && terminalConcluded(terminal)) return concludedTerminal();
  const [command, directory] = args;
  if (command === 'verify-backup') {
    const verified = await verifyV7Archive(directory, args[2]);
    const result = verified.ok ? v7ConsoleStatus('backup=verified') : verified;
    return terminal ? concludeTerminal(writeTerminalLine, terminal, result) : result;
  }
  return withV7Lock(directory, async (locked) => {
    const source = join(locked, v7SeatFile);
    const loaded = await loadV7Seat(source);
    if (!loaded.ok) return loaded;
    const original = loaded.value;
    const status = async () => {
      if (command === 'checkpoint') {
        if (!isSettled(original)) return v7Refused();
        const confirmed = await confirmV7Seat(source, original);
        return confirmed.ok ? v7ConsoleStatus(`checkpoint=${original.pin}`) : confirmed;
      }
      if (!isSettled(original) || original.pin !== args[3]) return v7ApprovalStateInvalid();
      const destination = await seatDestination(locked, args[2], 'archive');
      if (!destination.ok) return destination;
      const published = await publishSnapshot(source, destination.value, original);
      if (!published.ok) return published;
      const unchanged = await confirmV7Seat(source, original);
      if (!unchanged.ok) return unchanged;
      const verified = await readSeat(destination.value, { handle: original, copy: published.value });
      if (!verified.ok) return verified;
      return verified.value?.handle.pin === args[3] && isSettled(verified.value.handle)
        ? v7ConsoleStatus('backup=verified') : v7ApprovalStateInvalid();
    };
    const result = await status();
    return terminal ? concludeTerminal(async (line, stream) => {
      if (line === undefined) return err(internal());
      const unchanged = await confirmV7Seat(source, original);
      return unchanged.ok ? writeTerminalLine(line, stream) : unchanged;
    }, terminal, result) : result;
  }, true);
};

const assertAbsent = async (directory: string): Promise<Result<true, AppError>> => {
  const current = await inspectV7Seat(join(directory, v7SeatFile));
  if (!current.ok) return current;
  return current.value === undefined ? ok(true) : staleV7Seat();
};

type Admit = () => Result<true, AppError>;

const persist = async (directory: string, body: V7SeatBody, compare: () => Promise<Result<true, AppError>>, admit?: Admit) => {
  if (!Number.isSafeInteger(body.generation) || !Number.isSafeInteger(body.clockFloor) || body.generation < 1 || body.clockFloor < 1) return v7ApprovalStateInvalid();
  const signer = signingKey(body.identity);
  if (!signer || !v7SeatSchema.shape.body.safeParse(body).success || !await validBody(body)) return v7ApprovalStateInvalid();
  const payload = v7CanonicalBytes({ kind: v7SeatKind, format: v7SeatFormat, body, signature: 'A'.repeat(86) });
  const bounded = payload.byteLength <= v7MaxSeatBytes;
  payload.fill(0);
  if (!bounded) return v7ApprovalStateInvalid();
  const { signature } = v7Sign(v7SeatKind, body.identity.genesis.body.tenantId, signingBody(body), signer);
  const record: V7SeatHandle['record'] = { kind: v7SeatKind, format: v7SeatFormat, body, signature };
  const bytes = v7CanonicalBytes(record);
  try {
    const result = await replaceV7Bytes(directory, v7SeatFile, bytes, compare, admit);
    return result.ok ? ok(handleFor(record)) : result;
  } finally {
    bytes.fill(0);
  }
};

const same = (left: unknown, right: unknown) => v7Digest('executor-seat-transition', left) === v7Digest('executor-seat-transition', right);

const maySettle = (prior: V7AgentSeat, next: V7AgentSeat, candidate: V7IntentExport, actual: number) => {
  const cutoff = v7ReceiptRecoveryDeadline(candidate.intent.expiresAt);
  if (actual >= cutoff && same(next, { ...prior, active: null })) return true;
  const { lastSigned, received } = next;
  if (actual >= cutoff || next.active || !lastSigned || lastSigned.intentId !== candidate.mail.id ||
    !matchesV7Coordinates(lastSigned, candidate.intent.authority) || lastSigned.job !== candidate.intent.job ||
    lastSigned.intentDigest !== candidate.intent.digest || lastSigned.signedAt < candidate.intent.issuedAt ||
    lastSigned.signedAt >= candidate.intent.expiresAt || (prior.lastSigned && lastSigned.signedAt < prior.lastSigned.signedAt)) return false;
  const retained = prior.received.filter(({ deadline }) => deadline > actual);
  return received.length === retained.length + 1 && same(received.slice(0, -1), retained) &&
    received.at(-1)?.deadline === v7ReceiptRecoveryDeadline(cutoff);
};

const canChange = (base: V7SeatHandle, next: V7SeatState, actual: number) => {
  const prior = base.record.body.state;
  if (prior.phase === 'proposed') return next.phase !== 'agent-export' && (next.phase === 'proposed' || next.grant.body.header.epoch === 1);
  if (next.phase === 'proposed') return false;
  if (next.phase === 'agent-export') {
    if (prior.phase === 'executor') return false;
    if (prior.phase === 'agent-export') return same(prior, next);
    return next.base.pin === base.pin && next.base.generation === base.generation && next.base.clockFloor === base.record.body.clockFloor &&
      next.target.preparedAt <= actual;
  }
  const before = prior.phase === 'agent-export' ? prior.before : prior;
  if (before.phase !== next.phase || v7RosterPin(before.roster) !== v7RosterPin(next.roster)) return false;
  const renewed = next.grant.body.header.epoch > before.grant.body.header.epoch;
  if (!renewed && v7SignedDigest(before.grant) !== v7SignedDigest(next.grant)) return false;
  if (before.phase === 'executor' && next.phase === 'executor') {
    if (before.staticObjectId && before.staticObjectId !== next.staticObjectId) return false;
    const decision = before.journal?.decision;
    if (renewed || !decision || (decision.phase === 'denied' && (before.journal?.expiresAt ?? actual) <= actual)) return true;
    const replacement = next.journal?.decision;
    return replacement?.id === decision.id && replacement.recordDigest === decision.recordDigest &&
      (same(decision, replacement) || (decision.phase === 'reserved' && replacement.phase === 'finished'));
  }
  if (before.phase !== 'agent' || next.phase !== 'agent') return false;
  const candidate = prior.phase === 'agent-export' ? prior.target.export : before.active;
  if (renewed) return same(next, { ...before, roster: next.roster, grant: next.grant,
    active: candidate && actual < v7ReceiptRecoveryDeadline(candidate.intent.expiresAt) ? candidate : null });
  if (same(before, next)) return true;
  if (!candidate) return false;
  if (prior.phase === 'agent-export' && same(next, { ...before, active: candidate,
    received: before.received.filter(({ deadline }) => deadline > prior.target.preparedAt) })) return actual < v7ReceiptRecoveryDeadline(candidate.intent.expiresAt);
  return maySettle(before, next, candidate, actual);
};

export const updateV7SeatRecord = (directory: string, base: V7SeatHandle, clockFloor: number, state: V7SeatState, admit?: Admit, actual = clockFloor) => {
  if (clockFloor < base.record.body.clockFloor || !safeTime(actual) || actual > clockFloor || !canChange(base, state, actual)) return Promise.resolve(v7ApprovalStateInvalid());
  return persist(directory, { identity: base.record.body.identity, generation: base.generation + 1, clockFloor, state },
    () => checkV7Seat(directory, base), admit);
};

const safeTime = (time: number) => Number.isSafeInteger(time) && time > 0;

export type V7EffectObservation = (observed?: number, coverThrough?: number) => Promise<Result<V7EffectPermit, AppError>>;
export type V7EffectGate = <T>(issue: (permit: V7EffectPermit, actual: number) => T, output?: V7PublishedOutput) => Promise<Result<T, AppError>>;
type Failure = { ok: false; error: AppError };
const observationAttempts = 6;
const readCommandTime = (read = () => performance.now()) => read();
const commandInterrupted = () => err(appError('interrupted', 'V7 command budget exhausted'));
const startCommand = (deadline: number, cap: number = v7DeviceTimeoutMs, parent?: { active: () => boolean; signal: AbortSignal }) => {
  const cancel = new AbortController();
  const signal = parent ? AbortSignal.any([cancel.signal, parent.signal]) : cancel.signal;
  let previous = readCommandTime();
  let published = false;
  const at = Math.min(deadline, previous + cap);
  const active = () => {
    if (parent?.active() === false) return false;
    const now = readCommandTime();
    if (!Number.isFinite(now) || previous < 0 || !Number.isFinite(previous) || now < previous || !Number.isFinite(deadline) || now >= at) cancel.abort();
    previous = now;
    return !signal.aborted;
  };
  const admits = (worstCase: number) => active() && previous + worstCase < at;
  const timeout = active() ? setTimeout(() => { cancel.abort(); }, Math.ceil(at - previous)) : undefined;
  return { active, admits, deadline: at, signal, close: () => { clearTimeout(timeout); },
    publish: () => { published = true; }, published: () => published };
};
type CommandControl = ReturnType<typeof startCommand>;
type EffectControl = Pick<CommandControl, 'active'>;
const coverage = (attempt: number, observed: number, progress: number, deadline: number) => {
  if (attempt < 3 || observed >= deadline) return observed;
  const allowance = attempt + 1 >= observationAttempts ? maxObservationCoverageMs : Math.ceil(progress * (attempt === 3 ? 1.25 : 2));
  return observed + Math.min(maxObservationCoverageMs, allowance, deadline - 1 - observed);
};
const unstableClock = () => v7ApprovalConflict('Could not confirm a current v7 clock observation');

const permitIdentities = new WeakMap<V7EffectPermit, { file: string; stat: BigIntStats }>();
const confirmPermitSeat = (permit: V7EffectPermit) => {
  const seat = permitIdentities.get(permit);
  return seat ? confirmSeatName(seat.file, seat.stat) : seatClockConflict();
};

type EffectDecision<T> = { kind: 'issued'; permit: V7EffectPermit; issued: T } |
  { kind: 'expired'; permit: V7EffectPermit; actual: number } |
  { kind: 'rollback' | 'unstable'; permit: V7EffectPermit } | { kind: 'canceled' };

export const issueV7Effect = async <T>(sample: () => number | undefined, commit: V7EffectObservation, limit: V7EffectDeadline,
  issue: (permit: V7EffectPermit, actual: number) => T, signal?: AbortSignal, output?: V7PublishedOutput, control?: EffectControl): Promise<Result<EffectDecision<T>, AppError>> => {
  if (signal?.aborted) return ok({ kind: 'canceled' });
  const { at: deadline } = limit;
  let observed = sample();
  let observedProgress = 0;
  for (let attempt = 0; attempt < observationAttempts; attempt++) {
    if (signal?.aborted) return ok({ kind: 'canceled' });
    const valid = observed !== undefined && safeTime(observed) ? observed : undefined;
    const coverThrough = valid === undefined ? undefined : coverage(attempt, valid, observedProgress, deadline);
    const durable = await commit(valid, coverThrough);
    if (!durable.ok) return durable;
    if (signal?.aborted) return ok({ kind: 'canceled' });
    if (control?.active() === false) return commandInterrupted();
    const permit = durable.value;
    if (valid === undefined) return ok({ kind: 'rollback', permit });
    const present = output && confirmV7PublishedOutput(output);
    const checked = confirmPermitSeat(permit);
    if (!checked.ok) return checked;
    const latest = sample();
    if (signal?.aborted) return ok({ kind: 'canceled' });
    const status = classifyV7EffectTime(latest, limit, permit.clockFloor, valid);
    if (status === 'covered' && latest !== undefined) {
      if (present && !present.ok) return present;
      if (control?.active() === false) return commandInterrupted();
      return ok({ kind: 'issued', permit, issued: issue(permit, latest) });
    }
    if (status === 'rollback') return ok({ kind: status, permit });
    if (status === 'expired' && latest !== undefined && latest <= permit.clockFloor) return ok({ kind: status, permit, actual: latest });
    if (latest !== undefined) observedProgress = Math.max(observedProgress, latest - valid);
    observed = latest;
  }
  if (signal?.aborted) return ok({ kind: 'canceled' });
  const durable = await commit(observed);
  if (!durable.ok) return durable;
  if (signal?.aborted) return ok({ kind: 'canceled' });
  if (control?.active() === false) return commandInterrupted();
  const permit = durable.value;
  const checked = confirmPermitSeat(permit);
  if (!checked.ok) return checked;
  const latest = sample();
  if (signal?.aborted) return ok({ kind: 'canceled' });
  const status = classifyV7EffectTime(latest, limit, permit.clockFloor, observed);
  if (latest !== undefined && status !== 'rollback' && latest > permit.clockFloor) {
    const refused = await commit(latest);
    return refused.ok ? ok({ kind: 'unstable', permit: refused.value }) : refused;
  }
  if (status === 'expired' && latest !== undefined) return ok({ kind: status, permit, actual: latest });
  return ok({ kind: status === 'rollback' ? status : 'unstable', permit });
};

export const checkV7EffectTime = (now: number | undefined, deadline: V7EffectDeadline) => {
  const status = classifyV7EffectTime(now, deadline);
  if (status === 'expired') return v7ApprovalExpired();
  return status === 'covered' && now !== undefined ? ok(now) : seatClockConflict();
};

export const v7EffectGate = (sample: () => number | undefined, commit: V7EffectObservation, deadline: V7EffectDeadline,
  refuse: { expire?: (actual: number) => Failure; rollback?: () => Failure } = {}, control?: EffectControl): V7EffectGate => async (issue, output) => {
  const decision = await issueV7Effect(sample, commit, deadline, issue, undefined, output, control);
  if (!decision.ok) return decision;
  const { value } = decision;
  switch (value.kind) {
    case 'issued': return ok(value.issued);
    case 'expired': return refuse.expire ? refuse.expire(value.actual) : v7ApprovalExpired();
    case 'rollback': return refuse.rollback ? refuse.rollback() : seatClockConflict();
    case 'unstable':
    case 'canceled': return unstableClock();
  }
};

const rejectedDelivery = Symbol('v7 authorized delivery rejection');
const rejectedDigest = (delivery: V7MailRecord) => v7Digest('rejected-delivery', delivery);
const rejections = new WeakMap<AppError, V7PolledDelivery | null>();
export const v7RejectDelivery = (permit: V7EffectPermit, delivery: V7MailRecord | V7PolledDelivery, failure: Failure) => {
  const [polled, record] = polledDelivery in delivery ? [delivery, delivery.record] : [null, delivery];
  const refusal = { ...failure.error, details: 'rejected', [rejectedDelivery]: v7DeliveryRejectionSchema.parse({
    format: 7, delivery: rejectedDigest(record), generation: permit.generation, pin: permit.pin }) };
  rejections.set(refusal, polled);
  return err(refusal);
};
export const isV7RejectedDelivery = (error: AppError) => rejectedDelivery in error;
const finishCommandResult = <T>(result: Result<T, AppError>, control?: CommandControl) => {
  const terminal = result.ok || isV7RejectedDelivery(result.error);
  return terminal && control?.active() === false && !control.published() ? commandInterrupted() : result;
};
export const v7DeliveryRejection = (error: AppError) =>
  rejectedDelivery in error ? v7DeliveryRejectionSchema.safeParse(error[rejectedDelivery]).data : undefined;
export const matchesV7DeliveryRejection = (rejection: V7DeliveryRejection, delivery: V7MailRecord, seat: V7SeatHandle) =>
  rejection.generation === seat.generation && rejection.pin === seat.pin && rejection.delivery === rejectedDigest(delivery);

const terminalBrand = Symbol('v7 terminal');
class TerminalHandle {
  readonly [terminalBrand] = true;

  constructor() {
    Object.setPrototypeOf(this, null);
    Object.freeze(this);
  }
}

export type V7Terminal = TerminalHandle;
const terminalExits = new WeakMap<V7Terminal, number>();
const terminalConcluded = (terminal: V7Terminal) => terminalExits.has(terminal);
const concludeExit = (terminal: V7Terminal, exit: number) => {
  if (!terminalConcluded(terminal)) terminalExits.set(terminal, exit);
};
type TerminalStream = 'stdout' | 'stderr';
type TerminalEmit = (line: string | undefined, stream: TerminalStream, result?: object) => Promise<Result<string, AppError>>;
const terminalRecovery = (error: AppError) => error.details === 're-enroll' ? `${error.message}\n` : '';
const plainTerminal = (error: AppError) => `executor: ${error.code}\n${terminalRecovery(error)}`;
const terminalDisposition = (error: AppError) => isV7RejectedDelivery(error) ? 'rejected' : isV7OutboxCapacity(error) ? 'outbox-capacity'
  : isV7JournalOccupied(error) ? 'journal-occupied' : error.details === 'delivery-deferred' ? 'deferred' : undefined;
const terminalFailure = (error: AppError) => {
  const rejection = v7DeliveryRejection(error);
  const evidence = rejection ? `rejection=${new TextDecoder().decode(v7CanonicalBytes(rejection))}\n` : '';
  const disposition = terminalDisposition(error);
  return `${plainTerminal(error)}${evidence}${disposition ? `delivery=${disposition}\n` : ''}`;
};
const writeTerminal = (line: string, stream: TerminalStream) => stream === 'stdout' ? process.stdout.write(line) : process.stderr.write(line);
const writeTerminalLine: TerminalEmit = (line, stream) => {
  if (line === undefined) return Promise.resolve(err(internal()));
  writeTerminal(line, stream);
  return Promise.resolve(ok(line));
};
const concludeFailure = (terminal: V7Terminal, error: AppError, line = plainTerminal(error)) => {
  if (terminalConcluded(terminal)) return;
  writeTerminal(line, 'stderr');
  concludeExit(terminal, EXIT_CODE_BY_ERROR_CODE[error.code]);
};
const concludeTerminal = async <T>(emit: TerminalEmit, terminal: V7Terminal, result: Result<T, AppError>) => {
  if (terminalConcluded(terminal)) return result;
  if (result.ok) {
    const { value } = result;
    const emitted = await emit(typeof value === 'string' ? `${value}\n` : undefined, 'stdout', result);
    if (emitted.ok) concludeExit(terminal, 0);
    else concludeFailure(terminal, emitted.error);
    return result;
  }
  const { error } = result;
  const line = terminalFailure(error);
  const emitted = line === plainTerminal(error) ? undefined : await emit(line, 'stderr');
  if (emitted?.ok) concludeExit(terminal, EXIT_CODE_BY_ERROR_CODE[error.code]);
  else concludeFailure(terminal, emitted ? emitted.error : error);
  return result;
};
const concludedTerminal = () => err(internal());

const sessionClock = (clock?: () => number) => clock ?? Date.now;

export const runV7TerminalCommand = async (run: (clock: () => number, terminal: V7Terminal) => Promise<Result<unknown, AppError>>) => {
  const terminal = new TerminalHandle();
  try {
    const result = await run(sessionClock(), terminal);
    if (result.ok) concludeFailure(terminal, internal());
    else concludeFailure(terminal, result.error);
  } catch {
    concludeFailure(terminal, internal());
  }
  return terminalExits.get(terminal) ?? EXIT_CODE_BY_ERROR_CODE.internal;
};

const onIssue = (gate: V7EffectGate): V7IssueGate => (issue, precondition) => gate(() => issue(), precondition);

export const publishV7SeatBytes = async (file: string, bytes: Uint8Array, gate: V7EffectGate, equivalent?: (candidate: Uint8Array) => boolean) => {
  const published = await publishV7Bytes(file, bytes, onIssue(gate), equivalent);
  if (!published.ok) return published;
  return typeof published.value === 'boolean' ? v7ApprovalConflict('Local v7 output was not confirmed') : ok(published.value);
};

export const writeV7SeatProof = (gate: V7EffectGate, directory: string, proof: unknown) =>
  writeV7ProofFile(directory, proof, onIssue(gate));
const seatStatuses = new WeakSet<object>();
const registerStatus = (status: string) => {
  const line = v7ConsoleStatus(status);
  seatStatuses.add(line);
  return line;
};
export const v7SeatStatus = (_permit: V7EffectPermit, status: string) => registerStatus(status);
export const confirmV7SeatStatus = async (gate: V7EffectGate, format: (permit: V7EffectPermit) => string, output?: V7PublishedOutput) => {
  const confirmed = await gate((permit) => v7SeatStatus(permit, format(permit)), output);
  return confirmed.ok ? confirmed.value : confirmed;
};

export const sampleV7SeatClock = (clock: () => number) => {
  const now = clock();
  return safeTime(now) ? now : undefined;
};

type GateRefusal = Parameters<typeof v7EffectGate>[3];
type StatusBound = Readonly<{ deadline: V7EffectDeadline; refuse?: GateRefusal | undefined }>;

const seatSession = <D extends string>(directory: D, initial: V7SeatHandle, clock: () => number, observed: number, control?: CommandControl) => {
  let command = control;
  const lifetime = new AbortController();
  const sessionSignal = control ? AbortSignal.any([control.signal, lifetime.signal]) : lifetime.signal;
  const live = { active: () => !lifetime.signal.aborted && command?.active() !== false };
  const sessionParent = { active: () => !lifetime.signal.aborted && control?.active() !== false, signal: sessionSignal };
  let current = structuredClone(initial);
  let floor = observed;
  let invalid = false;
  let sampled = false;
  let finalized = false;
  let persistenceFailed = false;
  let mark = Object.freeze({});
  const sample = () => {
    const now = sampleV7SeatClock(clock);
    finalized = false;
    if (now === undefined || now < floor) invalid = true;
    else {
      sampled = true;
      floor = now;
    }
    return invalid ? undefined : now;
  };
  const durable = async <T>(work: () => Promise<Result<T, AppError>>, admitted = () => true) => {
    try {
      const result = await work();
      if (!result.ok && admitted()) persistenceFailed = true;
      return result;
    } catch (failure) {
      persistenceFailed = true;
      throw failure;
    }
  };
  const saveAtFloor = async (state: V7SeatState, signedFloor: number, floorOnly: boolean, admit?: Admit) => {
    if (lifetime.signal.aborted || (!floorOnly && command?.active() === false)) return commandInterrupted();
    let declined = false;
    const confirm: Admit = () => {
      if (lifetime.signal.aborted) {
        declined = true;
        return commandInterrupted();
      }
      if (floorOnly) return ok(true);
      const checked = admit?.() ?? ok(true);
      const decision = checked.ok && command?.active() === false ? commandInterrupted() : checked;
      declined = !decision.ok;
      return decision;
    };
    const next = await durable(() => updateV7SeatRecord(directory, current, Math.max(current.record.body.clockFloor, floor, signedFloor),
      structuredClone(state), confirm, floor), () => !declined);
    if (!next.ok) return next;
    current = next.value;
    if (!floorOnly) mark = Object.freeze({});
    return ok(structuredClone(current));
  };
  const clockError = seatClockConflict;
  const checkObservation = async (synced = false) => {
    const file = join(directory, v7SeatFile);
    const checked = await readSeat(file, { handle: current }, synced);
    if (!checked.ok) return checked;
    if (!checked.value) return v7ApprovalStateInvalid();
    const { handle, stat } = checked.value;
    const confirmed = confirmSeatName(file, stat);
    if (!confirmed.ok) return confirmed;
    const permit = sealV7EffectPermit({ pin: handle.pin, generation: handle.generation, clockFloor: handle.record.body.clockFloor });
    permitIdentities.set(permit, { file, stat });
    return ok(permit);
  };
  const preserveObservation = () => current.record.body.clockFloor < floor
    ? saveAtFloor(current.record.body.state, floor, true) : Promise.resolve(ok(current));
  const commitObservation: V7EffectObservation = async (observed, coverThrough) => {
    if (lifetime.signal.aborted) return commandInterrupted();
    if (coverThrough !== undefined && (observed === undefined || !safeTime(coverThrough) ||
      coverThrough < observed || coverThrough - observed > maxObservationCoverageMs)) return v7Refused();
    if (observed !== undefined) {
      if (!safeTime(observed)) return v7Refused();
      floor = Math.max(floor, observed);
    }
    if (command?.active() === false) {
      if (persistenceFailed) return commandInterrupted();
      const stored = await preserveObservation();
      return stored.ok ? commandInterrupted() : stored;
    }
    const previous = current.record.body;
    const signedFloor = Math.max(previous.clockFloor, floor, coverThrough ?? floor);
    if (signedFloor > previous.clockFloor) {
      const stored = await saveAtFloor(previous.state, signedFloor, true);
      return stored.ok ? durable(() => checkObservation(true)) : stored;
    }
    return durable(checkObservation);
  };
  const refuseClock = async (failure: () => Failure = clockError) => {
    if (!sampled || persistenceFailed || finalized || lifetime.signal.aborted) return failure();
    if (command?.active() === false) {
      const stored = await preserveObservation();
      return stored.ok ? failure() : stored;
    }
    const result = await finalizeV7Refusal(sample, commitObservation, failure, () => floor, () => { invalid = true; });
    finalized = true;
    return result;
  };
  const saveBefore = async (build: (actual: number, base: V7SeatHandle) => Result<V7SeatState, AppError>, limit: V7EffectDeadline,
    output?: V7PublishedOutput) => {
    const { at: deadline } = limit;
    let progress = 0;
    for (let attempt = 0; attempt < observationAttempts; attempt++) {
      const observed = floor;
      const status = classifyV7EffectTime(invalid ? undefined : observed, limit);
      if (status === 'rollback') return refuseClock();
      if (status === 'expired') return refuseClock(v7ApprovalExpired);
      const durable = await commitObservation(observed, coverage(attempt, observed, progress, deadline));
      if (!durable.ok) return durable;
      const base = current;
      const { clockFloor } = durable.value;
      const planned = build(observed, structuredClone(base));
      if (!planned.ok) return refuseClock(() => planned);
      const state = structuredClone(planned.value);
      const admission: { status?: 'rollback' | 'expired' | 'retry' | 'refused' } = {};
      const saved = await saveAtFloor(state, clockFloor, false, () => {
        const present = output && confirmV7PublishedOutput(output);
        if (present && !present.ok) {
          admission.status = 'refused';
          return present;
        }
        const latest = sample();
        const status = classifyV7EffectTime(latest, limit, clockFloor);
        if (latest === undefined || status === 'rollback') {
          admission.status = 'rollback';
          return clockError();
        }
        if (status === 'expired') {
          admission.status = 'expired';
          return v7ApprovalExpired();
        }
        if (status === 'uncovered') {
          admission.status = 'retry';
          return unstableClock();
        }
        const fresh = build(latest, structuredClone(base));
        if (!fresh.ok) {
          admission.status = 'refused';
          return fresh;
        }
        if (!same(fresh.value, state) || !canChange(base, fresh.value, latest)) {
          admission.status = 'retry';
          return unstableClock();
        }
        return ok(true);
      });
      if (saved.ok) return saved;
      if (admission.status === undefined) return saved;
      if (admission.status !== 'retry') return refuseClock(() => saved);
      progress = Math.max(progress, floor - observed);
    }
    return refuseClock(unstableClock);
  };
  const statusBounds = new WeakMap<object, StatusBound>();
  const bindStatus = <T>(issued: T, bound: StatusBound) => {
    const status = typeof issued === 'object' && issued !== null && seatStatuses.has(issued) ? issued : undefined;
    const known = status === undefined ? undefined : statusBounds.get(status);
    if (status !== undefined && (!known || bound.deadline.at < known.deadline.at)) statusBounds.set(status, bound);
    return issued;
  };
  const gate = (deadline: V7EffectDeadline, refuse?: GateRefusal): V7EffectGate => async (issue, output) => {
    const bound = { deadline, refuse };
    const result = await v7EffectGate(sample, commitObservation, deadline, { rollback: clockError, ...refuse }, live)(
      (permit, actual) => bindStatus(issue(permit, actual), bound), output);
    if (!result.ok) finalized = true;
    return result;
  };
  const resultGate = (deadline: V7EffectDeadline, refuse?: GateRefusal): V7EffectGate => async (issue, output) => {
    const result = await gate(deadline, refuse)(issue, output);
    finalized = true;
    return result;
  };
  const confirmExpiry = async (deadline: V7EffectDeadline, refusal: Failure) => {
    let first = true;
    const confirm = v7EffectGate(() => {
      if (!first) return sample();
      first = false;
      return sampled && !invalid ? floor : undefined;
    }, commitObservation, deadline, { expire: () => refusal }, live);
    const confirmed = await confirm(clockError);
    finalized = true;
    return confirmed.ok ? confirmed.value : confirmed;
  };
  const preserveObservationOnThrow = async () => {
    if (sampled && !persistenceFailed && !lifetime.signal.aborted) await preserveObservation();
  };
  const save = (state: V7SeatState) => {
    const plan = structuredClone(state);
    return saveBefore(() => ok(plan), v7EffectDeadline());
  };
  const issueEffect = <T>(deadline: V7EffectDeadline, issue: (permit: V7EffectPermit, actual: number) => T, signal?: AbortSignal) =>
    issueV7Effect(sample, commitObservation, deadline, issue, signal, undefined, live);
  const issueScoped = (deadline: V7EffectDeadline, signal: AbortSignal, issue: Parameters<V7AuthorizeSocket>[1]) => issueEffect(deadline, issue, signal);
  const startDeviceCommand = () => {
    if (command !== control) throw new Error('V7 device command already active');
    const device = startCommand(control?.deadline ?? Number.MAX_SAFE_INTEGER, v7DeviceTimeoutMs, sessionParent);
    command = device;
    return {
      finish: async <T>(result: Result<T, AppError>) => {
        if (device.active()) return result;
        if (!persistenceFailed && !lifetime.signal.aborted) {
          const stored = await preserveObservation();
          if (!stored.ok) return stored;
        }
        return finishCommandResult(result, device);
      },
      close: () => {
        device.close();
        command = control;
      },
    };
  };
  const emitUnobserved = async (line: string, stream: TerminalStream, result?: object) => {
    finalized = true;
    if (!live.active()) return commandInterrupted();
    const unchanged = await confirmV7Seat(join(directory, v7SeatFile), current);
    if (!unchanged.ok) return unchanged;
    if (!live.active()) return commandInterrupted();
    if (result !== undefined && !seatStatuses.has(result)) return err(internal());
    command?.publish();
    writeTerminal(line, stream);
    return ok(line);
  };
  const publishTerminal: TerminalEmit = async (line, stream, result) => {
    if (line === undefined) return refuseClock(() => err(internal()));
    // why: a session that never read the clock made no time-bound decision, and D209 keeps read-only inspection off the lease clock
    if (!sampled && !invalid) return emitUnobserved(line, stream, result);
    // why: D213 publishes a result only while the bound of the gate that confirmed it still holds
    const bound = result === undefined ? { deadline: v7EffectDeadline() } : statusBounds.get(result);
    if (!bound) return refuseClock(() => err(internal()));
    // why: the gate flushes its own clock sample, which re-signs the seat, so a printed checkpoint must name the seat confirmed at publication
    const issued = `checkpoint=${current.pin}`;
    const emitted = await resultGate(bound.deadline, bound.refuse)((permit) => {
      const published = line.replaceAll(issued, `checkpoint=${permit.pin}`);
      command?.publish();
      writeTerminal(published, stream);
      return published;
    });
    return emitted;
  };
  const emitTerminal = (line: string, stream: TerminalStream = 'stdout') => publishTerminal(line, stream);
  const session = { directory, sample, save, saveBefore, commitObservation, gate, resultGate, confirmExpiry, refuseClock,
    preserveObservationOnThrow, issueEffect, issueScoped, emitTerminal, startDeviceCommand,
    admits: (worstCase: number) => !lifetime.signal.aborted && (command ? command.admits(worstCase) : true),
    stateMark: () => mark, get commandSignal() { return command === control ? sessionSignal : command?.signal; }, current: () => structuredClone(current) };
  sessionLifetimes.set(session, lifetime);
  sessionTerminals.set(session, publishTerminal);
  return session;
};

const sessionLifetimes = new WeakMap<object, AbortController>();
const sessionTerminals = new WeakMap<object, TerminalEmit>();
const concludeSession = <T>(session: object, terminal: V7Terminal | undefined, result: Result<T, AppError>) => {
  const emit = sessionTerminals.get(session);
  return terminal && emit ? concludeTerminal(emit, terminal, result) : result;
};
export const v7SeatInspection = (_seat: V7SeatSession, status: string) => registerStatus(status);
const holdSession = async <S extends object, T>(session: S, task: (seat: S) => Promise<T>) => {
  try {
    return await task(session);
  } finally {
    sessionLifetimes.get(session)?.abort();
  }
};

export const createV7SeatSession = <D extends string>(directory: D, initial: V7SeatHandle, clock: () => number) =>
  seatSession(directory, initial, clock, initial.record.body.clockFloor);

export const checkV7SeatWindow = async (seat: V7SeatSession, window: { issuedAt: number; deadline: V7EffectDeadline }, expire: () => Failure = v7ApprovalExpired) => {
  const actual = seat.sample();
  const status = classifyV7EffectTime(actual, window.deadline);
  if (actual === undefined || status === 'rollback') return seat.refuseClock();
  if (status === 'expired') return seat.confirmExpiry(window.deadline, expire());
  return actual >= window.issuedAt ? ok(actual) : seat.refuseClock(() => v7ApprovalConflict('Local v7 enrollment is not yet current'));
};

export const checkV7ProposalWindow = (window: { issuedAt: number; expiresAt: number }, clock: () => number) => {
  const checked = checkV7EffectTime(sampleV7SeatClock(clock), v7EffectDeadline(window.expiresAt));
  if (!checked.ok) return checked;
  return checked.value >= window.issuedAt ? checked : v7ApprovalConflict('Local v7 enrollment is not yet current');
};

const installV7Seat = async <D extends string, T>(directory: D, body: V7SeatBody, clock: () => number, deadline: number, anchorExpired: boolean,
  task: (seat: ReturnType<typeof seatSession<D>>) => Promise<Result<T, AppError>>, terminal?: V7Terminal): Promise<Result<T, AppError>> => {
  if (terminal && terminalConcluded(terminal)) return concludedTerminal();
  let actual = body.clockFloor;
  let progress = 0;
  for (let attempt = 0; attempt < observationAttempts; attempt++) {
    const observed = actual;
    const clockFloor = coverage(attempt, observed, progress, anchorExpired && observed >= deadline ? Number.MAX_SAFE_INTEGER : deadline);
    const admission: { uncovered?: true } = {};
    const installed = await persist(directory, { ...body, clockFloor }, () => assertAbsent(directory), () => {
      const latest = sampleV7SeatClock(clock);
      if (latest === undefined || latest < observed) return seatClockConflict();
      actual = latest;
      if (!anchorExpired) {
        const checked = checkV7EffectTime(actual, v7EffectDeadline(deadline));
        if (!checked.ok) return checked;
      }
      if (actual > clockFloor) {
        admission.uncovered = true;
        return unstableClock();
      }
      return ok(true);
    });
    if (installed.ok) {
      return holdSession(seatSession(directory, installed.value, clock, actual), async (held) => {
        const result = await task(held);
        return concludeSession(held, terminal, result);
      });
    }
    if (!admission.uncovered) return installed;
    progress = Math.max(progress, actual - observed);
  }
  return unstableClock();
};

export const proposeV7SeatSession = <D extends string, T>(directory: D, identity: V7SeatIdentity, now: number, clock: () => number,
  task: (seat: ReturnType<typeof seatSession<D>>) => Promise<Result<T, AppError>>, terminal?: V7Terminal) =>
  installV7Seat(directory, { identity, generation: 1, clockFloor: now, state: { phase: 'proposed' } }, clock, identity.genesis.body.expiresAt, false, task, terminal);

export const restoreV7SeatSession = <D extends string, T>(directory: D, archive: V7SeatHandle, now: number, clock: () => number,
  task: (seat: ReturnType<typeof seatSession<D>>) => Promise<Result<T, AppError>>, terminal?: V7Terminal) => {
  const { identity, state, clockFloor } = archive.record.body;
  if (state.phase !== 'agent' && state.phase !== 'executor') return Promise.resolve(v7ApprovalStateInvalid());
  if (now < clockFloor) return Promise.resolve(seatClockConflict());
  return installV7Seat(directory, { identity, state, generation: archive.generation + 1, clockFloor: now }, clock,
    v7ApprovalAuthority(state.roster, state.grant).deadline, true, task, terminal);
};

export type V7SeatSession = ReturnType<typeof seatSession<V7HeldDirectory>>;

export const afterV7ForecastHorizon = () => new Promise<void>((complete) => setTimeout(complete, maxObservationCoverageMs + 1));

export const withSeat = async <T, D extends string = string>(directory: V7UnheldDirectory<D>, clock: (() => number) | undefined,
  task: (seat: V7SeatSession) => Promise<Result<T, AppError>>, commandDeadline?: number, commandCap?: number, terminal?: V7Terminal) => {
  if (terminal && terminalConcluded(terminal)) return concludedTerminal();
  const control = commandDeadline === undefined ? undefined : startCommand(commandDeadline, commandCap);
  try {
    if (control?.active() === false) return commandInterrupted();
    const result = await withV7Lock(directory, async (checked) => {
      if (control?.active() === false) return commandInterrupted();
      const loaded = await loadV7Seat(join(checked, v7SeatFile));
      if (!loaded.ok) return loaded;
      if (control?.active() === false) return commandInterrupted();
      const seat = seatSession(checked, loaded.value, sessionClock(clock), loaded.value.record.body.clockFloor, control);
      return holdSession(seat, async (held) => {
        const result = await task(held).catch(async (failure: unknown) => {
          await held.preserveObservationOnThrow().catch(() => undefined);
          throw failure;
        });
        const concluded = result.ok ? result : await held.refuseClock(() => result);
        return concludeSession(held, terminal, concluded);
      });
    }, true);
    return finishCommandResult(result, control);
  } finally { control?.close(); }
};

const v7PollPassMs = 76_000;

export const startV7PassDeadline = () => {
  const start = readCommandTime();
  return Number.isFinite(start) && start >= 0 ? start + v7PollPassMs : Number.NaN;
};

export const withV7PassSeat = async <T, D extends string>(directory: V7UnheldDirectory<D>,
  task: (seat: V7SeatSession) => Promise<Result<T, AppError>>, deadline = startV7PassDeadline()) => {
  await afterV7ForecastHorizon();
  return withSeat<T, D>(directory, undefined, task, deadline, v7PollPassMs);
};

const pollRotation = ({ state }: V7SeatBody) => state.phase === 'executor' ? ok(state.pollRotation ?? 0) : v7ApprovalStateInvalid();

export const readV7PollRotationInSession = (seat: V7SeatSession) => pollRotation(seat.current().record.body);

export const rotateV7PollPassInSession = async (seat: V7SeatSession, slot: number): Promise<Result<undefined, AppError>> => {
  const { state } = seat.current().record.body;
  if (state.phase !== 'executor' || !Number.isInteger(slot) || slot < 0 || slot >= v7PollRotationSlots) return v7ApprovalInvalid();
  const saved = await seat.save({ ...state, pollRotation: slot });
  return saved.ok ? seat.resultGate(v7EffectDeadline())(() => undefined) : saved;
};

const trustAnchorHash = (pem: string) => {
  try {
    const ca = new X509Certificate(pem);
    if (ca.ca) return createHash('sha256').update(ca.raw).digest('base64url');
  } catch {
    return undefined;
  }
  return undefined;
};

const storedVersionKeys = (tenantId: string, author: NonNullable<ReturnType<typeof v7PublicKey>>,
  recipient: NonNullable<ReturnType<typeof v7PublicKey>>) => ({
  author: { tenantId, purpose: 'owner-signing' as const, key: author.key },
  recipient: { tenantId, purpose: 'executor-recipient' as const, key: recipient.key },
});

type PreparedRead = Readonly<{ identity: Readonly<V7FixturePeerIdentity> }>;
type ReadSnapshot = Readonly<{ object: string; peer: Readonly<V7FixturePeer>; header: Readonly<V7StaticHeader>; wire: Uint8Array;
  profileId: V7ReadProfileId; profileDigest: string }>;
const preparedReads = new WeakMap<PreparedRead, ReadSnapshot>();

const prepareReadSnapshot = async (directory: string, { genesis, proposal }: Pick<V7SeatIdentity, 'genesis' | 'proposal'>, object: string,
  profileId: V7ReadProfileId, profileDigest: string) => {
  const { tenantId, signing } = genesis.body;
  const author = v7PublicKey(tenantId, 'owner-signing', signing);
  const recipient = v7PublicKey(tenantId, 'executor-recipient', proposal.recipient);
  if (!author || !recipient) return undefined;
  const name = profileId === 'ha.rest.status.v1' ? v7HaFixturePeerName : v7FixturePeerName;
  const localPeer = await readV7Bytes(join(directory, name === v7HaFixturePeerName ? 'ha-fixture-peer.json' : 'fixture-peer.json'), 8192, true).catch(() => undefined);
  if (!localPeer?.ok) return undefined;
  const peer = parseV7Wire(v7FixturePeerSchema, localPeer.value);
  if (!peer.ok || peer.value.address !== v7FixtureAddress) return undefined;
  const { address, port, spki, ca } = peer.value;
  const caSha256 = trustAnchorHash(ca);
  if (!caSha256) return undefined;
  const wire = await readV7Bytes(join(directory, `static-${object}.json`), v7MaxWireBytes, true).catch(() => undefined);
  if (!wire?.ok) return undefined;
  const header = Object.freeze(v7TrialStaticHeader(genesis.body));
  const record = verifyV7StoredVersion(wire.value, { expectedHeader: header, ...storedVersionKeys(tenantId, author, recipient) });
  if (!record.ok || v7ObjectId(record.value.body) !== object) return undefined;
  const prepared = Object.freeze({ identity: Object.freeze({ name, address, port, spki, caSha256 }) });
  preparedReads.set(prepared, Object.freeze({ object, peer: Object.freeze({ format: peer.value.format, address, port, spki, ca }),
    header, wire: wire.value, profileId, profileDigest }));
  return prepared;
};

export const prepareV7ScopedRead = (directory: string, identity: Pick<V7SeatIdentity, 'genesis' | 'proposal'>, object: string) =>
  prepareReadSnapshot(directory, identity, object, 'fixture.read.v1', v7Digest('compiled-read-profile', v7CompiledRead));

const openPreparedRead = async (snapshot: ReadSnapshot, identity: V7SeatIdentity, deadline: number,
  current: () => number | undefined, authorize: V7AuthorizeSocket, signal?: AbortSignal): Promise<V7ReadOutcome> => {
  const { tenantId, signing } = identity.genesis.body;
  const author = v7PublicKey(tenantId, 'owner-signing', signing);
  const recipient = v7PrivateKey(tenantId, 'executor-recipient', identity.keys.recipient, identity.proposal.recipient);
  const failed = { status: 'failed' } as const;
  if (!author || !recipient) return failed;
  const opened = await openV7StaticObject(snapshot.wire, { ...storedVersionKeys(tenantId, author, recipient), expectedHeader: snapshot.header }, snapshot.object);
  if (!opened.ok) return failed;
  try {
    return await sendV7ScopedRead(snapshot.peer, opened.value, deadline, current, authorize, signal, snapshot.profileId);
  } finally {
    opened.value.fill(0);
  }
};

const exchangeV7RelayInSession = (seat: V7SeatSession, relay: unknown, token: unknown, request: unknown, deadline: V7EffectDeadline) =>
  sendV7RelayRequest(relay, token, request, deadline.at, seat.sample, async (signal, issue) => { await seat.issueScoped(deadline, signal, issue); },
    seat.commandSignal);

type RelayLink = Readonly<{ relay: unknown; token: unknown }>;
const invalidRelayConfig = () => err(appError('validation', 'Invalid v7 transport configuration'));

const readRelayConfig = async (file: string): Promise<Result<RelayLink, AppError>> => {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  const bytes = Buffer.alloc(v7ExecutorRelayConfigMaxBytes + 1);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > v7ExecutorRelayConfigMaxBytes || (stat.mode & 0o077) !== 0) return invalidRelayConfig();
    let size = 0;
    while (size < bytes.length) {
      const { bytesRead } = await handle.read(bytes, size, bytes.length - size, size);
      if (bytesRead === 0) break;
      size += bytesRead;
    }
    if (size > v7ExecutorRelayConfigMaxBytes) return invalidRelayConfig();
    const config = parseV7Canonical(v7ExecutorRelayConfigSchema, bytes.subarray(0, size), v7ExecutorRelayConfigMaxBytes);
    return config.ok ? ok({ relay: config.value.relay, token: config.value.token }) : config;
  } finally {
    bytes.fill(0);
    await handle.close();
  }
};

export const readV7ScheduledInput = async (argv: readonly string[]): Promise<Result<Readonly<{ directory: string; link: RelayLink }>, AppError>> => {
  const args = v7ScheduledArgsSchema.safeParse(argv);
  if (!args.success) return invalidRelayConfig();
  const [config, directory] = args.data;
  const link = await readRelayConfig(config).catch(() => err(internal('V7 transport configuration unavailable')));
  return link.ok ? ok({ directory, link: link.value }) : link;
};

export const reportV7ScheduledFailure = (error: AppError) => {
  process.stderr.write(`v7-executor-step: ${error.code}\n`);
  return EXIT_CODE_BY_ERROR_CODE[error.code];
};
type RelayRequest = Readonly<{ method: 'GET' | 'POST'; path: string; body?: Uint8Array }>;

const relayRefusal = (decision: Result<EffectDecision<unknown>, AppError>): Failure | undefined => {
  if (!decision.ok) return decision;
  switch (decision.value.kind) {
    case 'issued': return undefined;
    case 'expired': return v7ApprovalExpired();
    case 'rollback': return seatClockConflict();
    case 'unstable': return unstableClock();
    case 'canceled': return commandInterrupted();
  }
};

const decodeRelayBody = (body: Uint8Array): unknown => {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    return undefined;
  }
};

const mailboxAnswer = <T>(answer: V7RelayAnswer, schema: z.ZodType<T>): Result<T, AppError> => {
  if (answer.status !== 'answered') return err(internal('V7 mailbox unavailable'));
  const value = decodeRelayBody(answer.body);
  const parsed = schema.safeParse(value);
  if (answer.code === 200 && parsed.success) return ok(parsed.data);
  const rejected = v7RelayErrorSchema.safeParse(value);
  return rejected.success && HTTP_STATUS_BY_ERROR_CODE[rejected.data.error] === answer.code
    ? err(appError(rejected.data.error, 'V7 relay refused the mailbox request')) : err(internal('Invalid v7 mailbox response'));
};

const exchangeMailbox = async <T>(seat: V7SeatSession, link: RelayLink, request: RelayRequest, deadline: V7EffectDeadline,
  schema: z.ZodType<T>, current = () => true): Promise<Result<Result<T, AppError>, AppError>> => {
  const refused: { failure?: Failure | undefined; thrown?: { cause: unknown } } = {};
  const guarded: V7SeatSession = { ...seat, issueScoped: async (scope, signal, issue) => {
    const issuance = { issued: false };
    try {
      const decision = await seat.issueScoped(scope, signal, (permit) => {
        if (current()) {
          issuance.issued = true;
          return issue(permit);
        }
        refused.failure ??= staleV7Seat();
        return undefined;
      });
      refused.failure ??= relayRefusal(decision);
      return decision;
    } catch (cause) {
      if (!issuance.issued) refused.thrown ??= { cause };
      throw cause;
    }
  } };
  const answer = await exchangeV7RelayInSession(guarded, link.relay, link.token, request, deadline);
  if (refused.thrown) throw refused.thrown.cause;
  if (refused.failure) return refused.failure;
  return seat.gate(deadline)(() => mailboxAnswer(answer, schema));
};

export type V7PassFailure = AppError;
export type V7PassAnswer<T> = Result<T, AppError>;
export type V7PassResult<T> = V7PassAnswer<T> | Readonly<{ ok: false; error: AppError; scope: 'seat' }>;
export const passed = <T>(value: T) => ok(value);
export const refused = (error: AppError) => err(error);
export const v7PassInterrupted = (message: string) => appError('interrupted', message);
export const v7PassFault = (message: string) => internal(message);

const polledDelivery = Symbol('v7 polled delivery');
export type V7PolledDelivery = Readonly<{ [polledDelivery]: true; inbox: V7Inbox; record: Readonly<V7MailRecord> }>;
const polledDeliveries = new WeakMap<V7PolledDelivery, { seat: V7SeatSession; lease: string; digest: string; concluded: boolean }>();
const polledDigest = (record: V7MailRecord) => v7Digest('polled-delivery', record);

export const pollV7DeliveryInSession = async (seat: V7SeatSession, link: RelayLink, inbox: V7Inbox): Promise<Result<Result<V7PolledDelivery | null, AppError>, AppError>> => {
  const schema = v7MailPollSchema.refine(({ record }) => record === null || record.kind === v7InboxRule(inbox).kind);
  const polled = await exchangeMailbox(seat, link, { method: 'GET', path: `/v7/inbox/${inbox}` }, v7EffectDeadline(), schema);
  if (!polled.ok) return polled;
  if (!polled.value.ok) return ok(polled.value);
  const { record, delivery } = polled.value.value;
  if (record === null) return ok(ok(null));
  const handle: V7PolledDelivery = Object.freeze({ [polledDelivery]: true, inbox, record: Object.freeze({ ...record }) } as const);
  polledDeliveries.set(handle, { seat, lease: delivery, digest: polledDigest(record), concluded: false });
  return ok(ok(handle));
};

const deliveryOutcome = Symbol('v7 delivery outcome');
type V7DeliveryOutcome = Readonly<{ [deliveryOutcome]: true }>;
export type V7DeliveryEvaluation = { kind: 'accepted'; reply?: V7MailSend } | { kind: 'rejected'; refusal: AppError };
const deliveryOutcomes = new WeakMap<V7DeliveryOutcome, {
  handle: V7PolledDelivery; seat: V7SeatSession; mark: object; deadline: V7EffectDeadline; generation: number; pin: string;
}>();

const ownedDelivery = (seat: V7SeatSession, handle: V7PolledDelivery) => {
  const delivery = polledDeliveries.get(handle);
  return delivery?.seat === seat && delivery.digest === polledDigest(handle.record) ? delivery : undefined;
};

type ReceiptDispatch = Extract<V7MailSend, { receipt: V7MailRecord }>;
const sameRecord = (left: V7MailRecord, right: V7MailRecord) =>
  left.id === right.id && left.kind === right.kind && left.payload === right.payload;
const custodyDeadline = (value: V7EffectDeadline) => ({ ok: true, value } as const);

const retainedReceiptDeadline = (seat: V7SeatSession, receipt: ReceiptDispatch, decision?: V7MailRecord) => {
  const { state } = seat.current().record.body;
  if (state.phase !== 'executor') return v7ApprovalInvalid();
  const retained = state.outbox.find((entry) => entry.deadline === receipt.deadline && sameRecord(entry.receipt, receipt.receipt));
  if (!retained || (decision && (decision.kind !== 'decision' || decision.id !== retained.decisionId ||
    v7Digest('received-decision', decision) !== retained.decisionDigest))) return v7ApprovalInvalid();
  return custodyDeadline(v7EffectDeadline(retained.deadline));
};

export const confirmV7OutboxRetryInSession = (seat: V7SeatSession, receipt: ReceiptDispatch) => retainedReceiptDeadline(seat, receipt);

const acceptedDeadline = async (seat: V7SeatSession, delivery: V7MailRecord, reply: V7MailSend | undefined) => {
  const { identity, state } = seat.current().record.body;
  if (state.phase !== 'executor') return v7ApprovalInvalid();
  if (reply && 'receipt' in reply) return retainedReceiptDeadline(seat, reply, delivery);
  if (!state.journal) return v7ApprovalInvalid();
  const { journal } = state;
  const trust = v7ApprovalAuthority(state.roster, state.grant);
  if (delivery.kind === 'intent' && !reply && sameRecord(journal.intent, delivery)) {
    return custodyDeadline(v7EffectDeadline(journal.expiresAt, trust.deadline));
  }
  const challenge = journal.challenge;
  if (delivery.kind !== 'review-open' || !reply || !challenge || journal.decision ||
    delivery.id !== challenge.binding.reviewId || !sameRecord(challenge.mail, reply)) return v7ApprovalInvalid();
  const { tenant } = trust.coordinates;
  const recipient = v7PrivateKey(tenant, 'executor-recipient', identity.keys.recipient, identity.proposal.recipient);
  if (!recipient) return v7ApprovalInvalid();
  const review = await openV7Approval(delivery, 'review-open', tenant, v7ReviewOpenSchema,
    { purpose: 'owner-signing', spki: trust.genesis.signing }, recipient);
  if (!review.ok) return review;
  if (!matchesV7Coordinates(review.value, trust.coordinates) || review.value.intentId !== journal.intent.id) return v7ApprovalInvalid();
  return custodyDeadline(v7ApprovalChallengeDeadline(trust, journal.expiresAt, review.value.expiresAt, challenge.binding.expiresAt));
};

const evaluatedDeadline = async (seat: V7SeatSession, handle: V7PolledDelivery, evaluation: V7DeliveryEvaluation) => {
  if (evaluation.kind === 'accepted') return acceptedDeadline(seat, handle.record, evaluation.reply);
  const { refusal } = evaluation;
  const bound = rejections.get(refusal);
  rejections.delete(refusal);
  const rejection = v7DeliveryRejection(refusal);
  if (bound !== handle || !rejection || !matchesV7DeliveryRejection(rejection, handle.record, seat.current())) return v7ApprovalInvalid();
  return custodyDeadline(v7EffectDeadline());
};

export const concludeV7PolledDeliveryInSession = async (seat: V7SeatSession, handle: V7PolledDelivery, evaluation: V7DeliveryEvaluation) => {
  const delivery = ownedDelivery(seat, handle);
  if (!delivery || delivery.concluded) return v7ApprovalInvalid();
  delivery.concluded = true;
  const deadline = await evaluatedDeadline(seat, handle, evaluation);
  if (!deadline.ok) return deadline;
  const mark = seat.stateMark();
  return seat.gate(deadline.value)((permit) => {
    const outcome: V7DeliveryOutcome = Object.freeze({ [deliveryOutcome]: true } as const);
    deliveryOutcomes.set(outcome, { handle, seat, mark, deadline: deadline.value, generation: permit.generation, pin: permit.pin });
    return { outcome, deadline: deadline.value };
  });
};

export const acknowledgeV7DeliveryInSession = async (seat: V7SeatSession, link: RelayLink, handle: V7PolledDelivery, outcome: V7DeliveryOutcome) => {
  const granted = deliveryOutcomes.get(outcome);
  deliveryOutcomes.delete(outcome);
  const delivery = ownedDelivery(seat, handle);
  const confirmed = () => granted !== undefined && granted.mark === seat.stateMark() && seat.current().generation >= granted.generation;
  if (!granted || !delivery || granted.handle !== handle || granted.seat !== seat || !confirmed()) return staleV7Seat();
  const { id } = handle.record;
  const body = v7CanonicalBytes(v7MailAckSchema.parse({ format: 7, id, delivery: delivery.lease }));
  return exchangeMailbox(seat, link, { method: 'POST', path: `/v7/inbox/${handle.inbox}/ack`, body }, granted.deadline,
    v7MailStatusSchema.refine((status) => status.id === id && status.status === 'acked'), confirmed);
};

export const sendV7MailInSession = (seat: V7SeatSession, link: RelayLink, inbox: V7Inbox, message: V7MailSend, deadline: V7EffectDeadline) => {
  const parsed = v7MailSendSchema.safeParse(message);
  if (!parsed.success) return Promise.resolve(v7ApprovalInvalid());
  const dispatch = 'receipt' in parsed.data;
  const record = 'receipt' in parsed.data ? parsed.data.receipt : parsed.data;
  if (dispatch !== (inbox === 'receipts') || record.kind !== v7InboxRule(inbox).kind) return Promise.resolve(v7ApprovalInvalid());
  return exchangeMailbox(seat, link, { method: 'POST', path: `/v7/inbox/${inbox}`, body: v7CanonicalBytes(parsed.data) }, deadline,
    v7MailStatusSchema.refine((status) => status.id === record.id));
};

export const prepareV7ScopedReadInSession = (seat: V7SeatSession, object: string) => {
  const { identity, state } = seat.current().record.body;
  if (state.phase !== 'executor') return Promise.resolve(undefined);
  const trust = v7ApprovalAuthority(state.roster, state.grant);
  return prepareReadSnapshot(seat.directory, identity, object, trust.profileId, trust.request.profile);
};

export const saveV7ApprovalJournalInSession = (seat: V7SeatSession, journal: V7ApprovalJournal, receiptOutbox: V7ReceiptOutbox | undefined,
  deadline: V7EffectDeadline) => {
  const { state } = seat.current().record.body;
  if (state.phase !== 'executor') return Promise.resolve(v7ApprovalStateInvalid());
  const planned = { ...state, journal, outbox: receiptOutbox ?? state.outbox };
  return seat.saveBefore(() => ok(planned), deadline);
};

export type V7PreparedReadResult = { kind: 'completed'; outcome: V7ReadOutcome } | { kind: 'fallback' };
type PreparedReadRefusal = Exclude<EffectDecision<unknown>, { kind: 'issued' }>;

const refusePreparedRead = (refusal: PreparedReadRefusal): Result<V7PreparedReadResult, AppError> => {
  switch (refusal.kind) {
    case 'expired': return ok({ kind: 'fallback' });
    case 'rollback': return seatClockConflict();
    case 'unstable': return unstableClock();
    case 'canceled': return v7ApprovalConflict('Local v7 request authorization was canceled');
  }
};

export const issueV7PreparedRead = async (prepared: PreparedRead, seat: V7SeatSession,
  delivery: { id: string; digest: string }, deadline: V7EffectDeadline): Promise<Result<V7PreparedReadResult, AppError>> => {
  const snapshot = preparedReads.get(prepared);
  preparedReads.delete(prepared);
  if (!snapshot) return v7ApprovalInvalid();
  const reservation = () => {
    const { state, identity } = seat.current().record.body;
    if (state.phase !== 'executor' || state.staticObjectId !== snapshot.object) return undefined;
    const { journal } = state;
    if (!journal?.challenge || journal.decision?.phase !== 'reserved' || journal.decision.id !== delivery.id ||
      journal.decision.recordDigest !== delivery.digest) return undefined;
    const trust = v7ApprovalAuthority(state.roster, state.grant);
    const { binding } = journal.challenge;
    if (trust.profileId !== snapshot.profileId || trust.request.profile !== snapshot.profileDigest ||
      !matchesV7Coordinates(binding, trust.request) || binding.staticVersion !== snapshot.header.version) return undefined;
    const original = v7EffectDeadline(trust.deadline, journal.expiresAt, binding.expiresAt);
    if (original.at !== deadline.at || v7ApprovalEffectDigest({ ...trust.effect, peer: prepared.identity }) !== binding.effectDigest) return undefined;
    return { identity, journal };
  };
  const reserved = reservation();
  if (!reserved) return v7ApprovalInvalid();
  const authorization: { failure?: Failure; refusal?: PreparedReadRefusal; requestIssued?: true; thrown?: { error: unknown } } = {};
  const authorize: V7AuthorizeSocket = async (signal, issue) => {
    try {
      const checked = await seat.issueScoped(deadline, signal, issue);
      if (!checked.ok) authorization.failure = checked;
      else if (checked.value.kind !== 'issued') authorization.refusal = checked.value;
      else if (checked.value.issued === 'request-issued') authorization.requestIssued = true;
    } catch (error) {
      authorization.thrown = { error };
      throw error;
    }
  };
  const issued = await seat.issueEffect(deadline, (permit) => {
    const live = reservation();
    const { pin, generation } = seat.current();
    if (!live || !same(live.journal, reserved.journal) || permit.pin !== pin || permit.generation !== generation) {
      return staleV7Seat();
    }
    return ok(openPreparedRead(snapshot, live.identity, deadline.at, seat.sample, authorize, seat.commandSignal));
  });
  if (!issued.ok) return issued;
  if (issued.value.kind !== 'issued') return refusePreparedRead(issued.value);
  const opened = issued.value.issued;
  if (!opened.ok) return opened;
  const outcome = await opened.value;
  if (authorization.thrown) throw authorization.thrown.error;
  if (authorization.failure) return authorization.failure;
  if (authorization.refusal) return refusePreparedRead(authorization.refusal);
  return ok(authorization.requestIssued ? { kind: 'completed', outcome } : { kind: 'fallback' });
};

const agentReceiptProof = Symbol('v7 agent receipt proof');
type AgentReceiptProof = Readonly<{ [agentReceiptProof]: true }>;
type AgentReceiptDelivery = Readonly<{ record: V7MailRecord; delivery: string }>;
const agentReceiptProofs = new WeakMap<AgentReceiptProof, {
  directory: string; id: string; nonce: string; digest: string; deadline: V7EffectDeadline; generation: number; pin: string;
}>();
const receiptDelivery = ({ record, delivery }: AgentReceiptDelivery) => {
  const parsed = v7MailRecordSchema.safeParse(record);
  const lease = v7MailAckSchema.safeParse({ format: 7, id: record.id, delivery });
  return parsed.success && parsed.data.kind === 'receipt' && lease.success
    ? { id: lease.data.id, nonce: lease.data.delivery, digest: v7Digest('received-receipt', parsed.data) } : undefined;
};
const receivedDeadline = (seat: V7SeatSession, digest: string) => {
  const { state } = seat.current().record.body;
  const agent = state.phase === 'agent-export' ? state.before : state;
  return agent.phase === 'agent' ? agent.received.find((entry) => entry.digest === digest)?.deadline : undefined;
};

export const confirmV7AgentReceipt = async (seat: V7SeatSession, delivered: AgentReceiptDelivery) => {
  const delivery = receiptDelivery(delivered);
  const original = delivery && receivedDeadline(seat, delivery.digest);
  if (!delivery || original === undefined) return v7ApprovalInvalid();
  const deadline = v7EffectDeadline(original);
  return seat.gate(deadline)((permit) => {
    const proof = Object.freeze({ [agentReceiptProof]: true } as const);
    agentReceiptProofs.set(proof, { ...delivery, directory: seat.directory, deadline, generation: permit.generation, pin: permit.pin });
    return proof;
  });
};

export const acknowledgeV7AgentReceiptInSession = async (seat: V7SeatSession, link: RelayLink, delivered: AgentReceiptDelivery,
  proof: AgentReceiptProof) => {
  const granted = agentReceiptProofs.get(proof);
  const delivery = receiptDelivery(delivered);
  const { pin, generation } = seat.current();
  const mark = seat.stateMark();
  const confirmed = () => granted !== undefined && delivery !== undefined && mark === seat.stateMark() &&
    seat.current().generation >= generation && receivedDeadline(seat, delivery.digest) === granted.deadline.at;
  if (!granted || !delivery || granted.directory !== seat.directory || granted.generation !== generation || granted.pin !== pin ||
    granted.id !== delivery.id || granted.nonce !== delivery.nonce ||
    granted.digest !== delivery.digest || !confirmed()) return staleV7Seat();
  agentReceiptProofs.delete(proof);
  const body = v7CanonicalBytes(v7MailAckSchema.parse({ format: 7, id: delivery.id, delivery: delivery.nonce }));
  return exchangeMailbox(seat, link, { method: 'POST', path: '/v7/inbox/receipts/ack', body }, granted.deadline,
    v7MailStatusSchema.refine((status) => status.id === delivery.id && status.status === 'acked'), confirmed);
};
