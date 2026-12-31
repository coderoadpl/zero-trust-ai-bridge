import { chmod, mkdir, mkdtemp, open, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { v7EffectDeadline, v7IntentExportSchema } from '#core/contract/v7-approval.ts';
import { v7CompiledRead } from '#core/contract/v7-enrollment.ts';
import { v7MailboxLimits } from '#core/contract/v7-mailbox.ts';
import { v7MaxSeatBytes, v7SeatFile, v7SeatFormat, v7SeatSchema, type V7AgentSeat, type V7PreparedSeat, type V7SeatBody, type V7SeatIdentity } from '#core/contract/v7-seat.ts';
import { parseV7Canonical, parseV7Wire, v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import { sealV7EffectPermit, type V7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';
import { conflict, type AppError } from '#core/domain/errors.ts';
import { err, ok, type Result } from '#core/domain/result.ts';

import { checkV7Seat, createV7SeatSession, finalizeV7Refusal, issueV7Effect, loadV7Seat, proposeV7SeatSession, restoreV7SeatSession, runV7SnapshotCommand, updateV7SeatRecord, withSeat, type V7EffectObservation } from '#adapters/v7-executor/effect-runtime.ts';

import { sealV7Approval } from './v7-approval-seal.ts';
import { v7ApprovalAuthority, v7Nonce } from './v7-approval.ts';
import { v7Digest, v7PrivateKey, v7ProposalPin, v7PublicKey, v7Sign, v7SignedDigest, v7SigningPurpose } from './v7-credentials.ts';
import { certifyV7Device, challengeV7Device, initializeV7Owner, proposeV7Device, proveV7Device } from './v7-enrollment.ts';
import { issueV7Grant } from './v7-policy.ts';

vi.mock('node:fs/promises', { spy: true });

const openActual = (await vi.importActual<{ open: typeof open }>('node:fs/promises')).open;
const now = 1_800_000_000_000;
const refusal = { ok: false, error: { code: 'approval_invalid', details: 're-enroll' } };
const value = <T>(result: Result<T, unknown>) => {
  expect(result.ok).toBe(true);
  if (!result.ok) throw new Error('Expected local seat fixture');
  return result.value;
};

const fixture = async () => {
  const { owner, recoveryKeys } = value(initializeV7Owner(now));
  const { genesis } = owner;
  const pin = v7SignedDigest(genesis);
  const identity = (role: 'agent' | 'executor'): V7SeatIdentity => {
    const { proposal, keys } = value(proposeV7Device(genesis, pin, role, now));
    return { genesis, proposal, keys };
  };
  const executor = identity('executor');
  const agent = identity('agent');
  const enroll = async (seat: V7SeatIdentity) => {
    const pending = value(await challengeV7Device(owner, seat.proposal, v7ProposalPin(seat.proposal), () => now));
    const proof = value(await proveV7Device(seat, pending.challenge, () => now));
    return value(certifyV7Device(owner, seat.proposal.role, pending, proof, () => now, recoveryKeys.signing));
  };
  const roster = { format: 7, kind: 'enrollment-roster', genesis, agent: await enroll(agent), executor: await enroll(executor) } as const;
  const grant = value(await issueV7Grant(owner, roster, undefined, 'software-fixture', () => now));
  return { executor, agent, roster, grant };
};

const signedRecord = (body: V7SeatBody) => {
  const { genesis, proposal, keys } = body.identity;
  const purpose = v7SigningPurpose(proposal.role);
  const signer = v7PrivateKey(genesis.body.tenantId, purpose, keys.signing, proposal.signing);
  if (!signer) throw new Error('Missing fixture signer');
  const { signature } = v7Sign('executor-seat-state', genesis.body.tenantId, { format: v7SeatFormat, ...body }, signer);
  return { kind: 'executor-seat-state', format: v7SeatFormat, body, signature };
};

const createV7SeatRecord = (directory: string, identity: V7SeatIdentity, time: number) =>
  proposeV7SeatSession(directory, identity, time, () => time, (session) => Promise.resolve(ok(session.current())));

const restoreV7SeatRecord = (directory: string, archive: ReturnType<ReturnType<typeof createV7SeatSession>['current']>, time: number) =>
  restoreV7SeatSession(directory, archive, time, () => time, (session) => Promise.resolve(ok(session.current())));

const withDirectory = async (test: (directory: string) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-seat-'));
  try { await test(directory); } finally { await rm(directory, { recursive: true, force: true }); }
};

describe('v7 local seat store', () => {
  it('does not confirm a visible replacement before syncing its authenticated descriptor', () => withDirectory(async (directory) => {
    const { executor, grant, roster } = await fixture();
    const file = join(directory, v7SeatFile);
    const initial = value(await createV7SeatRecord(directory, executor, now));
    const directoryFailure = Object.assign(new Error('interrupted after replacement'), { code: 'EIO' });
    const fileFailure = Object.assign(new Error('reopened record sync failed'), { code: 'EIO' });
    let failDirectory = true;
    let failFile = false;
    vi.mocked(open).mockImplementation(async (path, flags, mode) => {
      const handle = await openActual(path, flags, mode);
      if (path === directory && failDirectory) vi.spyOn(handle, 'sync').mockRejectedValue(directoryFailure);
      if (path === file && failFile) vi.spyOn(handle, 'sync').mockRejectedValue(fileFailure);
      return handle;
    });
    try {
      await expect(updateV7SeatRecord(directory, initial, now, {
        phase: 'executor', grant, roster, journal: null, outbox: [], staticObjectId: null,
      })).rejects.toBe(directoryFailure);
      failDirectory = false;
      failFile = true;
      const visible = value(await loadV7Seat(file));
      expect(visible.generation).toBe(initial.generation + 1);
      const clock = vi.fn(() => now);
      await expect(runV7SnapshotCommand(['checkpoint', directory])).rejects.toBe(fileFailure);
      const issue = vi.fn();
      const reopened = createV7SeatSession(directory, visible, clock);
      await expect(reopened.gate(v7EffectDeadline(now + 100))(issue)).rejects.toBe(fileFailure);
      expect(issue).not.toHaveBeenCalled();
      expect(value(await loadV7Seat(file))).toEqual(visible);
    } finally {
      vi.mocked(open).mockReset();
    }
  }));

  it('confirms the independently pinned immutable copy without writing a new source generation', () => withDirectory(async (directory) => {
    const { executor, grant, roster } = await fixture();
    const seat = join(directory, 'seat');
    await mkdir(seat, { mode: 0o700 });
    const file = join(seat, v7SeatFile);
    const archive = join(directory, 'archive.json');
    const first = value(await createV7SeatRecord(seat, executor, now));
    const source = value(await updateV7SeatRecord(seat, first, now, {
      phase: 'executor', grant, roster, journal: null, outbox: [], staticObjectId: null,
    }));
    const fsyncOrder: string[] = [];
    const syncError = Object.assign(new Error('archive sync unavailable'), { code: 'EIO' });
    let fail = true;
    vi.mocked(open).mockImplementation(async (path, flags, mode) => {
      const handle = await openActual(path, flags, mode);
      if (path === file || path === archive || path === directory) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => {
          fsyncOrder.push(path);
          if (path === archive && fail) throw syncError;
          await sync();
        });
      }
      return handle;
    });
    try {
      expect(await runV7SnapshotCommand(['checkpoint', seat])).toEqual({ ok: true, value: `checkpoint=${source.pin}` });
      await expect(runV7SnapshotCommand(['backup', seat, archive, source.pin])).rejects.toBe(syncError);
      fsyncOrder.length = 0;
      expect(await runV7SnapshotCommand(['verify-backup', archive, source.pin])).toEqual({ ok: true, value: 'backup=verified' });
      expect(fsyncOrder).toEqual([]);
      fail = false;
      expect(await runV7SnapshotCommand(['backup', seat, archive, source.pin])).toEqual({ ok: true, value: 'backup=verified' });
      expect(fsyncOrder).toEqual([file, archive, directory, file]);
      expect(value(await loadV7Seat(file))).toEqual(source);
      expect(await readFile(archive)).toEqual(await readFile(file));
    } finally {
      vi.mocked(open).mockReset();
    }
  }));

  it('withholds backup confirmation when the original changes only its floor during copy sync', () => withDirectory(async (directory) => {
    const { executor, grant, roster } = await fixture();
    const seat = join(directory, 'seat');
    await mkdir(seat, { mode: 0o700 });
    const archive = join(directory, 'archive.json');
    const first = value(await createV7SeatRecord(seat, executor, now));
    const source = value(await updateV7SeatRecord(seat, first, now, {
      phase: 'executor', grant, roster, journal: null, outbox: [], staticObjectId: null,
    }));
    vi.mocked(open).mockImplementation(async (path, flags, mode) => {
      const handle = await openActual(path, flags, mode);
      if (path === directory) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => {
          await sync();
          value(await updateV7SeatRecord(seat, source, now + 1, source.record.body.state));
        });
      }
      return handle;
    });
    try {
      expect(await runV7SnapshotCommand(['backup', seat, archive, source.pin])).toMatchObject({ error: { code: 'conflict' } });
      expect(value(await loadV7Seat(join(seat, v7SeatFile))).record.body.clockFloor).toBe(now + 1);
      expect(await runV7SnapshotCommand(['verify-backup', archive, source.pin])).toEqual({ ok: true, value: 'backup=verified' });
    } finally {
      vi.mocked(open).mockReset();
    }
  }));

  it('refuses invalid observation coverage without moving the authenticated handle', () => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const first = value(await createV7SeatRecord(directory, executor, now));
    let actual = now;
    const seat = createV7SeatSession(directory, first, () => actual);
    for (const [observed, coverage] of [[undefined, now], [now, Number.NaN], [now, now - 1], [now, now + 129], [0, undefined]] as const) {
      expect(await seat.commitObservation(observed, coverage)).toMatchObject({ ok: false });
    }
    expect(await loadV7Seat(join(directory, v7SeatFile))).toEqual({ ok: true, value: first });
    const permit = value(await seat.commitObservation(now, now + 20));
    expect(permit.clockFloor).toBe(now + 20);
    expect(seat.sample()).toBe(now);
    const proceed = vi.fn();
    const issue = (session = seat) => issueV7Effect(session.sample, session.commitObservation, v7EffectDeadline(now + 20), proceed, new AbortController().signal);
    const reopened = createV7SeatSession(directory, seat.current(), () => actual);
    expect(value(await issue(reopened))).toMatchObject({ kind: 'rollback', permit });
    actual = now + 20;
    expect(value(await issue())).toMatchObject({ kind: 'expired', permit });
    expect(proceed).not.toHaveBeenCalled();
    const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
    expect(stored.pin).toBe(permit.pin);
    expect(createV7SeatSession(directory, stored, () => now + 19).sample()).toBeUndefined();
    expect(createV7SeatSession(directory, stored, () => now + 20).sample()).toBe(now + 20);
  }));

  it('escalates observation coverage to the 128 ms horizon before refusing and still refuses above it', () => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const first = value(await createV7SeatRecord(directory, executor, now));
    const steps = [0, 10, 10, 10, 15, 35, 100];
    let ramp = now;
    let index = 0;
    const rampSeat = createV7SeatSession(directory, first, () => {
      ramp += steps[index++] ?? 1;
      return ramp;
    });
    const issued = vi.fn((permit: V7EffectPermit, actual: number) => ({ permit, actual }));
    const covered = await rampSeat.gate(v7EffectDeadline(now + 10_000))(issued);
    expect(covered.ok).toBe(true);
    expect(issued).toHaveBeenCalledOnce();
    if (covered.ok) {
      expect(covered.value.actual).toBe(now + 180);
      expect(covered.value.permit.clockFloor).toBe(now + 208);
    }
    const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
    expect(stored.record.body.clockFloor).toBe(now + 208);
    let drifting = stored.record.body.clockFloor;
    let calls = 0;
    const slowSeat = createV7SeatSession(directory, stored, () => {
      if (calls++ > 0) drifting += 129;
      return drifting;
    });
    const blocked = vi.fn(() => 'blocked');
    expect(await slowSeat.gate(v7EffectDeadline(drifting + 10_000))(blocked))
      .toEqual(err(conflict('Could not confirm a current v7 clock observation')));
    expect(blocked).not.toHaveBeenCalled();
  }));

  it('admits a latency ramp on the 2x forecast attempt that 1.25x-only coverage refuses', () => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const first = value(await createV7SeatRecord(directory, executor, now));
    const steps = [0, 10, 10, 10, 20, 35, 50];
    let ramp = now;
    let index = 0;
    const seat = createV7SeatSession(directory, first, () => {
      ramp += steps[index++] ?? 1;
      return ramp;
    });
    const issued = vi.fn((permit: V7EffectPermit, actual: number) => ({ permit, actual }));
    const covered = await seat.gate(v7EffectDeadline(now + 10_000))(issued);
    expect(covered.ok).toBe(true);
    expect(issued).toHaveBeenCalledOnce();
    expect(index).toBe(6);
    if (covered.ok) {
      expect(covered.value.actual).toBe(now + 85);
      expect(covered.value.permit.clockFloor).toBe(now + 90);
    }
    const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
    expect(stored.record.body.clockFloor).toBe(now + 90);
  }));

  it.each(['rollback', 'expiry'] as const)('anchors the recovered high water after a %s without confirming an uncovered refusal', (mode) => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const initial = value(await createV7SeatRecord(directory, executor, now));
    const deadline = now + 10;
    const samples = mode === 'rollback' ? [now + 5, now + 4, now + 20] : [deadline, now + 20];
    let writes = 0;
    const clock = vi.fn(() => {
      expect(writes).toBeLessThan(2);
      return samples.shift() ?? now + 19;
    });
    const seat = createV7SeatSession(directory, initial, clock);
    expect(seat.sample()).toBe(mode === 'rollback' ? now + 5 : deadline);
    if (mode === 'rollback') expect(seat.sample()).toBeUndefined();
    const hook = vi.mocked(open).mockImplementation(async (path, flags, access) => {
      const handle = await openActual(path, flags, access);
      if (path === directory) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementation(async () => { await sync(); writes++; });
      }
      return handle;
    });
    const plan = vi.fn(() => ok(initial.record.body.state));
    try {
      expect(await seat.saveBefore(plan, v7EffectDeadline(deadline))).toMatchObject({ error: { code: 'conflict' } });
    } finally { hook.mockReset(); }
    expect(writes).toBe(2);
    expect(samples).toEqual([]);
    expect(plan).not.toHaveBeenCalled();
    const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
    expect(stored.record.body).toMatchObject({ clockFloor: now + 20, state: initial.record.body.state });
    expect(createV7SeatSession(directory, stored, () => now + 19).sample()).toBeUndefined();
    clock.mockImplementation(() => now + 20);
    expect(await seat.gate(v7EffectDeadline())(plan)).toMatchObject({ error: { code: 'conflict' } });
    expect(plan).not.toHaveBeenCalled();
  }));

  it('uses the covered actual sample for a shorter cutoff within the same session', () => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const initial = value(await createV7SeatRecord(directory, executor, now));
    const seat = createV7SeatSession(directory, initial, () => now + 10);
    expect(seat.sample()).toBe(now + 10);
    const permit = value(await seat.commitObservation(now + 10, now + 100));
    const deadline = v7EffectDeadline(now + 50);
    const issue = vi.fn((_, actual: number) => actual);
    expect(await seat.gate(deadline)(issue)).toEqual({ ok: true, value: now + 10 });
    expect(issue).toHaveBeenCalledExactlyOnceWith(permit, now + 10);
    expect(await createV7SeatSession(directory, seat.current(), () => now + 10).gate(deadline)(issue))
      .toMatchObject({ error: { code: 'conflict' } });
    expect(issue).toHaveBeenCalledOnce();
  }));

  it('requires the full signed floor on each new session', () => withDirectory(async (directory) => {
    const { executor, grant, roster } = await fixture();
    const first = value(await createV7SeatRecord(directory, executor, now));
    const signedFloor = now + 3;
    const record = value(await updateV7SeatRecord(directory, first, signedFloor, {
      phase: 'executor', grant, roster, journal: null, outbox: [], staticObjectId: null,
    }));
    const clock = vi.fn(() => signedFloor).mockReturnValueOnce(signedFloor - 1);
    const issue = vi.fn(() => 'issued');
    const deadline = v7EffectDeadline(now + 100);
    expect(await createV7SeatSession(directory, record, clock).gate(deadline)(issue)).toMatchObject({ error: { code: 'conflict' } });
    expect(clock).toHaveBeenCalledOnce();
    expect(issue).not.toHaveBeenCalled();
    expect(await createV7SeatSession(directory, record, clock).gate(deadline)(issue)).toEqual({ ok: true, value: 'issued' });
    expect(issue).toHaveBeenCalledOnce();
    expect(value(await loadV7Seat(join(directory, v7SeatFile)))).toEqual(record);
  }));

  it('anchors only the new observation after the business rename is refused on command cancellation', () => withDirectory(async (directory) => {
    const { executor, grant, roster } = await fixture();
    const initial = value(await createV7SeatRecord(directory, executor, now));
    let actual = now;
    let elapsed = 1_000;
    let syncs = 0;
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
    const hook = vi.mocked(open).mockImplementation(async (path, flags, access) => {
      const handle = await openActual(path, flags, access);
      if (typeof path === 'string' && path.startsWith(join(directory, '.pending-')) && flags === 'wx') {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
          await sync();
          if (++syncs === 1) {
            actual += 9;
            elapsed += 8_001;
          }
        });
      }
      return handle;
    });
    try {
      const result = await withSeat(directory, () => actual, async (seat) => {
        const device = seat.startDeviceCommand();
        try {
          expect(() => seat.startDeviceCommand()).toThrow('V7 device command already active');
          expect(seat.sample()).toBe(now);
          const saved = await seat.save({ phase: 'executor', grant, roster, journal: null, outbox: [], staticObjectId: null });
          return await device.finish(saved);
        } finally { device.close(); }
      });
      expect(result).toMatchObject({ error: { code: 'interrupted' } });
      expect(syncs).toBe(2);
      const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
      expect(stored.record.body).toEqual({ ...initial.record.body, generation: initial.generation + 1, clockFloor: actual });
    } finally { hook.mockReset(); clock.mockRestore(); }
  }));

  it('withholds the final bounded effect when the last confirmed fsync ends the command budget', () => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const initial = value(await createV7SeatRecord(directory, executor, now));
    let samples = 0;
    let elapsed = 1_000;
    let writes = 0;
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => elapsed);
    const hook = vi.mocked(open).mockImplementation(async (path, flags, access) => {
      const handle = await openActual(path, flags, access);
      if (path === directory) {
        const sync = handle.sync.bind(handle);
        vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
          await sync();
          if (++writes === 7) elapsed += 8_001;
        });
      }
      return handle;
    });
    const proceed = vi.fn();
    try {
      const result = await withSeat(directory, () => now + ++samples * 256, (seat) =>
        seat.issueEffect(v7EffectDeadline(now + 2_000), proceed), 77_000);
      expect(result).toMatchObject({ error: { code: 'interrupted' } });
      expect(proceed).not.toHaveBeenCalled();
      expect(samples).toBe(7);
      expect(writes).toBe(7);
      const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
      expect(stored.record.body).toEqual({ ...initial.record.body, generation: initial.generation + 7, clockFloor: now + 7 * 256 });
    } finally { hook.mockReset(); clock.mockRestore(); }
  }));

  it.each([0, 1, 7])('does not start another durable write once cancellation is seen after %i clock samples', (canceledAt) => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const first = value(await createV7SeatRecord(directory, executor, now));
    const controller = new AbortController();
    let samples = 0;
    if (canceledAt === 0) controller.abort();
    const seat = createV7SeatSession(directory, first, () => {
      if (++samples === canceledAt) controller.abort();
      return now + samples * 256;
    });
    const commit = vi.fn(seat.commitObservation);
    const proceed = vi.fn();
    expect(await issueV7Effect(seat.sample, commit, v7EffectDeadline(now + 2000), proceed, controller.signal))
      .toEqual({ ok: true, value: { kind: 'canceled' } });
    expect(samples).toBe(canceledAt);
    expect(commit).toHaveBeenCalledTimes(Math.max(0, canceledAt - 1));
    expect(proceed).not.toHaveBeenCalled();
    expect(value(await loadV7Seat(join(directory, v7SeatFile))).generation).toBe(first.generation + Math.max(0, canceledAt - 1));
  }));

  it.each(['expiry', 'rollback', 'invalid', 'uncovered', 'cancel', 'refuse'] as const)('never issues a deadline effect after %s at the final bounded commit', (end) => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const first = value(await createV7SeatRecord(directory, executor, now));
    const controller = new AbortController();
    const deadline = now + 2000;
    let samples = 0;
    const seat = createV7SeatSession(directory, first, () => {
      if (++samples === 7 && end !== 'cancel' && end !== 'refuse') return deadline;
      if (samples === 8 && end === 'expiry') return deadline;
      if (samples === 8 && end === 'rollback') return deadline - 1;
      if (samples === 8 && end === 'invalid') return Number.NaN;
      return now + samples * 256;
    });
    let writes = 0;
    const commit: V7EffectObservation = async (observed, coverThrough) => {
      if (++writes === 7 && end === 'refuse') return err(conflict('Final observation was refused'));
      const stored = await seat.commitObservation(observed, coverThrough);
      if (writes === 7 && end === 'cancel') controller.abort();
      return stored;
    };
    const proceed = vi.fn();
    const result = await issueV7Effect(seat.sample, commit, v7EffectDeadline(deadline), proceed, controller.signal);
    const lastAttempted = { expiry: deadline, rollback: deadline, invalid: deadline, uncovered: now + 8 * 256,
      cancel: now + 7 * 256, refuse: now + 6 * 256 + 128 }[end];
    if (end === 'refuse') expect(result).toMatchObject({ ok: false, error: { code: 'conflict', message: 'Final observation was refused' } });
    else expect(value(result)).toMatchObject({ kind: { expiry: 'expired', rollback: 'rollback', invalid: 'rollback', uncovered: 'unstable', cancel: 'canceled' }[end] });
    expect(samples).toBe(end === 'cancel' || end === 'refuse' ? 7 : 8);
    expect(writes).toBe(end === 'uncovered' ? 8 : 7);
    expect(proceed).not.toHaveBeenCalled();
    const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
    expect(stored.record.body.clockFloor).toBe(lastAttempted);
    expect(stored.record.body.state).toEqual(first.record.body.state);
  }));

  it.each([
    ['before the write', 'rollback'], ['before the write', 'stable'], ['at admission', 'rollback'], ['at admission', 'stable'],
  ] as const)('confirms a saveBefore expiry %s with a fresh sample after the observation write: %s', (stage, clock) => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const first = value(await createV7SeatRecord(directory, executor, now));
    const deadline = now + 2000;
    const samples = stage === 'before the write' ? [deadline] : [now, deadline];
    const opening = samples[0];
    const seat = createV7SeatSession(directory, first, () => samples.shift() ?? (clock === 'rollback' ? deadline - 1 : deadline));
    expect(seat.sample()).toBe(opening);
    const build = vi.fn(() => ({ ok: true, value: first.record.body.state }) as const);
    const result = await seat.saveBefore(build, v7EffectDeadline(deadline));
    expect(result).toMatchObject({ ok: false, error: { code: clock === 'rollback' ? 'conflict' : 'credential_expired' } });
    expect(samples).toEqual([]);
    expect(build).toHaveBeenCalledTimes(stage === 'before the write' ? 0 : 1);
    const stored = value(await loadV7Seat(join(directory, v7SeatFile)));
    expect(stored.record.body.clockFloor).toBe(deadline);
    expect(stored.record.body.state).toEqual(first.record.body.state);
  }));

  it('refuses impossible phase changes, forks, and generation exhaustion without writing a replacement', () => withDirectory(async (directory) => {
    const { executor, agent, roster, grant } = await fixture();
    const file = join(directory, v7SeatFile);
    expect(await createV7SeatRecord(directory, executor, Number.NaN)).toMatchObject(refusal);
    expect(await createV7SeatRecord(directory, executor, 0)).toMatchObject(refusal);
    expect(await createV7SeatRecord(directory, { ...executor, keys: { ...executor.keys, signing: agent.keys.signing } }, now)).toMatchObject(refusal);
    expect(await createV7SeatRecord(directory, { ...executor, keys: { ...executor.keys, recipient: agent.keys.recipient } }, now)).toMatchObject(refusal);
    await expect(readFile(file)).rejects.toMatchObject({ code: 'ENOENT' });
    const first = value(await createV7SeatRecord(directory, executor, now));
    expect(await restoreV7SeatRecord(directory, first, now)).toMatchObject(refusal);
    const stable = { phase: 'executor', staticObjectId: v7Nonce(), journal: null, outbox: [], grant, roster } as const;
    await expect(updateV7SeatRecord(directory, first, now, { ...stable, outbox: [], grant: {
      ...grant, body: { ...grant.body, header: { ...grant.body.header, epoch: 2 } },
    } })).resolves.toMatchObject(refusal);
    const second = value(await updateV7SeatRecord(directory, first, now, { ...stable, outbox: [] }));
    const before = await readFile(file);
    const invalidStates = [
      { phase: 'proposed' },
      { ...stable, outbox: [], staticObjectId: v7Nonce() },
      { ...stable, outbox: [], roster: { ...roster, agent: { ...roster.agent, body: { ...roster.agent.body, proposal: {
        ...agent.proposal, id: executor.proposal.id,
      } } } } },
      { ...stable, outbox: [], grant: { ...grant, body: { ...grant.body, header: { ...grant.body.header, profile: v7Nonce() } } } },
      { phase: 'agent', active: null, lastSigned: null, received: [], roster, grant },
    ] satisfies V7SeatBody['state'][];
    for (const invalid of invalidStates) {
      expect(await updateV7SeatRecord(directory, second, now, invalid)).toMatchObject(refusal);
      expect(await readFile(file)).toEqual(before);
    }
    const exhausted = signedRecord({ ...second.record.body, generation: Number.MAX_SAFE_INTEGER });
    await writeFile(file, v7CanonicalBytes(exhausted));
    const latest = value(await loadV7Seat(file));
    expect(await updateV7SeatRecord(directory, latest, now, second.record.body.state)).toMatchObject(refusal);
    expect(await readFile(file)).toEqual(Buffer.from(v7CanonicalBytes(exhausted)));
  }));

  it('only advances the observed handle, including when a write keeps the business payload and clock', () => withDirectory(async (directory) => {
    const { agent, grant, roster } = await fixture();
    const file = join(directory, v7SeatFile);
    const initial = value(await createV7SeatRecord(directory, agent, now));
    expect(initial.generation).toBe(1);
    expect(value(await loadV7Seat(file))).toEqual(initial);
    const phase = { phase: 'agent', active: null, lastSigned: null, received: [], roster, grant } as const;
    const enrolled = value(await updateV7SeatRecord(directory, initial, now, { ...phase, received: [] }));
    const same = value(await updateV7SeatRecord(directory, enrolled, now, enrolled.record.body.state));
    expect(same.record.body.state).toEqual(enrolled.record.body.state);
    expect(same.generation).toBe(enrolled.generation + 1);
    expect(same.pin).not.toBe(enrolled.pin);
    const latest = await readFile(file);
    expect(await checkV7Seat(directory, enrolled)).toMatchObject({ error: { code: 'conflict' } });
    expect(await updateV7SeatRecord(directory, enrolled, now, enrolled.record.body.state)).toMatchObject({ error: { code: 'conflict' } });
    expect(await updateV7SeatRecord(directory, same, now - 1, same.record.body.state)).toMatchObject(refusal);
    expect(await readFile(file)).toEqual(latest);
    expect(await readdir(directory)).toEqual([v7SeatFile]);
  }));

  it('uses the same refusal for absent, nonprivate, symlinked, legacy, and corrupt authority', () => withDirectory(async (directory) => {
    const { executor } = await fixture();
    const file = join(directory, v7SeatFile);
    expect(await loadV7Seat(file)).toMatchObject(refusal);
    const recorded = value(await createV7SeatRecord(directory, executor, now));
    const raw = await readFile(file);
    await chmod(file, 0o644);
    expect(await loadV7Seat(file)).toMatchObject(refusal);
    await rm(file);
    const other = join(directory, 'elsewhere');
    await writeFile(other, raw, { mode: 0o600 });
    await symlink(other, file);
    expect(await loadV7Seat(file)).toMatchObject(refusal);
    await rm(other);
    expect(await loadV7Seat(file)).toMatchObject(refusal);
    await rm(file);
    const fixtures = [
      { ...recorded.record, format: 0 },
      { ...recorded.record, body: { ...recorded.record.body, clockFloor: now + 1 } },
      { ...recorded.record, body: { ...recorded.record.body, identity: { proposal: executor.proposal, genesis: executor.genesis } } },
    ];
    for (const data of fixtures) {
      const bytes = Buffer.from(v7CanonicalBytes(data));
      await writeFile(file, bytes, { mode: 0o600 });
      expect(await loadV7Seat(file)).toMatchObject(refusal);
      expect(await createV7SeatRecord(directory, executor, now)).toMatchObject(refusal);
      expect(await readFile(file)).toEqual(bytes);
    }
  }));

  it('rejects authenticated but semantically inconsistent identities, export slots, and transitions', () => withDirectory(async (directory) => {
    const { agent, executor, roster, grant } = await fixture();
    const file = join(directory, v7SeatFile);
    const proposed = value(await createV7SeatRecord(directory, agent, now));
    const before: V7AgentSeat = { phase: 'agent', active: null, lastSigned: null, received: [], roster, grant };
    const enrolled = value(await updateV7SeatRecord(directory, proposed, now, before));
    const trust = v7ApprovalAuthority(roster, grant);
    const { tenant } = trust.coordinates;
    const signer = v7PrivateKey(tenant, 'agent-signing', agent.keys.signing, agent.proposal.signing);
    const audience = v7PublicKey(tenant, 'executor-recipient', executor.proposal.recipient);
    if (!signer || !audience) throw new Error('Missing fixture audiences');
    const job = v7Nonce();
    const deadline = grant.body.header.expiresAt;
    const intent = v7Sign('job-intent', tenant, { ...trust.request, job, purpose: 'synthetic seat fixture', args: {},
      operation: v7CompiledRead.operation, operationVersion: v7CompiledRead.operationVersion, projection: v7CompiledRead.projection,
      issuedAt: now, expiresAt: deadline }, signer);
    const mail = await sealV7Approval('intent', tenant, intent, signer, audience);
    const active = v7IntentExportSchema.parse({ path: join(directory, 'export.json'), mail, inputDigest: v7Nonce(),
      intent: { job, digest: v7SignedDigest(intent), authority: trust.request, issuedAt: now, expiresAt: deadline } });
    const pending: V7PreparedSeat = { phase: 'agent-export', before,
      base: { generation: enrolled.generation, clockFloor: now, pin: enrolled.pin },
      preparedAtGeneration: enrolled.generation + 1, target: { preparedAt: now, export: active } };
    const prepared = value(await updateV7SeatRecord(directory, enrolled, now, pending));
    expect(await updateV7SeatRecord(directory, prepared, now, { ...pending, target: { ...pending.target, preparedAt: now + 1 } }))
      .toMatchObject(refusal);
    const settled = value(await updateV7SeatRecord(directory, prepared, now, { ...before, active }));
    expect(await updateV7SeatRecord(directory, settled, now, { ...before, active: null })).toMatchObject(refusal);
    const body = settled.record.body;
    const pbody = prepared.record.body;
    const duplicate = { digest: v7Nonce(), deadline };
    const signed = { ...trust.request, job, intentId: mail.id, intentDigest: active.intent.digest,
      decisionId: v7Nonce(), sequence: 1, previous: null, signedAt: now, outcome: { status: 'denied' } } as const;
    const badProofs: V7SeatBody[] = [
      { ...body, clockFloor: now - 1 },
      { ...body, identity: executor },
      { ...body, identity: { ...agent, keys: { ...agent.keys, recipient: executor.keys.recipient } } },
      { ...body, identity: { ...agent, proposal: { ...agent.proposal, genesis: v7Nonce() } } },
      { ...body, identity: { ...agent, genesis: { ...agent.genesis, signature: Buffer.alloc(64).toString('base64url') } } },
      { ...body, state: { ...before, received: [duplicate, duplicate] } },
      { ...body, state: { ...before, active, lastSigned: signed } },
      { ...body, state: { ...before, lastSigned: { ...signed, signedAt: now + 1 } } },
      { ...body, state: { ...before, lastSigned: { ...signed, grant: v7Nonce() } } },
      { ...body, state: { ...before, active: { ...active, path: `${directory}/../unstable.json` } } },
      { ...body, state: { ...before, active: { ...active, intent: { ...active.intent, issuedAt: now + 1 } } } },
      { ...body, state: { ...before, active: { ...active, intent: { ...active.intent, expiresAt: now } } } },
      { ...body, state: { ...before, active: { ...active, intent: { ...active.intent, authority: { ...trust.request, owner: agent.proposal.id } } } } },
      { ...body, state: { ...before, active: { ...active, mail: { ...active.mail, payload: 'AA' } } } },
      { ...pbody, state: { ...pending, base: { ...pending.base, pin: v7Nonce() } } },
      { ...pbody, state: { ...pending, preparedAtGeneration: pbody.generation + 1 } },
      { ...pbody, generation: pbody.generation - 1 },
      { ...pbody, state: { ...pending, target: { ...pending.target, preparedAt: now + 1 } } },
      { ...pbody, state: { ...pending, target: { ...pending.target, export: { ...active,
        intent: { ...active.intent, authority: { ...trust.request, grant: v7Nonce() } } } } } },
    ];
    const pendingWith = (state: V7AgentSeat, clockFloor: number, target = pending.target): V7SeatBody => {
      const base = { identity: agent, generation: pending.base.generation, clockFloor, state };
      return { ...pbody, state: { ...pending, before: state, target,
        base: { ...pending.base, clockFloor, pin: v7Digest('executor-seat-state-pin', { kind: 'executor-seat-state', format: v7SeatFormat, body: base }) } } };
    };
    badProofs.push(pendingWith(before, now - 1), pendingWith(before, now + 1), pendingWith({ ...before, active }, now),
      pendingWith({ ...before, received: [duplicate, duplicate] }, now));
    for (const invalid of badProofs) {
      const bytes = Buffer.from(v7CanonicalBytes(signedRecord(invalid)));
      await writeFile(file, bytes);
      expect(await loadV7Seat(file)).toMatchObject(refusal);
      expect(await readFile(file)).toEqual(bytes);
    }
  }));

  it('fits maximal stored envelope shapes without enlarging the wire parser bound', async () => {
    const { executor, grant, roster } = await fixture();
    const { request } = v7ApprovalAuthority(roster, grant);
    const digest = Buffer.alloc(32).toString('base64url');
    const signature = Buffer.alloc(64).toString('base64url');
    const mail = { format: 7, id: digest, payload: Buffer.alloc(v7MailboxLimits.recordBytes).toString('base64url') } as const;
    const binding = { ...request, job: digest, intentId: digest, intentDigest: digest, reviewId: digest,
      effectDigest: digest, stateDigest: digest, nonce: digest, issuedAt: now, expiresAt: now + 1 };
    const receipt = { ...mail, kind: 'receipt', payload: Buffer.alloc(4096).toString('base64url') } as const;
    const shaped = v7SeatSchema.parse({ format: v7SeatFormat, kind: 'executor-seat-state', signature, body: {
      identity: executor, generation: 1, clockFloor: now, state: { phase: 'executor', grant, roster, staticObjectId: digest,
        journal: { format: 8, intent: { ...mail, kind: 'intent' }, job: digest, expiresAt: now + 1,
          challenge: { binding, mail: { ...mail, kind: 'challenge' } },
          decision: { id: digest, recordDigest: digest, phase: 'finished', receipt: { ...mail, kind: 'receipt' } } },
        outbox: Array.from({ length: 4 }, () => ({ decisionId: digest, decisionDigest: digest, binding, deadline: now + 1, receipt })),
      },
    } });
    const bytes = v7CanonicalBytes(shaped);
    expect(bytes.byteLength).toBeLessThan(v7MaxSeatBytes);
    expect(value(parseV7Canonical(v7SeatSchema, bytes, v7MaxSeatBytes))).toEqual(shaped);
    expect(parseV7Wire(v7SeatSchema, bytes).ok).toBe(false);
  });

  it('restores a settled executor with an advanced generation and floor on the first write', () => withDirectory(async (source) => {
    await withDirectory(async (destination) => {
      const { executor, grant, roster } = await fixture();
      const proposed = value(await createV7SeatRecord(source, executor, now));
      const known = value(await updateV7SeatRecord(source, proposed, now,
        { phase: 'executor', staticObjectId: null, journal: null, outbox: [], grant, roster }));
      const restored = value(await restoreV7SeatRecord(destination, known, now + 1));
      const record = v7SeatSchema.parse(JSON.parse(await readFile(join(destination, v7SeatFile), 'utf8')));
      expect(record).toEqual(restored.record);
      expect(record.body).toEqual({ ...known.record.body, generation: known.generation + 1, clockFloor: now + 1 });
      expect(await restoreV7SeatRecord(destination, known, now)).toMatchObject({ error: { code: 'conflict' } });
    });
  }));
});

const fixedPermit = (clockFloor: number) => sealV7EffectPermit({ pin: 'pin', generation: 1, clockFloor });
const writeRefused = err(conflict('Observation write was refused'));

const driftingClock = (onSample: (count: number) => void = () => undefined) => {
  let samples = 0;
  const sample = vi.fn(() => {
    samples += 1;
    onSample(samples);
    return now + samples * 256;
  });
  return { sample, count: () => samples };
};

const uncoveredCommit = (session: ReturnType<typeof createV7SeatSession>, fail?: number) => {
  let writes = 0;
  const commit = vi.fn<V7EffectObservation>(async (observed, coverThrough) => {
    writes += 1;
    return writes === fail ? writeRefused : session.commitObservation(observed, coverThrough);
  });
  return { commit, count: () => writes };
};

const withRegisteredSeat = (test: (session: ReturnType<typeof createV7SeatSession>) => Promise<void>) => withDirectory(async (directory) => {
  const { executor } = await fixture();
  const first = value(await createV7SeatRecord(directory, executor, now));
  await test(createV7SeatSession(directory, first, () => now));
});

describe('bounded effect issue without a seat file', () => {
  it('stops before the final observation write when cancellation lands after the last uncovered sample', () => withRegisteredSeat(async (session) => {
    const controller = new AbortController();
    const { sample } = driftingClock();
    const { commit, count } = uncoveredCommit(session);
    let checks = 0;
    vi.spyOn(controller.signal, 'aborted', 'get').mockImplementation(() => ++checks > 19);
    const proceed = vi.fn();
    expect(await issueV7Effect(sample, commit, v7EffectDeadline(now + 60_000), proceed, controller.signal))
      .toEqual(ok({ kind: 'canceled' }));
    expect(count()).toBe(6);
    expect(proceed).not.toHaveBeenCalled();
  }));

  it('reports cancellation seen at the final sample without another write', () => withRegisteredSeat(async (session) => {
    const controller = new AbortController();
    const { sample } = driftingClock((count) => {
      if (count === 8) controller.abort();
    });
    const { commit, count } = uncoveredCommit(session);
    const proceed = vi.fn();
    expect(await issueV7Effect(sample, commit, v7EffectDeadline(now + 60_000), proceed, controller.signal))
      .toEqual(ok({ kind: 'canceled' }));
    expect(count()).toBe(7);
    expect(proceed).not.toHaveBeenCalled();
  }));

  it('returns the refusal of the closing observation write instead of an unstable permit', () => withRegisteredSeat(async (session) => {
    const { sample } = driftingClock();
    const { commit, count } = uncoveredCommit(session, 8);
    const proceed = vi.fn();
    expect(await issueV7Effect(sample, commit, v7EffectDeadline(now + 60_000), proceed)).toEqual(writeRefused);
    expect(count()).toBe(8);
    expect(proceed).not.toHaveBeenCalled();
  }));

  it('refuses a permit the runtime never registered and issues nothing', async () => {
    const commit = vi.fn<V7EffectObservation>((observed, coverThrough) => Promise.resolve(ok(fixedPermit(coverThrough ?? observed ?? now))));
    const proceed = vi.fn();
    expect(await issueV7Effect(() => now, commit, v7EffectDeadline(now + 60_000), proceed))
      .toEqual(err(conflict('Local v7 clock would roll back')));
    expect(proceed).not.toHaveBeenCalled();
  });
});

describe('refusal finalization', () => {
  const failure = () => err(conflict('Effect refused'));

  it('records a later sample before refusing and returns a refused record write', async () => {
    const commit = vi.fn<(observed?: number) => Promise<Result<V7EffectPermit, AppError>>>()
      .mockResolvedValueOnce(ok(fixedPermit(now)))
      .mockResolvedValueOnce(writeRefused);
    expect(await finalizeV7Refusal(() => now + 1, commit, failure)).toEqual(writeRefused);
    expect(commit).toHaveBeenLastCalledWith(now + 1);
  });

  it('refuses on a missing clock and skips a second write for a covered sample', async () => {
    const commit = vi.fn<(observed?: number) => Promise<Result<V7EffectPermit, AppError>>>(() => Promise.resolve(ok(fixedPermit(now))));
    expect(await finalizeV7Refusal(() => undefined, commit, failure))
      .toEqual(err(conflict('Local v7 clock would roll back')));
    expect(await finalizeV7Refusal(() => now, commit, failure)).toEqual(failure());
    expect(commit).toHaveBeenCalledTimes(2);
    commit.mockResolvedValueOnce(writeRefused);
    expect(await finalizeV7Refusal(() => now, commit, failure)).toEqual(writeRefused);
  });
});
