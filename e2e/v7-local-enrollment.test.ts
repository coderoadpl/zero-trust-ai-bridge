import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { lstatSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp, open, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it, vi } from 'vitest';

import * as credentials from '../adapters/crypto/v7-credentials.ts';
import * as hpke from '../adapters/crypto/v7-hpke.ts';
import * as store from '../adapters/crypto/v7-local-store.ts';
import * as effectRuntime from '../adapters/v7-executor/effect-runtime.ts';
import { v7ChallengeSchema, v7GenesisSchema, v7GrantSchema, v7OwnerFixtureSchema, v7PendingChallengeSchema } from '../core/contract/v7-enrollment.ts';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { conflict } from '#core/domain/errors.ts';
import { err } from '#core/domain/result.ts';

import { v7SeatFile, v7SeatSchema } from '../core/contract/v7-seat.ts';
import { v7CanonicalBytes } from '../core/contract/v7-wire.ts';

import { runCommand } from './v7-command.ts';
import { runV7Owner } from '../apps/owner/src/command.ts';

vi.mock('node:fs', { spy: true });
vi.mock('node:fs/promises', { spy: true });

const executorMain = fileURLToPath(new URL('../apps/executor/src/main.ts', import.meta.url));
const ownerMain = fileURLToPath(new URL('../apps/owner/src/main.ts', import.meta.url));
const capture = async (run: typeof runV7Owner, args: string[], clock?: () => number) => {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const code = await run(args, (status) => stdout.push(status), (status) => stderr.push(status), clock);
  return { code, out: stdout.join('').trimEnd(), err: stderr.join('').trimEnd() };
};
const nativeExecutor = (time: number, ...args: string[]) => {
  const clock = `data:text/javascript,Date.now=()=>${time}`;
  const result = spawnSync(process.execPath, ['--import', clock, executorMain, ...args], { encoding: 'utf8', timeout: 5000 });
  return { code: result.status, out: result.stdout.trimEnd(), err: result.stderr.trimEnd() };
};
const own = (...args: string[]) => capture(runV7Owner, args);
const dev = (...args: string[]) => capture(runCommand, args);
const status = async (action: ReturnType<typeof own>, suffix: string) => {
  const result = await action;
  expect(result.code, result.err).toBe(0);
  expect(result.err).toBe('');
  expect(result.out).toContain(suffix);
  return result.out.slice(result.out.lastIndexOf(suffix) + suffix.length);
};

const invalidPin = 'A'.repeat(43);
const seatInvalid = 'executor: approval_invalid\nInvalid local v7 approval state; re-enroll with fresh state';
const seatPath = (directory: string) => join(directory, v7SeatFile);
const readSeat = async (directory: string) => v7SeatSchema.parse(JSON.parse(await readFile(seatPath(directory), 'utf8')));


const enroll = async (root: string, owner: string, genesis: string, role: 'executor' | 'agent', kit: string, backup: string) => {
  const at = Date.now();
  const ownerAt = (...args: string[]) => capture(runV7Owner, args, () => at);
  const deviceAt = (...args: string[]) => capture(runCommand, args, () => at);
  const directory = join(root, role);
  const proposal = await status(deviceAt('propose', role, directory, join(owner, 'genesis.json'), genesis), 'proposal=');
  const proposalFile = join(directory, 'proposal.json');
  const challengeFile = join(owner, `${role}-challenge.json`);
  const proofFile = join(directory, 'proof.json');
  const certification = role === 'executor' ? ['certify-executor', owner, proofFile, kit, backup] :
    ['certify-agent', owner, proofFile];
  expect((await ownerAt(...certification)).err).toBe('owner: validation');
  expect((await ownerAt('challenge', owner, proposalFile, invalidPin)).err).toBe('owner: forbidden');
  expect((await deviceAt('prove', directory, challengeFile)).err).toBe('executor: validation');
  await status(ownerAt('challenge', owner, proposalFile, proposal), `challenge=${role}`);
  expect((await ownerAt(...certification)).err).toBe('owner: validation');
  await status(deviceAt('prove', directory, challengeFile), `proof=${role}`);
  if (role === 'executor') {
    const pending = v7PendingChallengeSchema.parse(JSON.parse(await readFile(join(owner, 'executor-pending.json'), 'utf8')));
    const { issuedAt, expiresAt } = pending.challenge.body.context;
    let current = issuedAt;
    const verify = credentials.v7Verify;
    const duringProofVerification = vi.spyOn(credentials, 'v7Verify').mockImplementation((...args) => {
      const verified = verify(...args);
      if (args[0].kind === 'enrollment-proof') current = expiresAt;
      return verified;
    });
    try {
      const result = await capture(runV7Owner, certification, () => current);
      expect(current).toBe(expiresAt);
      expect(result.err).toBe('owner: forbidden');
      await expect(stat(join(owner, 'executor-certificate.json'))).rejects.toMatchObject({ code: 'ENOENT' });
    } finally {
      duringProofVerification.mockRestore();
    }
    expect((await ownerAt('certify-executor', owner, proofFile, join(root, 'missing-kit.json'), backup)).err).toBe('owner: validation');
  } else {
    expect((await deviceAt('prove', directory, join(owner, 'executor-challenge.json'))).err).toBe('executor: forbidden');
    expect((await ownerAt('certify-agent', owner, join(root, 'executor', 'proof.json'))).err).toBe('owner: forbidden');
  }
  await status(ownerAt(...certification), `certified=${role}`);
  expect((await ownerAt(...certification)).err).toBe('owner: forbidden');
  expect((await ownerAt('challenge', owner, proposalFile, proposal)).err).toBe('owner: forbidden');
  return directory;
};

const initialize = async (root: string) => {
  const owner = join(root, 'owner');
  const offline = join(root, 'offline');
  const genesis = await status(own('init', owner, offline), 'genesis=');
  const kit = join(offline, 'kit.json');
  const backup = join(owner, 'backup.json');
  const executor = await enroll(root, owner, genesis, 'executor', kit, backup);
  await enroll(root, owner, genesis, 'agent', kit, backup);
  return { owner, executor, genesis, roster: join(owner, 'roster.json'), grant: join(owner, 'grant.json') };
};

const readGrant = async (file: string) => v7GrantSchema.parse(JSON.parse(await readFile(file, 'utf8')));

describe('local v7 console', () => {
  it('republishes the exact proposed identity without reusing an enrolled or malformed seat', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proposal-retry-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const genesis = await status(own('init', owner, join(root, 'offline')), 'genesis=');
      const file = join(owner, 'genesis.json');
      const args = ['propose', 'agent', seat, file, genesis];
      const at = (time: number, override = args) => capture(runCommand, override, () => time);
      const issuedAt = v7GenesisSchema.parse(JSON.parse(await readFile(file, 'utf8'))).body.issuedAt;
      const outputFailure = vi.spyOn(store, 'publishV7Bytes').mockResolvedValueOnce(err(conflict('injected output collision')));
      try {
        expect((await at(issuedAt)).err).toBe('executor: conflict');
      } finally { outputFailure.mockRestore(); }
      const afterCollision = await readSeat(seat);
      expect(afterCollision.body.clockFloor).toBe(issuedAt);
      const proposal = await status(at(afterCollision.body.clockFloor), 'proposal=');
      const stored = await readSeat(seat);
      expect(stored).toEqual(afterCollision);
      const output = join(seat, 'proposal.json');
      const bytes = await readFile(output);
      await rename(output, join(root, 'original-proposal'));
      const createRace = vi.spyOn(store, 'v7PathExists').mockResolvedValueOnce(false);
      try {
        expect(await at(stored.body.clockFloor)).toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '' });
        await expect(stat(output)).rejects.toMatchObject({ code: 'ENOENT' });
        expect(await readSeat(seat)).toEqual(stored);
      } finally { createRace.mockRestore(); }
      expect(await status(at(stored.body.clockFloor), 'proposal=')).toBe(proposal);
      expect(await readFile(output)).toEqual(bytes);
      expect(await readSeat(seat)).toEqual(stored);
      expect((await at(stored.body.clockFloor - 1)).err).toBe('executor: conflict');
      expect((await at(stored.body.clockFloor, ['propose', 'executor', seat, file, genesis])).err).toBe('executor: forbidden');
      expect((await at(stored.body.identity.genesis.body.expiresAt)).err).toBe('executor: forbidden');
      expect(await readFile(output)).toEqual(bytes);
      await writeFile(seatPath(seat), v7CanonicalBytes({ kind: 'obsolete-state' }));
      const refused = await capture(runCommand, args, () => { throw new Error('Invalid state reached the clock'); });
      expect(refused.err).toBe(seatInvalid);
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it.each(['rollback', 'stable'] as const)('confirms expiry after persisting the authentic enrollment challenge time: %s', async (mode) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proof-expiry-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const pin = await status(own('init', owner, join(root, 'offline')), 'genesis=');
      const proposal = await status(dev('propose', 'agent', seat, join(owner, 'genesis.json'), pin), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(own('challenge', owner, join(seat, 'proposal.json'), proposal), 'challenge=');
      const before = await readSeat(seat);
      const deadline = v7ChallengeSchema.parse(JSON.parse(await readFile(challenge, 'utf8'))).body.context.expiresAt;
      let now = deadline;
      const original = store.replaceV7Bytes;
      const durable = vi.spyOn(store, 'replaceV7Bytes').mockImplementation(async (...args) => {
        const saved = await original(...args);
        if (saved.ok && args[0] === seat && mode === 'rollback') now = deadline - 1;
        return saved;
      });
      try {
        const result = await capture(runCommand, ['prove', seat, challenge], () => now);
        expect(result).toMatchObject({ out: '', err: mode === 'rollback' ? 'executor: conflict' : 'executor: credential_expired' });
        await expect(stat(join(seat, 'proof.json'))).rejects.toMatchObject({ code: 'ENOENT' });
        expect((await readSeat(seat)).body).toMatchObject({ clockFloor: deadline, state: before.body.state });
      } finally { durable.mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('withholds a proof line whose challenge expires between confirmation and emission', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proof-emission-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const pin = await status(own('init', owner, join(root, 'offline')), 'genesis=');
      const proposal = await status(dev('propose', 'agent', seat, join(owner, 'genesis.json'), pin), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(own('challenge', owner, join(seat, 'proposal.json'), proposal), 'challenge=');
      const deadline = v7ChallengeSchema.parse(JSON.parse(await readFile(challenge, 'utf8'))).body.context.expiresAt;
      await effectRuntime.afterV7ForecastHorizon();
      let now = Date.now();
      const confirm = effectRuntime.confirmV7SeatStatus;
      const planted = vi.spyOn(effectRuntime, 'confirmV7SeatStatus').mockImplementation((gate, format, output) => confirm(gate, (permit) => {
        const line = format(permit);
        now = deadline + 3;
        return line;
      }, output));
      try {
        const out: string[] = [];
        const errors: string[] = [];
        const code = await runCommand(['prove', seat, challenge], (line) => out.push(line), (line) => errors.push(line), () => now);
        expect({ code, out: out.join(''), err: errors.join('') })
          .toEqual({ code: EXIT_CODE_BY_ERROR_CODE.credential_expired, out: '', err: 'executor: credential_expired\n' });
        expect(planted).toHaveBeenCalledOnce();
      } finally { planted.mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('refuses the proposal of a fresh mkdir loser without adopting a lower clock floor', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proposal-mkdir-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const pin = await status(own('init', owner, join(root, 'offline')), 'genesis=');
      const file = join(owner, 'genesis.json');
      const { body: { issuedAt } } = v7GenesisSchema.parse(JSON.parse(await readFile(file, 'utf8')));
      const args = ['propose', 'executor', seat, file, pin];
      const published = join(seat, 'proposal.json');
      let now = issuedAt + 2;
      const create = store.createV7Directory;
      const raced = vi.spyOn(store, 'createV7Directory').mockImplementationOnce(async (path) => {
        expect(path).toBe(seat);
        await status(capture(runCommand, args, () => issuedAt), 'proposal=');
        expect((await readSeat(seat)).body.clockFloor).toBe(issuedAt);
        await rename(published, join(root, 'winning-proposal'));
        now--;
        return create(path);
      });
      try {
        const lost = await capture(runCommand, args, () => now);
        expect(raced).toHaveBeenCalled();
        expect(lost).toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '' });
        expect((await readSeat(seat)).body.clockFloor).toBe(issuedAt);
        await expect(stat(published)).rejects.toMatchObject({ code: 'ENOENT' });
        await status(capture(runCommand, args, () => now), 'proposal=');
        expect(await readFile(published)).toEqual(await readFile(join(root, 'winning-proposal')));
      } finally { raced.mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('samples the proposal deadline after the last file metadata check', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-output-result-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const pin = await status(own('init', owner, join(root, 'offline')), 'genesis=');
      const file = join(owner, 'genesis.json');
      const { body: { issuedAt, expiresAt } } = v7GenesisSchema.parse(JSON.parse(await readFile(file, 'utf8')));
      const published = join(seat, 'proposal.json');
      const fs = await vi.importActual<{ lstatSync: typeof lstatSync }>('node:fs');
      let now = issuedAt;
      let checks = 0;
      vi.mocked(lstatSync).mockImplementation((...args) => {
        const checked = fs.lstatSync(...args);
        if (args[0] === published && ++checks === 2) now = expiresAt;
        return checked;
      });
      try {
        const result = await capture(runCommand, ['propose', 'executor', seat, file, pin], () => now);
        expect(checks).toBeGreaterThanOrEqual(2);
        expect((await stat(published)).isFile()).toBe(true);
        expect(result).toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.credential_expired, out: '' });
        expect((await readSeat(seat)).body.clockFloor).toBe(expiresAt);
      } finally { vi.mocked(lstatSync).mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it.each(['unchanged', 'removed', 'replaced'] as const)('checks the name of the renamed proof before success: %s', async (change) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proof-identity-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const at = Date.now();
      const pin = await status(capture(runV7Owner, ['init', owner, join(root, 'offline')], () => at), 'genesis=');
      const proposal = await status(capture(runCommand, ['propose', 'agent', seat, join(owner, 'genesis.json'), pin], () => at), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(capture(runV7Owner, ['challenge', owner, join(seat, 'proposal.json'), proposal], () => at), 'challenge=');
      const proof = join(seat, 'proof.json');
      const fs = await vi.importActual<{ rename: typeof rename }>('node:fs/promises');
      let moved = 0;
      vi.mocked(rename).mockImplementation(async (from, to) => {
        await fs.rename(from, to);
        if (to !== proof) return;
        moved++;
        if (change !== 'unchanged') {
          const original = join(root, 'original-proof');
          await fs.rename(proof, original);
          if (change === 'replaced') await copyFile(original, proof);
        }
      });
      try {
        const result = await capture(runCommand, ['prove', seat, challenge], () => at);
        expect(moved, result.err).toBe(1);
        expect(result).toMatchObject(change === 'unchanged' ? { code: 0, out: 'proof=agent' } :
          { code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '' });
      } finally { vi.mocked(rename).mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it.each(['same size', 'truncated'] as const)('refuses changed proof bytes on the staged inode before its first stat: %s', async (change) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proof-content-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const at = Date.now();
      const pin = await status(capture(runV7Owner, ['init', owner, join(root, 'offline')], () => at), 'genesis=');
      const proposal = await status(capture(runCommand, ['propose', 'agent', seat, join(owner, 'genesis.json'), pin], () => at), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(capture(runV7Owner, ['challenge', owner, join(seat, 'proposal.json'), proposal], () => at), 'challenge=');
      const fs = await vi.importActual<{ open: typeof open; writeFile: typeof writeFile }>('node:fs/promises');
      let changed = 0;
      vi.mocked(open).mockImplementation(async (path, flags, mode) => {
        const handle = await fs.open(path, flags, mode);
        if (typeof path === 'string' && path.startsWith(join(seat, '.pending-'))) {
          const sync = handle.sync.bind(handle);
          vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
            await sync();
            const bytes = await readFile(path);
            bytes[0] = 0;
            await fs.writeFile(path, change === 'same size' ? bytes : bytes.subarray(0, 1));
            changed++;
          });
        }
        return handle;
      });
      try {
        expect(await capture(runCommand, ['prove', seat, challenge], () => at))
          .toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '' });
        expect(changed).toBe(1);
        await expect(stat(join(seat, 'proof.json'))).rejects.toMatchObject({ code: 'ENOENT' });
      } finally { vi.mocked(open).mockRestore(); }
      await status(capture(runCommand, ['prove', seat, challenge], () => at), 'proof=agent');
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('preserves the prior proof when the final staging stat reaches the proof deadline', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proof-stat-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const at = Date.now();
      const pin = await status(capture(runV7Owner, ['init', owner, join(root, 'offline')], () => at), 'genesis=');
      const proposal = await status(capture(runCommand, ['propose', 'agent', seat, join(owner, 'genesis.json'), pin], () => at), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(capture(runV7Owner, ['challenge', owner, join(seat, 'proposal.json'), proposal], () => at), 'challenge=');
      const command = ['prove', seat, challenge];
      await status(capture(runCommand, command, () => at), 'proof=agent');
      const proof = join(seat, 'proof.json');
      const before = await readFile(proof);
      const deadline = v7ChallengeSchema.parse(JSON.parse(await readFile(challenge, 'utf8'))).body.context.expiresAt;
      const fs = await vi.importActual<{ lstatSync: typeof lstatSync }>('node:fs');
      let now = deadline - 1;
      let checked = false;
      const metadata = vi.mocked(lstatSync).mockImplementation((...args) => {
        const info = fs.lstatSync(...args);
        if (typeof args[0] === 'string' && args[0].startsWith(join(seat, '.pending-'))) {
          now = deadline;
          checked = true;
        }
        return info;
      });
      const renamed = vi.mocked(rename);
      renamed.mockClear();
      try {
        expect(await capture(runCommand, command, () => now)).toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.credential_expired, out: '' });
        expect(checked).toBe(true);
        expect(renamed.mock.calls.filter(([, target]) => target === proof)).toEqual([]);
        expect(await readFile(proof)).toEqual(before);
      } finally { metadata.mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it.each(['content', 'identity'] as const)('preserves the prior proof when staged %s changes during final admission', async (change) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proof-at-issue-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const at = Date.now();
      const clock = () => at;
      const pin = await status(capture(runV7Owner, ['init', owner, join(root, 'offline')], clock), 'genesis=');
      const proposal = await status(capture(runCommand, ['propose', 'agent', seat, join(owner, 'genesis.json'), pin], clock), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(capture(runV7Owner, ['challenge', owner, join(seat, 'proposal.json'), proposal], clock), 'challenge=');
      const command = ['prove', seat, challenge];
      await status(capture(runCommand, command, clock), 'proof=agent');
      const proof = join(seat, 'proof.json');
      const before = await readFile(proof);
      const fs = await vi.importActual<{
        open: typeof open; rename: typeof rename; copyFile: typeof copyFile; readFile: typeof readFile; writeFile: typeof writeFile;
      }>('node:fs/promises');
      let checked: string | undefined;
      let changed = false;
      vi.mocked(open).mockImplementation(async (path, flags, mode) => {
        const handle = await fs.open(path, flags, mode);
        if (typeof path === 'string' && path.startsWith(join(seat, '.pending-')) && flags === 'wx+') {
          const sync = handle.sync.bind(handle);
          vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
            await sync();
            checked = path;
          });
        }
        if (path === seatPath(seat) && checked && !changed) {
          changed = true;
          if (change === 'identity') {
            const parked = join(root, 'staged-proof');
            await fs.rename(checked, parked);
            await fs.copyFile(parked, checked);
          } else {
            const candidate = await fs.readFile(checked);
            candidate[0] = 0;
            await fs.writeFile(checked, candidate);
          }
        }
        return handle;
      });
      const renamed = vi.mocked(rename);
      renamed.mockClear();
      try {
        expect(await capture(runCommand, command, clock)).toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, out: '' });
        expect(changed).toBe(true);
        expect(await readFile(proof)).toEqual(before);
        expect(renamed.mock.calls.filter(([, target]) => target === proof)).toEqual([]);
      } finally { vi.mocked(open).mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('keeps the previous enrollment proof when the final handle check fails after temp fsync', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-proof-check-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const pin = await status(own('init', owner, join(root, 'offline')), 'genesis=');
      const proposal = await status(dev('propose', 'agent', seat, join(owner, 'genesis.json'), pin), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(own('challenge', owner, join(seat, 'proposal.json'), proposal), 'challenge=');
      await status(dev('prove', seat, challenge), 'proof=agent');
      const proof = join(seat, 'proof.json');
      const before = await readFile(proof);
      const at = (await readSeat(seat)).body.clockFloor;
      const parked = join(root, 'parked-seat');
      const originalFs = await vi.importActual<{ open: typeof open }>('node:fs/promises');
      let prepared = false;
      vi.mocked(open).mockImplementation(async (path, flags, mode) => {
        const handle = await originalFs.open(path, flags, mode);
        if (typeof path === 'string' && path.startsWith(join(seat, '.pending-')) && (flags === 'wx' || flags === 'wx+')) {
          const sync = handle.sync.bind(handle);
          vi.spyOn(handle, 'sync').mockImplementationOnce(async () => {
            await sync();
            await rename(seatPath(seat), parked);
            prepared = true;
          });
        }
        return handle;
      });
      try {
        expect(await capture(runCommand, ['prove', seat, challenge], () => at)).toMatchObject({ out: '', err: seatInvalid });
        expect(prepared).toBe(true);
        expect(await readFile(proof)).toEqual(before);
      } finally { vi.mocked(open).mockRestore(); }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('reports a storage refusal without exporting proposal or proof or advancing an enrolled clock', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-enrollment-storage-'));
    try {
      const owner = join(root, 'owner');
      const seat = join(root, 'seat');
      const proposed = join(root, 'proposal-refused');
      const pin = await status(own('init', owner, join(root, 'offline')), 'genesis=');
      const file = join(owner, 'genesis.json');
      const failure = () => vi.spyOn(store, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('injected seat write failure')));
      const rejectProposal = failure();
      try {
        expect(await dev('propose', 'agent', proposed, file, pin)).toMatchObject({ out: '', err: 'executor: conflict' });
      } finally { rejectProposal.mockRestore(); }
      await expect(stat(seatPath(proposed))).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(stat(join(proposed, 'proposal.json'))).rejects.toMatchObject({ code: 'ENOENT' });
      const proposal = await status(dev('propose', 'agent', seat, file, pin), 'proposal=');
      const challenge = join(owner, 'agent-challenge.json');
      await status(own('challenge', owner, join(seat, 'proposal.json'), proposal), 'challenge=');
      const before = await readSeat(seat);
      const now = before.body.clockFloor;
      const rejectProof = failure();
      try {
        const result = await capture(runCommand, ['prove', seat, challenge], () => now + 10_000);
        expect(result).toMatchObject({ out: '', err: 'executor: conflict' });
      } finally { rejectProof.mockRestore(); }
      for (const badSample of [Number.NaN, now - 1]) {
        expect(await capture(runCommand, ['prove', seat, challenge], () => badSample))
          .toMatchObject({ out: '', err: 'executor: conflict' });
        await expect(stat(join(seat, 'proof.json'))).rejects.toMatchObject({ code: 'ENOENT' });
        expect(await readSeat(seat)).toEqual(before);
      }
      const challengeIssuedAt = v7ChallengeSchema.parse(JSON.parse(await readFile(challenge, 'utf8'))).body.context.issuedAt;
      const valid = Math.max(challengeIssuedAt, now + 1);
      let first = true;
      expect(await capture(runCommand, ['prove', seat, challenge], () => {
        if (!first) return Number.NaN;
        first = false;
        return valid;
      })).toMatchObject({ out: '', err: 'executor: conflict' });
      await expect(stat(join(seat, 'proof.json'))).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await readSeat(seat)).body.clockFloor).toBe(valid);
      await status(dev('prove', seat, challenge), 'proof=agent');
      const fixtureRoot = join(root, 'enrolled-fixture');
      await mkdir(fixtureRoot, { mode: 0o700 });
      const fixture = await initialize(fixtureRoot);
      const initial = await status(own('issue', fixture.owner, 'software-fixture'), 'grant=');
      const { issuedAt, expiresAt } = (await readGrant(fixture.grant)).body.header;
      const accept = ['accept', fixture.executor, fixture.roster, fixture.grant, initial];
      const at = (time: number, args: string[]) => capture(runCommand, args, () => time);
      const rejectExpiry = failure();
      try {
        expect(await at(expiresAt, accept)).toMatchObject({ out: '', err: 'executor: conflict' });
      } finally { rejectExpiry.mockRestore(); }
      expect(await at(0, accept)).toMatchObject({ out: '', err: 'executor: conflict' });
      const rejectAccept = failure();
      try {
        expect(await at(issuedAt, accept)).toMatchObject({ out: '', err: 'executor: conflict' });
      } finally { rejectAccept.mockRestore(); }
      const open = ['open', fixture.executor];
      await status(at(issuedAt, accept), 'epoch=1 checkpoint=');
      expect(await at(issuedAt, ['prove', fixture.executor, challenge])).toMatchObject({ out: '', err: 'executor: forbidden' });
      expect(await at(issuedAt - 1, open)).toMatchObject({ out: '', err: 'executor: conflict' });
      const rejectOpen = failure();
      try {
        expect(await at(issuedAt + 1, open)).toMatchObject({ out: '', err: 'executor: conflict' });
      } finally { rejectOpen.mockRestore(); }
      expect((await readSeat(fixture.executor)).body.clockFloor).toBe(issuedAt);
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('defers authenticated enrollment inputs until their exact signed lower bounds', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-future-enrollment-'));
    try {
      const issuer = join(root, 'challenge-issuer');
      const genesis = await status(own('init', issuer, join(root, 'challenge-offline')), 'genesis=');
      const seat = join(root, 'future-proposal');
      const base = Date.now();
      const local = (at: number, ...args: string[]) => capture(runCommand, args, () => at);
      const proposal = await status(local(base, 'propose', 'executor', seat, join(issuer, 'genesis.json'), genesis), 'proposal=');
      const begins = base + 10;
      await status(capture(runV7Owner, ['challenge', issuer, join(seat, 'proposal.json'), proposal], () => begins), 'challenge=executor');
      const challenge = join(issuer, 'executor-challenge.json');
      expect((await local(begins - 1, 'prove', seat, challenge)).err).toBe('executor: conflict');
      expect((await readSeat(seat)).body.clockFloor).toBe(begins - 1);
      await expect(readFile(join(seat, 'proof.json'))).rejects.toMatchObject({ code: 'ENOENT' });
      await status(local(begins, 'prove', seat, challenge), 'proof=executor');
      const fixture = join(root, 'grant-fixture');
      await mkdir(fixture, { mode: 0o700 });
      const { owner, executor, roster, grant } = await initialize(fixture);
      const grantStart = Date.now() + 50;
      const pin = await status(capture(runV7Owner, ['issue', owner, 'software-fixture'], () => grantStart), 'grant=');
      expect((await local(grantStart - 1, 'accept', executor, roster, grant, pin)).err).toBe('executor: conflict');
      expect((await readSeat(executor)).body).toMatchObject({ clockFloor: grantStart - 1, state: { phase: 'proposed' } });
      await status(local(grantStart, 'accept', executor, roster, grant, pin), 'epoch=1 checkpoint=');
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('initializes a kit, enrolls both roles, persists a monotone grant and restores only with the current independent pin', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-console-'));
    try {
      const owner = join(root, 'owner');
      const offline = join(root, 'offline');
      const kit = join(offline, 'kit.json');
      const backup = join(owner, 'backup.json');
      const genesis = await status(own('init', owner, offline), 'genesis=');
      expect((await own('issue', owner, 'software-fixture')).err).toBe('owner: validation');
      expect((await dev('propose', 'executor', join(root, 'wrong-genesis'), join(owner, 'genesis.json'), invalidPin)).err).toBe('executor: forbidden');
      await status(own('verify-kit', join(owner, 'genesis.json'), kit, backup), 'kit=verified');
      const native = spawnSync(process.execPath, [ownerMain, 'verify-kit', join(owner, 'genesis.json'), kit, backup], { encoding: 'utf8', timeout: 5000 });
      expect([native.status, native.stdout, native.stderr]).toEqual([0, 'kit=verified\n', '']);
      const executor = await enroll(root, owner, genesis, 'executor', kit, backup);
      expect((await dev('open', executor)).err).toBe('executor: forbidden');
      expect((await own('issue', owner, 'software-fixture')).err).toBe('owner: validation');
      const agent = await enroll(root, owner, genesis, 'agent', kit, backup);
      const rosterFile = join(owner, 'roster.json');
      const grantFile = join(owner, 'grant.json');
      const grant = await status(own('issue', owner, 'software-fixture'), 'grant=');
      expect((await dev('accept', executor, rosterFile, grantFile)).err).toBe('executor: forbidden');
      expect((await dev('accept', executor, join(owner, 'absent-roster.json'), grantFile, grant)).err).toBe('executor: validation');
      expect((await dev('accept', executor, rosterFile, join(owner, 'absent-grant.json'), grant)).err).toBe('executor: validation');
      const { issuedAt, expiresAt } = (await readGrant(grantFile)).body.header;
      const expiryProbe = join(root, 'expiry-probe');
      await mkdir(expiryProbe, { mode: 0o700 });
      await copyFile(seatPath(executor), seatPath(expiryProbe));
      let observed = issuedAt;
      const open = hpke.openV7DataKey;
      const duringPolicyDecryption = vi.spyOn(hpke, 'openV7DataKey').mockImplementationOnce(async (...args) => {
        const revealed = await open(...args);
        observed = expiresAt;
        return revealed;
      });
      try {
        const result = await capture(runCommand, ['accept', expiryProbe, rosterFile, grantFile, grant], () => observed);
        expect(observed).toBe(expiresAt);
        expect(result.err).toBe('executor: credential_expired');
        expect((await readSeat(expiryProbe)).body).toMatchObject({ clockFloor: expiresAt, state: { phase: 'proposed' } });
      } finally {
        duringPolicyDecryption.mockRestore();
      }
      await status(dev('accept', executor, rosterFile, grantFile, grant), 'epoch=1 checkpoint=');
      const statusPath = seatPath(agent);
      const original = await readFile(statusPath);
      const unanchored = v7CanonicalBytes({ format: 8, intentId: null, receipt: null, received: [] });
      await writeFile(statusPath, unanchored, { mode: 0o600 });
      expect((await dev('accept', agent, rosterFile, grantFile, grant)).err)
        .toBe('executor: approval_invalid\nInvalid local v7 approval state; re-enroll with fresh state');
      expect(await readFile(statusPath)).toEqual(Buffer.from(unanchored));
      await writeFile(statusPath, original);
      await status(dev('accept', agent, rosterFile, grantFile, grant), 'epoch=1 checkpoint=');
      const head = seatPath(executor);
      const previous = join(root, 'previous.json');
      const stale = await status(dev('open', executor), 'epoch=1 checkpoint=');
      await effectRuntime.afterV7ForecastHorizon();
      await status(dev('backup', executor, previous, stale), 'backup=verified');
      await status(own('issue', owner, 'software-fixture'), 'grant=');
      await status(dev('accept', executor, rosterFile, grantFile), 'epoch=2 checkpoint=');
      await effectRuntime.afterV7ForecastHorizon();
      expect((await dev('accept', executor, rosterFile, grantFile)).err).toBe('executor: conflict');
      const current = await status(dev('open', executor), 'epoch=2 checkpoint=');
      await effectRuntime.afterV7ForecastHorizon();
      expect((await stat(head)).mode & 0o777).toBe(0o600);
      expect((await stat(kit)).mode & 0o777).toBe(0o600);
      const restoreDir = join(root, 'restore');
      const archive = join(root, 'current-seat.json');
      await status(dev('backup', executor, archive, current), 'backup=verified');
      expect((await dev('accept', restoreDir, rosterFile, grantFile, grant)).err).toBe(seatInvalid);
      expect((await dev('open', restoreDir)).err).toBe(seatInvalid);
      expect((await dev('restore', restoreDir, join(root, 'absent-seat.json'), current)).err).toBe(seatInvalid);
      expect((await dev('restore', restoreDir, previous, current)).err).toBe(seatInvalid);
      expect((await dev('restore', restoreDir, archive, stale)).err).toBe(seatInvalid);
      const archivedFloor = (await readSeat(executor)).body.clockFloor;
      for (const [label, sample] of [['invalid', Number.NaN], ['rollback', archivedFloor - 1]] as const) {
        const refused = join(root, `restore-${label}`);
        expect(await capture(runCommand, ['restore', refused, archive, current], () => sample))
          .toMatchObject({ out: '', err: 'executor: conflict' });
        await expect(stat(seatPath(refused))).rejects.toMatchObject({ code: 'ENOENT' });
      }
      expect((await dev('restore', executor, archive, current)).err).toBe('executor: conflict');
      const copied = await status(dev('restore', restoreDir, archive, current), 'epoch=2 checkpoint=');
      await effectRuntime.afterV7ForecastHorizon();
      expect(copied).not.toBe(current);
      expect((await dev('restore', restoreDir, archive, current)).err).toBe('executor: conflict');
      await status(dev('open', restoreDir), 'epoch=2 checkpoint=');
      const stable = await readFile(head);
      await status(own('issue', owner, 'hardware-required'), 'grant=');
      expect((await dev('accept', executor, rosterFile, grantFile)).err).toBe('executor: forbidden');
      expect(await readFile(head)).toEqual(stable);
      const storeModule = new URL('../adapters/crypto/v7-local-store.ts', import.meta.url).href;
      const holder = spawn(process.execPath, ['--input-type=module', '-e', `
        import { withV7Lock } from ${JSON.stringify(storeModule)};
        await withV7Lock(process.argv[1], () => {
          process.stdout.write('locked\\n');
          return new Promise(() => setInterval(() => {}, 1000));
        });
      `, executor], { stdio: ['ignore', 'pipe', 'inherit'] });
      const stopped = once(holder, 'exit');
      try {
        const ready = once(holder.stdout, 'data').then(([chunk]) => String(chunk));
        expect(await Promise.race([ready, stopped])).toBe('locked\n');
        expect((await dev('open', executor)).err).toBe('executor: conflict');
        expect(await readFile(head)).toEqual(stable);
      } finally {
        holder.kill('SIGKILL');
        expect(await stopped).toEqual([null, 'SIGKILL']);
      }
      await status(dev('open', executor), 'epoch=2 checkpoint=');
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('seals only private local input and pins the independently authorized object only under the current executor head', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-static-'));
    try {
      const { owner, executor, roster, grant } = await initialize(root);
      const input = join(owner, 'input');
      const archive = join(owner, 'archive');
      const sentinel = 'local static test fixture';
      await writeFile(input, sentinel, { mode: 0o644 });
      const uninitialized = join(root, 'uninitialized');
      await mkdir(uninitialized, { mode: 0o700 });
      expect((await own('seal-static', uninitialized, input, archive)).err).toBe('owner: validation');
      expect((await dev('pin-static', uninitialized, archive, invalidPin)).err).toBe(seatInvalid);
      expect((await own('seal-static', owner, input, archive)).err).toBe('owner: forbidden');
      expect((await own('export-static', owner, archive)).err).toBe('owner: forbidden');
      const pin = await status(own('issue', owner, 'software-fixture'), 'grant=');
      expect((await own('seal-static', owner, input, archive)).err).toBe('owner: validation');
      const privateInput = join(owner, 'private-input');
      await writeFile(privateInput, sentinel, { mode: 0o600 });
      const seedFile = join(owner, 'owner.json');
      const seed = await readFile(seedFile);
      const parsed = v7OwnerFixtureSchema.parse(JSON.parse(seed.toString()));
      await writeFile(seedFile, v7CanonicalBytes({ ...parsed, keys: { ...parsed.keys, signing: parsed.keys.recipient } }));
      expect((await own('seal-static', owner, privateInput, archive)).err).toBe('owner: forbidden');
      await writeFile(seedFile, seed);
      const id = await status(own('seal-static', owner, privateInput, archive), 'object=');
      expect((await readFile(archive)).includes(sentinel)).toBe(false);
      expect((await own('seal-static', owner, privateInput, archive)).err).toBe('owner: conflict');
      const reexport = join(owner, 'same-archive');
      expect(await status(own('export-static', owner, reexport), 'object=')).toBe(id);
      expect(await readFile(reexport)).toEqual(await readFile(archive));
      expect((await own('export-static', owner, reexport)).err).toBe('owner: internal');
      expect((await dev('pin-static', executor, archive, id)).err).toBe('executor: forbidden');
      await status(dev('accept', executor, roster, grant, pin), 'epoch=1 checkpoint=');
      const agent = join(root, 'agent');
      await status(dev('accept', agent, roster, grant, pin), 'epoch=1 checkpoint=');
      expect((await dev('pin-static', agent, archive, id)).err).toBe('executor: forbidden');
      expect((await dev('pin-static', executor, archive, invalidPin)).err).toBe('executor: forbidden');
      const invalid = join(executor, 'invalid');
      await writeFile(invalid, sentinel, { mode: 0o600 });
      const invalidDigest = createHash('sha256').update(sentinel).digest('base64url');
      expect((await dev('pin-static', executor, invalid, invalidDigest)).err).toBe('executor: validation');
      const missingHead = join(executor, 'unavailable-head');
      await rename(seatPath(executor), missingHead);
      expect((await dev('pin-static', executor, archive, id)).err).toBe(seatInvalid);
      await rename(missingHead, seatPath(executor));
      const checkpointFile = seatPath(executor);
      const checkpoint = await readFile(checkpointFile);
      const trustedHead = await readSeat(executor);
      const { clockFloor } = trustedHead.body;
      await writeFile(checkpointFile, v7CanonicalBytes({ ...trustedHead, body: { ...trustedHead.body, clockFloor: clockFloor + 1 } }));
      expect((await dev('pin-static', executor, archive, id)).err).toBe(seatInvalid);
      await writeFile(checkpointFile, checkpoint);
      expect((await dev('pin-static', executor, executor, id)).err).toBe('executor: validation');
      const { expiresAt } = (await readGrant(grant)).body.header;
      expect((await capture(runCommand, ['pin-static', executor, archive, id], () => clockFloor - 1)).err).toBe('executor: conflict');
      expect((await capture(runCommand, ['pin-static', executor, archive, id], () => Number.NaN)).err).toBe('executor: conflict');
      let rollbackReads = 0;
      expect((await capture(runCommand, ['pin-static', executor, archive, id], () => rollbackReads++ === 0 ? clockFloor : clockFloor - 1)).err)
        .toBe('executor: conflict');
      const opened = join(executor, 'opened-static');
      await expect(stat(opened)).rejects.toMatchObject({ code: 'ENOENT' });
      const pinCurrent = () => capture(runCommand, ['pin-static', executor, archive, id], () => clockFloor);
      await status(pinCurrent(), 'static=pinned');
      await status(pinCurrent(), 'static=pinned');
      const ciphertext = join(executor, `static-${id}.json`);
      expect(await readFile(ciphertext)).toEqual(await readFile(archive));
      expect((await stat(ciphertext)).mode & 0o777).toBe(0o600);
      await expect(stat(opened)).rejects.toMatchObject({ code: 'ENOENT' });
      const currentHead = (await readSeat(executor)).body;
      let expiryReads = 0;
      expect((await capture(runCommand, ['pin-static', executor, archive, id], () => expiryReads++ === 0 ? currentHead.clockFloor : expiresAt)).err)
        .toBe('executor: credential_expired');
      expect((await capture(runCommand, ['pin-static', executor, archive, id], () => expiresAt)).err).toBe('executor: credential_expired');
      expect((await dev('pin-static', executor, archive, id)).err).toBe('executor: conflict');
      await expect(stat(opened)).rejects.toMatchObject({ code: 'ENOENT' });
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('advances the issuer registry without trusting an export and can repeat a failed export byte for byte', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-issuer-'));
    try {
      const { owner, grant } = await initialize(root);
      expect((await own('export', owner)).err).toBe('owner: forbidden');
      const firstPin = await status(own('issue', owner, 'software-fixture'), 'grant=');
      const first = await readFile(grant);
      await rename(grant, join(root, 'first-grant.json'));
      const secondPin = await status(own('issue', owner, 'software-fixture'), 'grant=');
      expect((await readGrant(grant)).body.header).toMatchObject({ epoch: 2, previous: firstPin });
      await writeFile(grant, first);
      const thirdPin = await status(own('issue', owner, 'software-fixture'), 'grant=');
      expect((await readGrant(grant)).body.header).toMatchObject({ epoch: 3, previous: secondPin });
      expect(await readFile(join(owner, 'grant-1.json'))).toEqual(first);
      await rename(grant, join(root, 'third-grant.json'));
      await mkdir(grant);
      expect((await own('issue', owner, 'software-fixture')).err).toBe('owner: internal');
      const trustedFile = join(owner, 'owner.json');
      const trusted = await readFile(trustedFile);
      const { issuer, ...withoutRegistry } = v7OwnerFixtureSchema.parse(JSON.parse(trusted.toString()));
      expect(issuer?.grant.body.header).toMatchObject({ epoch: 4, previous: thirdPin });
      await rename(grant, join(root, 'failed-export'));
      await writeFile(trustedFile, v7CanonicalBytes(withoutRegistry));
      expect((await own('issue', owner, 'software-fixture')).err).toBe('owner: validation');
      await writeFile(trustedFile, trusted);
      await rename(join(owner, 'grant-2.json'), join(root, 'second-export.json'));
      const fourthPin = await status(own('export', owner), 'grant=');
      expect(await readFile(join(owner, 'grant-2.json'))).toEqual(await readFile(join(root, 'second-export.json')));
      expect(await readFile(grant)).toEqual(Buffer.from(v7CanonicalBytes(issuer?.grant)));
      expect(await status(own('export', owner), 'grant=')).toBe(fourthPin);
      expect(await readFile(trustedFile)).toEqual(trusted);
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it.each(['hardware-required', 'expired'] as const)('catches up from epoch 1 to 3 across the %s link without admitting it', async (scenario) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-chain-'));
    try {
      const { owner, executor, roster, grant } = await initialize(root);
      const one = await status(own('issue', owner, 'software-fixture'), 'grant=');
      await status(dev('accept', executor, roster, grant, one), 'epoch=1 checkpoint=');
      const two = scenario === 'hardware-required' ? scenario : 'software-fixture';
      await status(own('issue', owner, two), 'grant=');
      const intermediate = await readGrant(grant);
      const floor = (await readSeat(executor)).body.clockFloor;
      const now = scenario === 'expired' ? intermediate.body.header.expiresAt : Math.max(intermediate.body.header.issuedAt, floor);
      const ownerClock = (args: string[]) => capture(runV7Owner, args, () => now);
      const executorClock = (args: string[]) => capture(runCommand, args, () => now);
      expect((await executorClock(['accept', executor, roster, grant])).err)
        .toBe(scenario === 'expired' ? 'executor: credential_expired' : 'executor: forbidden');
      await status(ownerClock(['issue', owner, 'software-fixture']), 'grant=');
      const head = seatPath(executor);
      const pinned = await readFile(head);
      const link = join(owner, 'grant-2.json');
      const backup = join(root, 'link.json');
      await rename(link, backup);
      const catchUp = ['accept-chain', executor, roster, grant, owner];
      expect((await executorClock(catchUp)).err).toBe('executor: validation');
      expect(await readFile(head)).toEqual(pinned);
      const invalidSignature = { ...intermediate, signature: (await readGrant(join(owner, 'grant-1.json'))).signature };
      await writeFile(link, v7CanonicalBytes(invalidSignature));
      expect((await executorClock(catchUp)).err).toBe('executor: conflict');
      expect(await readFile(head)).toEqual(pinned);
      const foreign = join(root, 'foreign');
      await mkdir(foreign, { mode: 0o700 });
      const other = await initialize(foreign);
      await status(own('issue', other.owner, 'software-fixture'), 'grant=');
      await status(own('issue', other.owner, 'software-fixture'), 'grant=');
      await copyFile(other.grant, link);
      expect((await executorClock(catchUp)).err).toBe('executor: conflict');
      expect(await readFile(head)).toEqual(pinned);
      await rename(backup, link);
      await status(executorClock(catchUp), 'epoch=3 checkpoint=');
      await status(executorClock(['open', executor]), 'epoch=3 checkpoint=');
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('verifies only the independently recorded current seat after both grant and clock advance', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-pin-'));
    try {
      const { owner, executor, roster, grant } = await initialize(root);
      const epochOne = await status(own('issue', owner, 'software-fixture'), 'grant=');
      const start = (await readGrant(grant)).body.header.issuedAt;
      const at = (time: number, ...args: string[]) => capture(runCommand, args, () => time);
      const issue = (time: number) => capture(runV7Owner, ['issue', owner, 'software-fixture'], () => time);
      const accept = ['accept', executor, roster, grant];
      const open = ['open', executor];
      const onePin = await status(at(start, ...accept, epochOne), 'epoch=1 checkpoint=');
      const one = join(root, 'epoch-one.json');
      await status(dev('backup', executor, one, onePin), 'backup=verified');
      await status(issue(start + 1), 'grant=');
      const twoPin = await status(at(start + 1, ...accept), 'epoch=2 checkpoint=');
      const two = join(root, 'epoch-two.json');
      await status(dev('backup', executor, two, twoPin), 'backup=verified');
      const currentPin = await status(at(start + 2, ...open), 'epoch=2 checkpoint=');
      const successor = join(root, 'successor');
      expect((await dev('restore', successor, one, currentPin)).err).toBe(seatInvalid);
      expect((await dev('restore', successor, two, currentPin)).err).toBe(seatInvalid);
      const current = join(root, 'current.json');
      await status(dev('backup', executor, current, currentPin), 'backup=verified');
      await rename(executor, join(root, 'fenced'));
      await status(at(start + 3, 'restore', successor, current, currentPin), 'epoch=2 checkpoint=');
      await status(issue(start + 4), 'grant=');
      await status(at(start + 4, 'accept', successor, roster, grant), 'epoch=3 checkpoint=');
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('restores a fresh agent with its complete authenticated order and receipt evidence', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-agent-restore-'));
    try {
      const { owner, roster, grant } = await initialize(root);
      const initial = await status(own('issue', owner, 'software-fixture'), 'grant=');
      const { issuedAt } = (await readGrant(grant)).body.header;
      const agent = join(root, 'agent');
      const input = join(root, 'input.json');
      await status(capture(runCommand, ['accept', agent, roster, grant, initial], () => issuedAt), 'epoch=1 checkpoint=');
      const earlier = await readSeat(agent);
      await writeFile(input, v7CanonicalBytes({ format: 7, purpose: 'restore fixture' }));
      const run = (...args: string[]) => nativeExecutor(issuedAt, ...args);
      expect(run('intent', agent, input, join(root, 'intent.json'))).toMatchObject({ code: 0 });
      const pin = run('checkpoint', agent).out.slice('checkpoint='.length);
      const fresh = join(root, 'fresh');
      const archive = join(root, 'archived-agent.json');
      expect(run('backup', agent, archive, pin)).toMatchObject({ code: 0, out: 'backup=verified' });
      const pinned = await readSeat(agent);
      const damaged = join(root, 'damaged.json');
      await writeFile(damaged, v7CanonicalBytes({ ...pinned, body: { ...pinned.body, state: earlier.body.state } }), { mode: 0o600 });
      expect(run('restore', fresh, damaged, pin)).toMatchObject({ out: '', err: seatInvalid });
      await expect(stat(fresh)).rejects.toMatchObject({ code: 'ENOENT' });
      const reported = run('receipt-status', agent);
      expect(reported.code).toBe(0);
      await rename(agent, join(root, 'fenced-agent'));
      expect(run('verify-backup', archive, pin)).toMatchObject({ code: 0, out: 'backup=verified' });
      const restored = run('restore', fresh, archive, pin);
      expect(restored.code).toBe(0);
      expect(restored.out).toMatch(/^epoch=1 checkpoint=/u);
      expect(run('receipt-status', fresh)).toEqual(reported);
      expect((await readSeat(fresh)).body).toEqual({ ...pinned.body, generation: pinned.body.generation + 1 });
    } finally { await rm(root, { force: true, recursive: true }); }
  }, 25_000);

  it('retains the expired clock floor across a process restart and a restore', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-expired-'));
    try {
      const { owner, executor, roster, grant } = await initialize(root);
      const initial = await status(own('issue', owner, 'software-fixture'), 'grant=');
      const acceptedGrant = await readGrant(grant);
      const { issuedAt, expiresAt } = acceptedGrant.body.header;
      const at = (time: number, ...args: string[]) => capture(runCommand, args, () => time);
      await status(at(issuedAt, 'accept', executor, roster, grant, initial), 'epoch=1 checkpoint=');
      const before = issuedAt + 1;
      const beforePin = await status(at(before, 'open', executor), 'epoch=1 checkpoint=');
      const stale = join(root, 'not-yet-expired.json');
      await status(dev('backup', executor, stale, beforePin), 'backup=verified');
      expect((await at(expiresAt, 'open', executor)).err).toBe('executor: credential_expired');
      expect((await readSeat(executor)).body).toMatchObject({ state: { grant: acceptedGrant }, clockFloor: expiresAt });
      expect(nativeExecutor(before, 'open', executor).err).toBe('executor: conflict');
      const expiredPin = await status(dev('checkpoint', executor), 'checkpoint=');
      const archive = join(root, 'expired.json');
      await status(dev('backup', executor, archive, expiredPin), 'backup=verified');
      await rename(executor, join(root, 'fenced-executor'));
      const fresh = join(root, 'restored-executor');
      expect(nativeExecutor(before, 'restore', fresh, stale, expiredPin).err).toBe(seatInvalid);
      expect(nativeExecutor(before, 'restore', join(root, 'rollback-probe'), archive, expiredPin).err).toBe('executor: conflict');
      await expect(stat(seatPath(join(root, 'rollback-probe')))).rejects.toMatchObject({ code: 'ENOENT' });
      expect(nativeExecutor(expiresAt + 1, 'restore', fresh, archive, expiredPin).err).toBe('executor: credential_expired');
      expect(nativeExecutor(before, 'open', fresh).err).toBe('executor: conflict');
      expect((await readSeat(fresh)).body.clockFloor).toBe(expiresAt + 1);
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('refuses a seat path under a regular file with a typed validation for propose and restore', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-not-directory-'));
    try {
      const { owner, executor, genesis, roster, grant } = await initialize(root);
      const pin = await status(own('issue', owner, 'software-fixture'), 'grant=');
      const { issuedAt } = (await readGrant(grant)).body.header;
      await status(capture(runCommand, ['accept', executor, roster, grant, pin], () => issuedAt), 'checkpoint=');
      const checkpoint = await status(dev('checkpoint', executor), 'checkpoint=');
      const archive = join(root, 'archive.json');
      await status(dev('backup', executor, archive, checkpoint), 'backup=verified');
      const file = join(root, 'regular-file');
      await writeFile(file, '', { mode: 0o600 });
      const refused = { code: 2, out: '', err: 'executor: validation' };
      expect(await dev('propose', 'agent', join(file, 'seat'), join(owner, 'genesis.json'), genesis)).toEqual(refused);
      expect(await dev('restore', join(file, 'seat'), archive, checkpoint)).toEqual(refused);
      expect(await readFile(file, 'utf8')).toBe('');
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it.each(['before', 'after'])('recognizes interrupted first establishment %s replacement without projecting another object', async (cut) => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-establishment-'));
    try {
      const { owner, executor, roster, grant } = await initialize(root);
      const pin = await status(own('issue', owner, 'software-fixture'), 'grant=');
      const intended = await readGrant(grant);
      const now = intended.body.header.issuedAt;
      expect((await readSeat(executor)).body.state.phase).toBe('proposed');
      expect(nativeExecutor(now, 'checkpoint', executor).err).toBe('executor: forbidden');
      const write = store.replaceV7Bytes;
      const business = vi.fn(async (...args: Parameters<typeof write>) => {
        if (cut === 'after') await write(...args);
        throw new Error('Interrupted first establishment');
      });
      const interrupt = vi.spyOn(store, 'replaceV7Bytes').mockImplementation((...args) => {
        const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(args[2]).toString())).body;
        return state.phase === 'executor' ? business(...args) : write(...args);
      });
      try {
        const result = await capture(runCommand, ['accept', executor, roster, grant, pin], () => now);
        expect(result).toMatchObject({ out: '', err: 'executor: internal' });
        expect(business).toHaveBeenCalledOnce();
      } finally { interrupt.mockRestore(); }
      if (cut === 'before') {
        expect((await readSeat(executor)).body.state.phase).toBe('proposed');
        expect(nativeExecutor(now, 'checkpoint', executor).err).toBe('executor: forbidden');
        expect(nativeExecutor(now, 'open', executor).err).toBe('executor: forbidden');
        expect(nativeExecutor(now, 'accept', executor, roster, grant, pin).code).toBe(0);
      } else {
        const head = await readSeat(executor);
        expect(head.body.state).toMatchObject({ phase: 'executor', grant: intended });
        expect(nativeExecutor(now, 'checkpoint', executor).out).toMatch(/^checkpoint=/u);
        expect(nativeExecutor(now, 'accept', executor, roster, grant, pin).err).toBe('executor: forbidden');
        const damaged = v7CanonicalBytes({ ...head, body: { ...head.body, state: { ...head.body.state, journal: { format: 7 } } } });
        await writeFile(seatPath(executor), damaged);
        expect(nativeExecutor(now, 'open', executor).err).toBe(seatInvalid);
        expect(nativeExecutor(now, 'checkpoint', executor).err).toBe(seatInvalid);
        expect(await readFile(seatPath(executor))).toEqual(Buffer.from(damaged));
      }
    } finally { await rm(root, { force: true, recursive: true }); }
  });

  it('fails closed when the offline backup and kit do not belong to the same genesis', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-mismatched-kit-'));
    try {
      const a = join(root, 'owner-a');
      const b = join(root, 'owner-b');
      const kitA = join(root, 'a', 'kit.json');
      const kitB = join(root, 'b', 'kit.json');
      await status(own('init', a, join(root, 'a')), 'genesis=');
      await status(own('init', b, join(root, 'b')), 'genesis=');
      const genesis = join(a, 'genesis.json');
      const backup = join(a, 'backup.json');
      expect((await own('verify-kit', genesis, kitA, join(root, 'missing-backup.json'))).err).toBe('owner: validation');
      expect((await own('verify-kit', genesis, kitB, backup)).err).toBe('owner: forbidden');
      expect((await own('challenge', a, join(root, 'missing-proposal.json'), invalidPin)).err).toBe('owner: validation');
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });

  it('refuses missing, malformed and non-private state without printing paths or values', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-invalid-'));
    try {
      expect((await own('synthetic-bad-argument')).err).toMatch(/^Usage: owner /u);
      expect((await own('issue', join(root, 'missing-private-path'), 'software-fixture')).err).toBe('owner: internal');
      expect((await dev('verify-kit', root)).code).toBe(2);
      expect((await dev('propose', 'agent', join(root, 'device'), join(root, 'absent-genesis.json'), invalidPin)).err).toBe('executor: validation');
      expect((await own('verify-kit', join(root, 'absent-genesis.json'), root, root)).err).toBe('owner: validation');
      expect((await own('challenge', root, join(root, 'absent-proposal.json'), invalidPin)).err).toBe('owner: validation');
      expect((await own('certify-agent', root, join(root, 'absent-proof.json'))).err).toBe('owner: validation');
      expect((await own('issue', root, 'software-fixture')).err).toBe('owner: validation');
      expect((await dev('prove', root, join(root, 'absent-challenge.json'))).err).toBe(seatInvalid);
      expect((await dev('accept', root, root, root, invalidPin)).err).toBe(seatInvalid);
      expect((await dev('restore', root, root, invalidPin)).err).toBe(seatInvalid);
      expect((await dev('open', join(root, 'missing-private-path'))).err).toBe(seatInvalid);
      const shared = join(root, 'shared');
      await mkdir(shared, { mode: 0o755 });
      expect((await dev('open', shared)).err).toBe(seatInvalid);
      expect((await dev('open', root)).err).toBe(seatInvalid);
      await writeFile(seatPath(root), '{"fake":"not-canonical"}', { mode: 0o600 });
      expect((await dev('open', root)).err).toBe(seatInvalid);
    } finally {
      await rm(root, { force: true, recursive: true });
    }
  });
});
