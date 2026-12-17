import { renameSync, writeFileSync } from 'node:fs';
import { chmod, copyFile, link, mkdir, mkdtemp, readdir, readFile, readlink, rename, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { v7Digest, v7PrivateKey, v7Sign, v7SignedDigest } from '#adapters/crypto/v7-credentials.ts';
import { initializeV7Owner } from '#adapters/crypto/v7-enrollment.ts';
import * as localFiles from '#adapters/crypto/v7-local-store.ts';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7GenesisSchema } from '#core/contract/v7-enrollment.ts';
import { v7MailRecordSchema } from '#core/contract/v7-mailbox.ts';
import { v7SeatFile, v7SeatSchema } from '#core/contract/v7-seat.ts';
import { conflict } from '#core/domain/errors.ts';
import { err } from '#core/domain/result.ts';

import * as wire from '#core/contract/v7-wire.ts';
import { v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';

import { runCommand } from './v7-command.ts';
import { makeV7Fixture, repoRoot, runV7Process, v7DeviceTool } from '../scripts/v7-fixture.ts';
import { expectDurableOrder, powerCutExit, publishedTo, readTrace, runTracedExecutor, type PowerCut } from './v7-power-cut.ts';

const withFixture = async (test: (fixture: Awaited<ReturnType<typeof makeV7Fixture>>, root: string) => Promise<void>) => {
  const root = await mkdtemp(join(tmpdir(), 'ztab-v7-seat-cli-'));
  try { await test(await makeV7Fixture(root), root); } finally { await rm(root, { recursive: true, force: true }); }
};
const file = (directory: string) => join(directory, v7SeatFile);
const readSeat = async (directory: string) => v7SeatSchema.parse(JSON.parse(await readFile(file(directory), 'utf8')));
const checkpoint = async (seat: string) => v7DigestSchema.parse((await v7DeviceTool('checkpoint', seat)).stdout.trim().split('=')[1]);
const refusal = { code: EXIT_CODE_BY_ERROR_CODE.approval_invalid, stdout: '',
  stderr: 'executor: approval_invalid\nInvalid local v7 approval state; re-enroll with fresh state\n' };
const run = async (clock: () => number, ...args: string[]) => {
  const out = vi.fn();
  const stderr = vi.fn();
  const code = await runCommand(args, out, stderr, clock);
  return { code, out, stderr };
};

const native = (setup: string, ...args: string[]) => runV7Process(process.execPath,
  ['--import', `data:text/javascript,${encodeURIComponent(setup)}`, join(repoRoot, 'apps/executor/src/main.ts'), ...args], { timeout: 8000 });

describe('v7 seat CLI durability', () => {
  it.each(['propose', 'restore'] as const)('uses one lexical directory for %s creation', (command) => withFixture(async ({ agent, owner }, root) => {
    const source = join(owner, 'genesis.json');
    const genesis = v7GenesisSchema.parse(JSON.parse(await readFile(source, 'utf8')));
    const pin = await checkpoint(agent);
    const archive = join(root, 'backup.json');
    await v7DeviceTool('backup', agent, archive, pin);
    const other = join(root, 'other');
    const child = join(other, 'child');
    const alias = join(root, 'alias');
    await mkdir(child, { recursive: true, mode: 0o700 });
    await symlink(child, alias, 'dir');
    const existing = join(root, 'existing');
    await mkdir(existing, { mode: 0o700 });
    const runAt = (name: string) => command === 'propose'
      ? v7DeviceTool(command, 'agent', `${alias}/../${name}`, source, v7SignedDigest(genesis))
      : v7DeviceTool(command, `${alias}/../${name}`, archive, pin);
    await expect(runAt('existing')).rejects.toMatchObject(command === 'propose' ? refusal : {
      code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '',
    });
    expect(await readdir(existing)).toEqual([]);
    expect(await readdir(other)).toEqual(['child']);
    await runAt('new');
    expect((await readdir(join(root, 'new'))).sort()).toEqual(command === 'propose' ? ['proposal.json', v7SeatFile] : [v7SeatFile]);
    expect(await readdir(other)).toEqual(['child']);
  }), 25_000);

  it('refuses live seats with a regular file as a parent without treating it as I/O failure', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-seat-parent-'));
    try {
      const parent = join(root, 'regular-file');
      const original = 'not a directory';
      await writeFile(parent, original, { mode: 0o600 });
      for (const command of ['open', 'receipt-status']) {
        await expect(v7DeviceTool(command, join(parent, 'seat'))).rejects.toMatchObject(refusal);
      }
      expect(await readFile(parent, 'utf8')).toBe(original);
    } finally { await rm(root, { recursive: true, force: true }); }
  }, 25_000);

  it('classifies a first proposal only after authenticating the signed window', () => withFixture(async ({ owner }, root) => {
    const source = join(owner, 'genesis.json');
    const genesis = v7GenesisSchema.parse(JSON.parse(await readFile(source, 'utf8')));
    const { issuedAt, expiresAt } = genesis.body;
    const pin = v7SignedDigest(genesis);
    const directory = join(root, 'first-proposal');
    const cases = [[issuedAt - 1, pin, 'conflict'], [expiresAt, pin, 'credential_expired'],
      [NaN, pin, 'conflict'], [NaN, v7Digest('test', 'different genesis'), 'forbidden']] as const;
    const results = [];
    for (const [sample, inputPin] of cases) {
      const result = await run(() => sample, 'propose', 'executor', directory, source, inputPin);
      results.push(result.code);
      expect(result.out).not.toHaveBeenCalled();
      await expect(stat(file(directory))).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(stat(join(directory, 'proposal.json'))).rejects.toMatchObject({ code: 'ENOENT' });
    }
    expect(results).toEqual(cases.map(([, , code]) => EXIT_CODE_BY_ERROR_CODE[code]));
    const admitted = await run(() => issuedAt, 'propose', 'executor', directory, source, pin);
    expect(admitted.code).toBe(0);
    expect((await readSeat(directory)).body.state.phase).toBe('proposed');
    expect(admitted.out).toHaveBeenCalledOnce();
  }), 25_000);

  it('durably refuses an expired proposal retry only for the authenticated signed genesis', () => withFixture(async ({ owner }, root) => {
    const source = join(owner, 'genesis.json');
    const genesis = v7GenesisSchema.parse(JSON.parse(await readFile(source, 'utf8')));
    const { expiresAt } = genesis.body;
    const directory = join(root, 'proposal-retry');
    const output = join(directory, 'proposal.json');
    const pin = v7SignedDigest(genesis);
    await v7DeviceTool('propose', 'agent', directory, source, pin);
    const initial = await readFile(file(directory));
    await rename(output, join(root, 'original-proposal'));
    const alternate = join(root, 'changed-genesis');
    const signature = `${genesis.signature[0] === 'A' ? 'B' : 'A'}${genesis.signature.slice(1)}`;
    await writeFile(alternate, v7CanonicalBytes({ ...genesis, signature }), { mode: 0o600 });
    const retry = (at: number, input: string) => native(`Date.now = () => ${at};`, 'propose', 'agent', directory, input, pin);
    await expect(retry(expiresAt, alternate)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.forbidden, stdout: '' });
    expect(await readFile(file(directory))).toEqual(initial);
    await expect(retry(expiresAt, source)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.forbidden, stdout: '' });
    const expired = await readSeat(directory);
    expect(expired.body).toMatchObject({ clockFloor: expiresAt, state: { phase: 'proposed' } });
    await expect(retry(expiresAt - 1, source)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readSeat(directory)).toEqual(expired);
  }), 25_000);

  it.each(['prepared', 'active'] as const)('has the publication clock on disk before linking an intent (%s)', (phase) => withFixture(async ({ agent }, root) => {
    const now = (await readSeat(agent)).body.clockFloor;
    const input = join(root, 'input.json');
    const output = join(root, 'intent-output');
    await writeFile(input, v7CanonicalBytes({ format: 7, purpose: 'synthetic local approval' }), { mode: 0o600 });
    if (phase === 'active') {
      expect((await run(() => now, 'intent', agent, input, output)).code).toBe(0);
      await rename(output, join(root, 'first-output'));
    }
    const original = localFiles.publishV7Bytes;
    let at = now;
    const floors: number[] = [];
    const publication = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation((path, bytes, guard) => {
      if (path !== output || !guard) return original(path, bytes, guard);
      return original(path, bytes, async (issue) => {
        at = now + 1;
        const permitted = await guard(issue);
        floors.push((await readSeat(agent)).body.clockFloor);
        return permitted;
      });
    });
    try {
      const args = phase === 'prepared' ? ['intent', agent, input, output] : ['resume-intent', agent, output];
      expect((await run(() => at, ...args)).code).toBe(0);
    } finally { publication.mockRestore(); }
    expect(floors).toEqual([now + 1]);
    await expect(native(`Date.now = () => ${now};`, 'resume-intent', agent, output))
      .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
  }), 25_000);

  it('checks archive separation against the directory bound to the seat session', () => withFixture(async ({ agent }, root) => {
    const pin = await checkpoint(agent);
    const within = join(agent, 'inside.json');
    const spelling = `${agent}/.`;
    const before = await readFile(file(agent));
    const setup = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      const realpath = fs.realpath;
      fs.realpath = (path, ...args) => path === ${JSON.stringify(spelling)}
        ? Promise.reject(new Error('Raw seat argument reached archive validation')) : realpath(path, ...args);
      syncBuiltinESMExports();`;
    await expect(native(setup, 'backup', spelling, within, pin)).rejects.toMatchObject({
      code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '',
    });
    await expect(readFile(within)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(file(agent))).toEqual(before);
    const outside = join(root, 'outside.json');
    expect((await native(setup, 'backup', spelling, outside, pin)).stdout).toBe('backup=verified\n');
    expect(await readFile(outside)).toEqual(before);
  }), 25_000);

  it('re-exports the original proposal for a separately authenticated genesis of the same pin', () => withFixture(async (_fixture, root) => {
    const fresh = initializeV7Owner(Date.now());
    if (!fresh.ok) throw new Error('Missing synthetic genesis');
    const { owner: { genesis }, recoveryKeys } = fresh.value;
    const source = join(root, 'synthetic-genesis');
    await writeFile(source, v7CanonicalBytes(genesis), { mode: 0o600 });
    const { issuedAt, expiresAt, tenantId } = genesis.body;
    const signer = v7PrivateKey(tenantId, 'root-signing', recoveryKeys.signing, genesis.body.root);
    if (!signer) throw new Error('Missing synthetic genesis signer');
    const alternate = v7Sign('enrollment-genesis', tenantId, genesis.body, signer);
    expect(alternate.signature).not.toBe(genesis.signature);
    const pin = v7SignedDigest(genesis);
    expect(v7SignedDigest(alternate)).toBe(pin);
    const alternateFile = join(root, 're-signed-genesis');
    await writeFile(alternateFile, v7CanonicalBytes(alternate), { mode: 0o600 });
    const seat = join(root, 'republish');
    const output = join(seat, 'proposal.json');
    const retry = (at: number, input: string) => native(`Date.now = () => ${at};`, 'propose', 'agent', seat, input, pin);
    const first = await retry(issuedAt, source);
    const original = join(root, 'original');
    await rename(output, original);
    expect((await retry(issuedAt, alternateFile)).stdout).toBe(first.stdout);
    expect(await readFile(output)).toEqual(await readFile(original));
    await rename(output, join(root, 'republished'));
    await expect(retry(expiresAt, alternateFile)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.forbidden, stdout: '' });
    expect((await readSeat(seat)).body.clockFloor).toBe(expiresAt);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('writes only format 2 and refuses an authenticated format 1 through open, backup verification and restore', () => withFixture(async ({ agent }, root) => {
    const source = file(agent);
    const original = await readSeat(agent);
    const { genesis, proposal, keys } = original.body.identity;
    const tenant = genesis.body.tenantId;
    const signer = v7PrivateKey(tenant, 'agent-signing', keys.signing, proposal.signing);
    if (!signer) throw new Error('Missing fixture signer');
    const legacy = { format: 1, ...original.body };
    const { signature } = v7Sign(original.kind, tenant, legacy, signer);
    const bytes = v7CanonicalBytes({ kind: original.kind, format: 1, body: original.body, signature });
    const pin = v7Digest('executor-seat-state-pin', { kind: original.kind, format: 1, body: original.body });
    const archive = join(root, 'format-one-archive');
    const destination = join(root, 'must-not-restore-legacy');
    await writeFile(archive, bytes, { mode: 0o400 });
    await writeFile(source, bytes);
    const stderr = vi.fn();
    const live = await run(() => original.body.clockFloor, 'open', agent);
    expect(live.code).toBe(refusal.code);
    expect(live.stderr).toHaveBeenCalledWith(refusal.stderr);
    expect(live.out).not.toHaveBeenCalled();
    expect(await runCommand(['verify-backup', archive, pin], vi.fn(), stderr)).toBe(refusal.code);
    expect(stderr).toHaveBeenCalledWith(refusal.stderr);
    await expect(v7DeviceTool('restore', destination, archive, pin)).rejects.toMatchObject(refusal);
    await expect(stat(destination)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(original.format).toBe(2);
    expect((await readFile(source)).equals(bytes)).toBe(true);
    expect((await readFile(archive)).equals(bytes)).toBe(true);
  }), 25_000);

  it('refuses non-regular archive references with the same taxonomy for verify and restore', () => withFixture(async ({ agent }, root) => {
    const pin = await checkpoint(agent);
    const archive = join(root, 'backup.json');
    const alias = join(root, 'archive-link');
    const destination = join(root, 'new-seat');
    await v7DeviceTool('backup', agent, archive, pin);
    await symlink(archive, alias);
    const initial = await readFile(archive);
    for (const reference of [alias, `${alias}/`, `${archive}/`]) {
      await expect(v7DeviceTool('verify-backup', reference, pin)).rejects.toMatchObject(refusal);
      await expect(v7DeviceTool('restore', destination, reference, pin)).rejects.toMatchObject(refusal);
    }
    expect(await readFile(archive)).toEqual(initial);
    await expect(stat(destination)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('only confirms a distinct archive read back against the unchanged independent pin', () => withFixture(async ({ agent }, root) => {
    const source = file(agent);
    const alias = join(root, 'same-inode.json');
    const inside = join(agent, 'inside.json');
    const archive = join(root, 'agent-archive.json');
    const oldPin = await checkpoint(agent);
    const initial = await readFile(source);
    await link(source, alias);
    const linkedDirectory = join(root, 'linked-custody');
    await symlink(agent, linkedDirectory);
    for (const target of [source, alias, inside, join(linkedDirectory, 'inside.json'), join(root, 'receipt-exchange.json')]) {
      const rejected = await run(() => { throw new Error('Backup sampled the lease clock'); }, 'backup', agent, target, oldPin);
      expect(rejected.code).not.toBe(0);
      expect(rejected.out).not.toHaveBeenCalled();
    }
    expect(await readFile(source)).toEqual(initial);
    expect(await readFile(alias)).toEqual(initial);
    await expect(readFile(inside)).rejects.toMatchObject({ code: 'ENOENT' });
    const time = (await readSeat(agent)).body.clockFloor + 1;
    expect((await run(() => time, 'open', agent)).code).toBe(0);
    const outdated = await run(() => time, 'backup', agent, archive, oldPin);
    expect(outdated.code).toBe(refusal.code);
    expect(outdated.out).not.toHaveBeenCalled();
    await expect(readFile(archive)).rejects.toMatchObject({ code: 'ENOENT' });
    const pin = await checkpoint(agent);
    const current = await readFile(source);
    await writeFile(archive, 'foreign archive bytes', { mode: 0o600 });
    const occupied = await run(() => time, 'backup', agent, archive, pin);
    expect(occupied.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(occupied.out).not.toHaveBeenCalled();
    expect(await readFile(archive, 'utf8')).toBe('foreign archive bytes');
    await rename(archive, join(root, 'foreign-archive.json'));
    const damageAtLink = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      const link = fs.link;
      fs.link = async (staged, destination) => {
        await link(staged, destination);
        if (destination === ${JSON.stringify(archive)}) await fs.writeFile(destination, 'incomplete archive');
      };
      syncBuiltinESMExports();`;
    await expect(native(damageAtLink, 'backup', agent, archive, pin)).rejects.toMatchObject(refusal);
    expect(await readFile(source)).toEqual(current);
    await rename(archive, join(root, 'damaged.json'));
    const confirmed = await run(() => { throw new Error('Backup sampled the lease clock'); }, 'backup', agent, archive, pin);
    expect(confirmed.code).toBe(0);
    expect(confirmed.out).toHaveBeenCalledWith('backup=verified\n');
    const copied = await readFile(archive);
    expect(copied).toEqual(current);
    await chmod(archive, 0o400);
    await rename(agent, join(root, 'fenced-agent'));
    const verified = await run(() => { throw new Error('Verification sampled the lease clock'); }, 'verify-backup', archive, pin);
    expect(verified.code).toBe(0);
    expect(verified.out).toHaveBeenCalledWith('backup=verified\n');
    expect(await readFile(archive)).toEqual(copied);
    await expect(v7DeviceTool('verify-backup', archive, oldPin)).rejects.toMatchObject(refusal);
    const rollback = join(root, 'rolled-clock');
    expect((await run(() => time - 1, 'restore', rollback, archive, pin)).code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    await expect(readFile(file(rollback))).rejects.toMatchObject({ code: 'ENOENT' });
    const unavailableClock = join(root, 'unavailable-clock');
    expect((await run(() => Number.NaN, 'restore', unavailableClock, archive, pin)).code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    await expect(readFile(file(unavailableClock))).rejects.toMatchObject({ code: 'ENOENT' });
    const interrupted = join(root, 'interrupted-restore');
    const write = vi.spyOn(localFiles, 'replaceV7Bytes').mockResolvedValueOnce(err(conflict('injected initialization conflict')));
    try {
      const denied = await run(() => time, 'restore', interrupted, archive, pin);
      expect(denied.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(denied.out).not.toHaveBeenCalled();
    } finally { write.mockRestore(); }
    await expect(readFile(file(interrupted))).rejects.toMatchObject({ code: 'ENOENT' });
    const restored = join(root, 'new-agent');
    expect((await v7DeviceTool('restore', restored, archive, pin)).stdout).toMatch(/^epoch=1 checkpoint=/u);
    expect((await readSeat(restored)).body.state).toEqual((await readSeat(join(root, 'fenced-agent'))).body.state);
    expect(JSON.parse((await v7DeviceTool('receipt-status', restored)).stdout)).toMatchObject({ lastSigned: null });
  }), 25_000);

  it('refuses pre-existing archive bytes independently signed for the same owner pin', () => withFixture(async ({ agent }, root) => {
    const source = file(agent);
    const archive = join(root, 'independently-signed-archive');
    const original = await readSeat(agent);
    const pin = await checkpoint(agent);
    const { genesis, proposal, keys } = original.body.identity;
    const tenant = genesis.body.tenantId;
    const signer = v7PrivateKey(tenant, 'agent-signing', keys.signing, proposal.signing);
    if (!signer) throw new Error('Missing fixture signer');
    const { signature } = v7Sign(original.kind, tenant, { format: original.format, ...original.body }, signer);
    expect(signature).not.toBe(original.signature);
    const alternate = v7CanonicalBytes({ ...original, signature });
    await writeFile(archive, alternate, { mode: 0o400 });
    expect((await v7DeviceTool('verify-backup', archive, pin)).stdout).toBe('backup=verified\n');
    await expect(v7DeviceTool('backup', agent, archive, pin)).rejects.toMatchObject({
      code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '',
    });
    expect((await readFile(archive)).equals(alternate)).toBe(true);
    expect(await readSeat(agent)).toEqual(original);
    expect((await readFile(source)).equals(alternate)).toBe(false);
  }), 25_000);

  it.each(['archive', 'directory'])('syncs the identical pre-existing %s before backup confirmation', (scope) => withFixture(async ({ agent }, root) => {
    const source = file(agent);
    const archive = join(root, 'existing-archive');
    const pin = await checkpoint(agent);
    const bytes = await readFile(source);
    await writeFile(archive, bytes, { mode: 0o400 });
    const target = await stat(archive);
    const targetToSync = scope === 'archive' ? target : await stat(root);
    expect(target.ino).not.toBe((await stat(source)).ino);
    const setup = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      const open = fs.open;
      fs.open = async (...args) => {
        const handle = await open(...args);
        const { dev, ino } = await handle.stat();
        if (dev === ${targetToSync.dev} && ino === ${targetToSync.ino}) {
          handle.sync = () => Promise.reject(Object.assign(new Error('Synthetic archive fsync error'), { code: 'EIO' }));
        }
        return handle;
      };
      syncBuiltinESMExports();`;
    await expect(native(setup, 'backup', agent, archive, pin)).rejects.toMatchObject({
      code: EXIT_CODE_BY_ERROR_CODE.internal, stdout: '', stderr: 'executor: internal\n',
    });
    expect((await native(setup, 'verify-backup', archive, pin)).stdout).toBe('backup=verified\n');
    expect((await readFile(archive)).equals(bytes)).toBe(true);
    expect((await readFile(source)).equals(bytes)).toBe(true);
    expect((await stat(archive)).ino).toBe(target.ino);
    expect((await v7DeviceTool('backup', agent, archive, pin)).stdout).toBe('backup=verified\n');
  }), 25_000);

  it.each(['missing', 'damaged'])('does not release the source when the copy becomes %s during its final sync', (failure) => withFixture(async ({ agent }, root) => {
    const source = file(agent);
    const archive = join(root, 'copy-during-source-sync');
    const pin = await checkpoint(agent);
    const bytes = await readFile(source);
    const setup = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      const open = fs.open;
      let sourceSyncs = 0;
      fs.open = async (path, ...args) => {
        const handle = await open(path, ...args);
        if (path === ${JSON.stringify(source)}) {
          const sync = handle.sync.bind(handle);
          handle.sync = async () => {
            await sync();
            if (++sourceSyncs === 2) {
              if (${JSON.stringify(failure)} === 'missing') await fs.unlink(${JSON.stringify(archive)});
              else await fs.writeFile(${JSON.stringify(archive)}, 'damaged');
            }
          };
        }
        return handle;
      };
      syncBuiltinESMExports();`;
    await expect(native(setup, 'backup', agent, archive, pin)).rejects.toMatchObject({ stdout: '' });
    expect(await readFile(source)).toEqual(bytes);
    await expect(v7DeviceTool('verify-backup', archive, pin)).rejects.toMatchObject(refusal);
  }), 25_000);

  it('does not confirm archive release if the live record changes during read-back', () => withFixture(async ({ agent }, root) => {
    const pin = await checkpoint(agent);
    const now = (await readSeat(agent)).body.clockFloor;
    const archive = join(root, 'old-copy.json');
    const newer = join(root, 'later-seat');
    const destination = join(root, 'observed-copy.json');
    await v7DeviceTool('backup', agent, archive, pin);
    expect((await run(() => now + 1, 'restore', newer, archive, pin)).code).toBe(0);
    const replacement = await readFile(file(newer));
    const changeAtVerification = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      const open = fs.open;
      fs.open = async (path, ...args) => {
        const handle = await open(path, ...args);
        if (path === ${JSON.stringify(destination)}) {
          const sync = handle.sync.bind(handle);
          handle.sync = async () => {
            await sync();
            await fs.rename(${JSON.stringify(file(newer))}, ${JSON.stringify(file(agent))});
          };
        }
        return handle;
      };
      syncBuiltinESMExports();`;
    await expect(native(changeAtVerification, 'backup', agent, destination, pin)).rejects.toMatchObject({
      code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '',
    });
    expect(await readFile(file(agent))).toEqual(replacement);
    expect((await v7DeviceTool('verify-backup', destination, pin)).stdout.trim()).toBe('backup=verified');
  }), 25_000);

  it.each(['before', 'after'])('retains the correct clock floor across an expired restore stopped %s rename', (cut) => withFixture(async ({ executor }, root) => {
    const archive = join(root, 'copy.json');
    const firstDestination = join(root, 'successor');
    const pin = await checkpoint(executor);
    expect((await v7DeviceTool('backup', executor, archive, pin)).stdout).toBe('backup=verified\n');
    const original = await readSeat(executor);
    const state = original.body.state;
    if (state.phase !== 'executor') throw new Error('Expected enrolled executor');
    const expiredAt = state.grant.body.header.expiresAt + 1;
    await rename(executor, join(root, 'fenced-executor'));
    const setup = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      Date.now = () => ${expiredAt};
      const rename = fs.rename;
      fs.rename = async (from, to) => {
        if (to !== ${JSON.stringify(file(firstDestination))}) return rename(from, to);
        if (${JSON.stringify(cut)} === 'after') await rename(from, to);
        process.exit(91);
      };
      syncBuiltinESMExports();`;
    await expect(native(setup, 'restore', firstDestination, archive, pin)).rejects.toMatchObject({ code: 91, stdout: '' });
    if (cut === 'before') {
      await expect(readFile(file(firstDestination))).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(v7DeviceTool('checkpoint', firstDestination)).rejects.toMatchObject(refusal);
    } else {
      const surviving = await readSeat(firstDestination);
      expect(surviving.body.clockFloor).toBe(expiredAt);
      expect(surviving.body.generation).toBe(original.body.generation + 1);
      expect(await checkpoint(firstDestination)).not.toBe(pin);
      await expect(native(`Date.now = () => ${original.body.clockFloor};`, 'open', firstDestination))
        .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    }
    await expect(v7DeviceTool('restore', firstDestination, archive, pin))
      .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
  }), 25_000);

  it.each(['open', 'restore'] as const)('refuses operational %s when the grant expires at directory sync', (command) => withFixture(async ({ executor }, root) => {
    const source = await readSeat(executor);
    const state = source.body.state;
    if (state.phase !== 'executor') throw new Error('Missing executor seat');
    const deadline = state.grant.body.header.expiresAt;
    const pin = await checkpoint(executor);
    const archive = join(root, 'expiry-backup.json');
    await v7DeviceTool('backup', executor, archive, pin);
    const target = command === 'open' ? executor : join(root, 'expired-restore');
    const args = command === 'open' ? ['open', target] : ['restore', target, archive, pin];
    const setup = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      let now = ${deadline - 1};
      Date.now = () => now;
      const open = fs.open;
      fs.open = async (...args) => {
        const handle = await open(...args);
        if (args[0] === ${JSON.stringify(target)}) {
          const sync = handle.sync.bind(handle);
          handle.sync = async () => { await sync(); now = ${deadline}; };
        }
        return handle;
      };
      syncBuiltinESMExports();`;
    await expect(native(setup, ...args)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.credential_expired, stdout: '' });
    expect((await readSeat(target)).body.clockFloor).toBeGreaterThanOrEqual(deadline);
    await expect(native(`Date.now = () => ${deadline - 1};`, 'open', target))
      .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
  }), 25_000);

  it('keeps a durable predecessor floor when the business rename is lost before directory fsync', () => withFixture(async ({ executor, id, archive }, root) => {
    const source = file(executor);
    const first = await readSeat(executor);
    const now = first.body.clockFloor + 1_000;
    const previous = join(root, 'predecessor-at-business-rename');
    const setup = `
      import fs from 'node:fs/promises';
      import { syncBuiltinESMExports } from 'node:module';
      Date.now = () => ${now};
      const rename = fs.rename;
      const open = fs.open;
      let pending = false;
      fs.rename = async (from, to) => {
        if (to === ${JSON.stringify(source)} && JSON.parse(await fs.readFile(from, 'utf8')).body.state.staticObjectId === ${JSON.stringify(id)}) {
          await fs.link(to, ${JSON.stringify(previous)});
          pending = true;
        }
        await rename(from, to);
      };
      fs.open = async (path, ...args) => {
        const handle = await open(path, ...args);
        if (path === ${JSON.stringify(executor)} && pending) {
          handle.sync = async () => {
            await rename(${JSON.stringify(previous)}, ${JSON.stringify(source)});
            process.exit(91);
          };
        }
        return handle;
      };
      syncBuiltinESMExports();`;
    await expect(native(setup, 'pin-static', executor, archive, id)).rejects.toMatchObject({ code: 91, stdout: '' });
    const surviving = await readSeat(executor);
    expect(surviving.body).toMatchObject({ state: first.body.state, clockFloor: now });
    expect(surviving.body.generation).toBeGreaterThan(first.body.generation);
    await expect(native(`Date.now = () => ${now - 1};`, 'open', executor))
      .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
    await expect(stat(join(executor, `static-${id}.json`))).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it.each([['propose', 'rollback'], ['propose', 'expiry'], ['restore', 'rollback'], ['restore', 'expiry']] as const)(
    'does not install current authority if %s sees %s while staging the first record', (command, boundary) => withFixture(async ({ owner, executor }, root) => {
      const input = join(owner, 'genesis.json');
      const genesis = v7GenesisSchema.parse(JSON.parse(await readFile(input, 'utf8')));
      const target = join(root, 'staged-seat');
      const source = await readSeat(executor);
      const state = source.body.state;
      if (state.phase !== 'executor') throw new Error('Missing executor seat');
      const pin = await checkpoint(executor);
      const archive = join(root, 'staging-backup');
      await v7DeviceTool('backup', executor, archive, pin);
      const args = command === 'propose' ? ['propose', 'executor', target, input, v7SignedDigest(genesis)] : ['restore', target, archive, pin];
      const deadline = command === 'propose' ? genesis.body.expiresAt : state.grant.body.header.expiresAt;
      const changed = boundary === 'rollback' ? deadline - 2 : deadline;
      const setup = `
        import fs from 'node:fs/promises';
        import { syncBuiltinESMExports } from 'node:module';
        let now = ${deadline - 1};
        Date.now = () => now;
        const open = fs.open;
        fs.open = async (path, flags, ...args) => {
          const handle = await open(path, flags, ...args);
          if (flags === 'wx' && path.startsWith(${JSON.stringify(join(target, '.pending-'))})) {
            const sync = handle.sync.bind(handle);
            handle.sync = async () => { await sync(); now = ${changed}; };
          }
          return handle;
        };
        syncBuiltinESMExports();`;
      await expect(native(setup, ...args)).rejects.toMatchObject({ stdout: '', code: EXIT_CODE_BY_ERROR_CODE[
        boundary === 'rollback' ? 'conflict' : 'credential_expired'
      ] });
      if (command === 'restore' && boundary === 'expiry') {
        expect((await readSeat(target)).body.clockFloor).toBe(deadline);
        await expect(native(`Date.now = () => ${deadline - 1};`, 'open', target))
          .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' });
      } else {
        await expect(stat(file(target))).rejects.toMatchObject({ code: 'ENOENT' });
      }
      await expect(stat(join(target, 'proposal.json'))).rejects.toMatchObject({ code: 'ENOENT' });
    }), 25_000);

  it('keeps an empty static pin when its grant expires after CAS', () => withFixture(async ({ executor, id, archive }) => {
    const { state } = (await readSeat(executor)).body;
    if (state.phase !== 'executor') throw new Error('Missing executor seat');
    const deadline = state.grant.body.header.expiresAt;
    let now = deadline - 1;
    const original = localFiles.replaceV7Bytes;
    const store = vi.spyOn(localFiles, 'replaceV7Bytes').mockImplementation((directory, name, bytes, compare, admit, gate) =>
      original(directory, name, bytes, async () => {
        const checked = await compare();
        const { state } = v7SeatSchema.parse(JSON.parse(Buffer.from(bytes).toString())).body;
        if (checked.ok && state.phase === 'executor' && state.staticObjectId === id) now = deadline;
        return checked;
      }, admit, gate));
    try {
      const result = await run(() => now, 'pin-static', executor, archive, id);
      expect(result.code).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
      expect(result.out).not.toHaveBeenCalled();
      expect((await readSeat(executor)).body).toMatchObject({ clockFloor: deadline, state });
      await expect(readFile(join(executor, `static-${id}.json`))).rejects.toMatchObject({ code: 'ENOENT' });
    } finally { store.mockRestore(); }
  }), 25_000);

  it('only persists time for a static refusal after the clock was read', () => withFixture(async ({ executor, id, archive }, root) => {
    const floor = (await readSeat(executor)).body.clockFloor;
    const clock = vi.fn(() => floor);
    const early = await run(clock, 'pin-static', executor, archive, 'A'.repeat(43));
    expect(early.code).toBe(EXIT_CODE_BY_ERROR_CODE.forbidden);
    expect(clock).not.toHaveBeenCalled();
    expect((await readSeat(executor)).body.clockFloor).toBe(floor);
    expect((await run(clock, 'pin-static', executor, archive, id)).code).toBe(0);
    const pinned = await readSeat(executor);
    const output = join(executor, `static-${id}.json`);
    await rename(output, join(root, 'confirmed-static'));
    await writeFile(output, 'occupied', { mode: 0o600 });
    const publish = localFiles.publishV7Bytes;
    let now = floor + 1;
    const duringPublish = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation(async (...args) => {
      const result = await publish(...args);
      if (!result.ok) now = floor + 3;
      return result;
    });
    try {
      const late = await run(() => now, 'pin-static', executor, archive, id);
      expect(late.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(late.out).not.toHaveBeenCalled();
    } finally { duringPublish.mockRestore(); }
    expect(await readFile(output, 'utf8')).toBe('occupied');
    expect((await readSeat(executor)).body).toMatchObject({ clockFloor: now, state: pinned.body.state });
    const reopened = await run(() => now - 1, 'open', executor);
    expect(reopened.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(reopened.out).not.toHaveBeenCalled();
  }), 25_000);

  it.each(['later generation', 'same generation'] as const)('compares the seat used by pin-static with a valid %s record', (relation) => withFixture(async ({ executor, id, archive }, root) => {
    const source = file(executor);
    const backup = join(root, 'seat-copy.json');
    const scratch = join(root, 'later-seat');
    const staged = join(root, 'staged-seat');
    const original = await readSeat(executor);
    const pin = await checkpoint(executor);
    const now = original.body.clockFloor;
    await v7DeviceTool('backup', executor, backup, pin);
    expect((await run(() => now + 1, 'restore', scratch, backup, pin)).code).toBe(0);
    const checkedAt = relation === 'same generation' ? now + 2 : now;
    if (relation === 'same generation') {
      expect((await run(() => checkedAt, 'open', executor)).code).toBe(0);
      expect((await readSeat(executor)).body.generation).toBe((await readSeat(scratch)).body.generation);
      expect(await checkpoint(executor)).not.toBe(await checkpoint(scratch));
    }
    const later = await readFile(file(scratch));
    await copyFile(file(scratch), staged);
    const clock = vi.fn(() => checkedAt).mockImplementationOnce(() => {
      renameSync(staged, source);
      return checkedAt;
    });
    const result = await run(clock, 'pin-static', executor, archive, id);
    expect(result.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(result.out).not.toHaveBeenCalled();
    expect(await readFile(source)).toEqual(later);
    await expect(readFile(join(executor, `static-${id}.json`))).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('cannot resume an earlier prepare after cancellation at the same clock', () => withFixture(async ({ agent }, root) => {
    const source = file(agent);
    const now = (await readSeat(agent)).body.clockFloor;
    const input = join(root, 'input.json');
    const output = join(root, 'occupied-intent');
    await writeFile(input, v7CanonicalBytes({ format: 7, purpose: 'synthetic local approval' }), { mode: 0o600 });
    await writeFile(output, 'occupied', { mode: 0o600 });
    const before = await readSeat(agent);
    const beforePin = await checkpoint(agent);
    const savedPrepare = join(root, 'prepared-copy');
    const publish = localFiles.publishV7Bytes;
    const remember = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation(async (...args) => {
      if (args[0] === output) await copyFile(source, savedPrepare);
      return publish(...args);
    });
    try {
      const stopped = await run(() => now, 'intent', agent, input, output);
      expect(stopped.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(stopped.out).not.toHaveBeenCalled();
    } finally { remember.mockRestore(); }
    const canceled = await readSeat(agent);
    expect(canceled.body.state).toEqual(before.body.state);
    expect(canceled.body.generation).toBe(before.body.generation + 2);
    expect(canceled.body.clockFloor).toBe(now);
    expect(await checkpoint(agent)).not.toBe(beforePin);
    const current = await readFile(source);
    const replacement = join(root, 'committed-cancellation');
    await copyFile(source, replacement);
    await rename(output, join(root, 'preserved-foreign-output'));
    await rename(savedPrepare, source);
    const clock = vi.fn(() => now).mockImplementationOnce(() => {
      renameSync(replacement, source);
      return now;
    });
    const resumed = await run(clock, 'resume-intent', agent, output);
    expect(resumed.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    expect(resumed.out).not.toHaveBeenCalled();
    expect(await readFile(source)).toEqual(current);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await run(() => now, 'intent', agent, input, output)).code).toBe(0);
  }), 25_000);

  it('checks a settled active handle immediately before linking even without a new clock sample', () => withFixture(async ({ agent }, root) => {
    const source = file(agent);
    const now = (await readSeat(agent)).body.clockFloor;
    const input = join(root, 'input.json');
    const output = join(root, 'lost-intent');
    const scratch = join(root, 'scratch');
    const archive = join(root, 'copy.json');
    await writeFile(input, v7CanonicalBytes({ format: 7, purpose: 'synthetic local approval' }), { mode: 0o600 });
    expect((await run(() => now, 'intent', agent, input, output)).code).toBe(0);
    const pin = await checkpoint(agent);
    await v7DeviceTool('backup', agent, archive, pin);
    expect((await run(() => now, 'restore', scratch, archive, pin)).code).toBe(0);
    const replacement = await readFile(file(scratch));
    await rename(output, join(root, 'saved-intent'));
    const publish = localFiles.publishV7Bytes;
    const during = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation(async (path, bytes, guard) => {
      if (path === output) await rename(file(scratch), source);
      return publish(path, bytes, guard);
    });
    try {
      const resumed = await run(() => now, 'resume-intent', agent, output);
      expect(resumed.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
      expect(resumed.out).not.toHaveBeenCalled();
    } finally { during.mockRestore(); }
    expect(await readFile(source)).toEqual(replacement);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }), 25_000);

  it('refuses symlink seat directories regardless of trailing separators', () => withFixture(async ({ agent }, root) => {
    const alias = join(root, 'symlink-seat');
    const archive = join(root, 'symlink-archive');
    const pin = await checkpoint(agent);
    const bytes = await readFile(file(agent));
    await symlink(agent, alias);
    const spellings = [alias, `${alias}/`, `${alias}/.`];
    for (const path of spellings) await expect(v7DeviceTool('receipt-status', path)).rejects.toMatchObject(refusal);
    for (const path of spellings) await expect(v7DeviceTool('checkpoint', path)).rejects.toMatchObject(refusal);
    for (const path of spellings) await expect(v7DeviceTool('backup', path, archive, pin)).rejects.toMatchObject(refusal);
    await expect(readFile(archive)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await readFile(file(agent))).equals(bytes)).toBe(true);
    expect(await readlink(alias)).toBe(agent);
    expect((await v7DeviceTool('receipt-status', `${agent}/`)).stdout).toContain('"lastSigned":null');
    expect((await v7DeviceTool('backup', `${agent}/`, archive, pin)).stdout).toBe('backup=verified\n');
  }), 25_000);

  it('withholds a read-only status line when the seat changes before its emission', () => withFixture(async ({ agent }, root) => {
    const stale = await readFile(file(agent));
    expect((await run(Date.now, 'open', agent)).code).toBe(0);
    const current = await readFile(file(agent));
    expect(current.equals(stale)).toBe(false);
    const swap = join(root, 'emission-stale-seat');
    const status = wire.v7ConsoleStatus;
    const planted = vi.spyOn(wire, 'v7ConsoleStatus').mockImplementation((line) => {
      writeFileSync(swap, stale, { mode: 0o600 });
      renameSync(swap, file(agent));
      return status(line);
    });
    try {
      const result = await run(Date.now, 'receipt-status', agent);
      expect(planted).toHaveBeenCalledOnce();
      expect(result.out).not.toHaveBeenCalled();
      expect(result.stderr.mock.calls).toEqual([['executor: conflict\n']]);
      expect(result.code).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    } finally { planted.mockRestore(); }
    expect((await readFile(file(agent))).equals(stale)).toBe(true);
  }), 25_000);

  it.runIf(process.platform === 'linux')('refuses a unix socket in place of the seat record', () => withFixture(async ({ agent }, root) => {
    const state = file(agent);
    const moved = join(root, 'socket-displaced-seat');
    await rename(state, moved);
    const server = createServer();
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(state, resolve); });
    try {
      const before = await stat(state);
      expect(before.isSocket()).toBe(true);
      for (const args of [['receipt-status', agent], ['checkpoint', agent], ['open', agent]]) {
        await expect(v7DeviceTool(...args)).rejects.toMatchObject(refusal);
      }
      const after = await stat(state);
      expect([after.ino, after.mtimeMs, after.isSocket()]).toEqual([before.ino, before.mtimeMs, true]);
      expect((await readFile(moved)).byteLength).toBeGreaterThan(0);
    } finally {
      await new Promise<void>((resolve) => { server.close(() => { resolve(); }); });
    }
  }), 25_000);

  it('refuses symlinked and missing live authority through every seat reader', () => withFixture(async ({ agent }, root) => {
    const state = file(agent);
    const moved = join(root, 'fenced-seat');
    const output = join(root, 'recovery.json');
    const input = join(root, 'input.json');
    await writeFile(input, v7CanonicalBytes({ format: 7, purpose: 'synthetic local approval' }), { mode: 0o600 });
    const now = (await readSeat(agent)).body.clockFloor;
    const publish = localFiles.publishV7Bytes;
    const interrupted = vi.spyOn(localFiles, 'publishV7Bytes').mockImplementation((...args) => {
      if (args[0] === output) throw new Error('Interrupted after durable prepare');
      return publish(...args);
    });
    try {
      expect((await run(() => now, 'intent', agent, input, output)).code).toBe(EXIT_CODE_BY_ERROR_CODE.internal);
    } finally { interrupted.mockRestore(); }
    expect((await readSeat(agent)).body.state.phase).toBe('agent-export');
    const original = await readFile(state);
    for (const code of ['EACCES', 'EIO']) {
      const setup = `
        import fs from 'node:fs/promises';
        import { syncBuiltinESMExports } from 'node:module';
        const open = fs.open;
        fs.open = (path, ...args) => path === ${JSON.stringify(state)} ?
          Promise.reject(Object.assign(new Error('Synthetic local I/O error'), { code: ${JSON.stringify(code)} })) : open(path, ...args);
        syncBuiltinESMExports();`;
      await expect(native(setup, 'receipt-status', agent)).rejects.toMatchObject({
        code: EXIT_CODE_BY_ERROR_CODE.internal, stdout: '', stderr: 'executor: internal\n',
      });
    }
    await rename(state, moved);
    const refuseAll = async () => {
      for (const args of [['resume-intent', agent, output], ['open', agent], ['checkpoint', agent], ['receipt-status', agent], ['intent', agent, input, output]]) {
        await expect(v7DeviceTool(...args)).rejects.toMatchObject(refusal);
      }
      await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    };
    await refuseAll();
    await symlink(moved, state);
    await refuseAll();
    expect(await readlink(state)).toBe(moved);
    expect(await readFile(moved)).toEqual(original);
    await rename(moved, join(root, 'detached'));
    await refuseAll();
    expect(await readlink(state)).toBe(moved);
  }), 25_000);
});

const cuts = ['before-directory-sync', 'after-directory-sync'] as const;
const stopped = { code: powerCutExit, stdout: '' };
const rolledBack = { code: EXIT_CODE_BY_ERROR_CODE.conflict, stdout: '' };

describe('v7 seat power cuts', () => {
  it('orders first enrollment durably and keeps either side of its directory fsync', () => withFixture(async ({ owner }, root) => {
    const source = join(owner, 'genesis.json');
    const pin = v7SignedDigest(v7GenesisSchema.parse(JSON.parse(await readFile(source, 'utf8'))));
    const now = Date.now();
    const propose = (directory: string, options: { cut?: PowerCut; now?: number } = {}) =>
      runTracedExecutor(join(root, `${directory}.trace`), ['propose', 'agent', join(root, directory), source, pin], { now, ...options });
    const proposal = (directory: string) => join(root, directory, 'proposal.json');
    expect((await propose('complete')).code).toBe(0);
    const trace = await readTrace(join(root, 'complete.trace'));
    expectDurableOrder(trace);
    expect([publishedTo(trace, file(join(root, 'complete'))), publishedTo(trace, proposal('complete'))]).toEqual([1, 1]);
    expect(await propose('lost', { cut: { path: file(join(root, 'lost')), nth: 1, when: 'before-directory-sync' } })).toEqual(stopped);
    await expect(readFile(file(join(root, 'lost')))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await propose('lost')).toEqual({ code: EXIT_CODE_BY_ERROR_CODE.approval_invalid, stdout: '' });
    await expect(readFile(proposal('lost'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await propose('kept', { cut: { path: file(join(root, 'kept')), nth: 1, when: 'after-directory-sync' } })).toEqual(stopped);
    const kept = await readFile(file(join(root, 'kept')));
    expect((await readSeat(join(root, 'kept'))).body).toMatchObject({ clockFloor: now, state: { phase: 'proposed' } });
    expect(await propose('kept', { now: now - 1 })).toEqual(rolledBack);
    expect(await readFile(file(join(root, 'kept')))).toEqual(kept);
    await expect(readFile(proposal('kept'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await propose('kept')).stdout).toMatch(/^proposal=[A-Za-z0-9_-]+\n$/u);
    expect((await readFile(proposal('kept'))).byteLength).toBeGreaterThan(0);
  }), 25_000);

  const boundaries = [
    ['prepare', 'seat', 1, 'agent', 'agent-export'],
    ['publication', 'output', 1, 'agent-export', 'agent-export'],
    ['commit', 'seat', 2, 'agent-export', 'agent'],
    ['cancel', 'seat', 2, 'agent-export', 'agent'],
  ] as const;
  it('keeps each agent intent boundary on either side of its directory fsync', () => withFixture(async ({ agent }, root) => {
    const now = (await readSeat(agent)).body.clockFloor;
    const input = join(root, 'input.json');
    const archive = join(root, 'archive.json');
    await writeFile(input, v7CanonicalBytes({ format: 7, purpose: 'synthetic local approval' }), { mode: 0o600 });
    const pin = await checkpoint(agent);
    await v7DeviceTool('backup', agent, archive, pin);
    const complete = join(root, 'complete-intent');
    expect((await runTracedExecutor(join(root, 'complete.trace'), ['intent', agent, input, complete], { now })).code).toBe(0);
    const trace = await readTrace(join(root, 'complete.trace'));
    expectDurableOrder(trace);
    expect([publishedTo(trace, file(agent)), publishedTo(trace, complete)]).toEqual([2, 1]);
    for (const [boundary, target, nth, phase, after] of boundaries) {
      for (const when of cuts) {
        const name = `${boundary}-${when}`;
        const seat = join(root, `seat-${name}`);
        const output = join(root, `intent-${name}`);
        expect((await run(() => now, 'restore', seat, archive, pin)).code).toBe(0);
        if (boundary === 'cancel') await writeFile(output, 'occupied', { mode: 0o600 });
        const cut = { path: target === 'seat' ? file(seat) : output, nth, when };
        expect(await runTracedExecutor(join(root, `${name}.trace`), ['intent', seat, input, output], { now, cut }), name).toEqual(stopped);
        const survived = await readSeat(seat);
        expect(survived.body.state.phase, name).toBe(when === 'before-directory-sync' ? phase : after);
        const linked = await readFile(output).then((bytes) => bytes.byteLength, () => 0);
        const exported = boundary === 'commit' || (boundary === 'publication' && when === 'after-directory-sync');
        expect(linked > 0, name).toBe(exported || boundary === 'cancel');
        const bytes = await readFile(file(seat));
        expect(await runTracedExecutor(join(root, `${name}-rollback.trace`), ['resume-intent', seat, output], { now: now - 1 }), name).toEqual(rolledBack);
        expect(await readFile(file(seat)), name).toEqual(bytes);
        const resumed = await runTracedExecutor(join(root, `${name}-resume.trace`), ['resume-intent', seat, output], { now });
        if (survived.body.state.phase === 'agent' && boundary !== 'commit' || boundary === 'cancel') {
          expect(resumed, name).toEqual(rolledBack);
          continue;
        }
        const mail = v7MailRecordSchema.parse(JSON.parse(await readFile(output, 'utf8')));
        expect(resumed, name).toEqual({ code: 0, stdout: `intent=${mail.id}\n` });
        expect((await readSeat(seat)).body.state, name).toMatchObject({ phase: 'agent', active: { mail: { id: mail.id } } });
      }
    }
  }), 60_000);
});
