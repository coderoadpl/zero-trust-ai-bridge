import { sign } from 'node:crypto';
import { mkdirSync, renameSync } from 'node:fs';
import { mkdtemp, readFile, rename, rm, rmdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { runCommand } from './v7-command.ts';
import { v7PrivateKey, v7PublicKey } from '#adapters/crypto/v7-credentials.ts';
import { v7WireObjectId } from '#adapters/crypto/v7-object-id.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7OwnerFixtureSchema } from '#core/contract/v7-enrollment.ts';

import { seatHead, v7SeatFile, v7SeatSchema } from '#core/contract/v7-seat.ts';
import { encodeV7StoredVersion, parseV7StoredVersion, v7SigningBytes, v7TrialStaticHeader } from '#core/contract/v7-record.ts';

import { makeV7Fixture, ownerTool, v7DeviceTool } from '../scripts/v7-fixture.ts';

const withFixture = async (test: (fixture: Awaited<ReturnType<typeof makeV7Fixture>>) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-static-'));
  try {
    await test(await makeV7Fixture(directory));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
};

const loadHead = async (directory: string) => {
  const head = seatHead(v7SeatSchema.parse(JSON.parse(await readFile(join(directory, v7SeatFile), 'utf8'))).body);
  if (!head) throw new Error('Expected executor seat');
  return head;
};

const verifyExpiry = (duringOpen: boolean) => withFixture(async ({ executor, archive, id }) => {
  const head = await loadHead(executor);
  const expiry = head.grant.body.header.expiresAt;
  const output = join(executor, 'opened-static');
  const args = ['pin-static', executor, archive, id];
  const clock = vi.fn(() => expiry);
  if (duringOpen) clock.mockReturnValueOnce(head.clockFloor);
  expect(await runCommand(args, vi.fn(), vi.fn(), clock)).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
  expect(clock).toHaveBeenCalledTimes(duringOpen ? 3 : 2);
  await expect(readFile(join(executor, `static-${id}.json`))).rejects.toMatchObject({ code: 'ENOENT' });
  await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
  await expect(v7DeviceTool(...args)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict });
  expect((await loadHead(executor)).clockFloor).toBe(expiry);
  await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
});

describe('v7 offline static custody', () => {
  it('commits only the first owner envelope and exports it without sealing another', () => withFixture(async ({ owner, archive, id }) => {
    const output = join(owner, 'alternate.json');
    const input = join(owner, 'alternate-input');
    await writeFile(input, 'synthetic replacement', { mode: 0o600 });
    await expect(ownerTool('seal-static', owner, input, output)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict });
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await ownerTool('export-static', owner, output)).stdout.trim()).toBe(`object=${id}`);
    expect(await readFile(output)).toEqual(await readFile(archive));
  }), 20_000);

  it('refuses another authentic envelope at the same coordinates after restart and restore', () => withFixture(async ({ owner, executor, archive, id }) => {
    const fixture = v7OwnerFixtureSchema.parse(JSON.parse(await readFile(join(owner, 'owner.json'), 'utf8')));
    const { genesis, keys, issuer } = fixture;
    const { tenantId, signing, recovery: recoverySpki } = genesis.body;
    if (!issuer) throw new Error('Missing fixture issuer');
    const author = v7PrivateKey(tenantId, 'owner-signing', keys.signing, signing);
    const recipient = v7PublicKey(tenantId, 'executor-recipient', issuer.roster.executor.body.proposal.recipient);
    const recovery = v7PublicKey(tenantId, 'recovery-recipient', recoverySpki);
    if (!author || !recipient || !recovery) throw new Error('Missing fixture keys');
    const fork = await sealV7StoredVersion(v7TrialStaticHeader(genesis.body), Buffer.from('synthetic fork'), {
      author: { tenantId, purpose: 'owner-signing', key: author.key },
      executor: { tenantId, purpose: 'executor-recipient', key: recipient.key },
      recovery: { tenantId, purpose: 'recovery-recipient', key: recovery.key },
    });
    if (!fork.ok) throw new Error('Could not generate authenticated fork');
    const forkId = v7WireObjectId(fork.value);
    if (!forkId.ok) throw new Error('Invalid authenticated fork');
    expect(forkId.value).not.toBe(id);
    const other = join(owner, 'fork.json');
    await writeFile(other, fork.value);
    await v7DeviceTool('pin-static', executor, archive, id);
    const output = join(executor, 'opened-static');
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    const rejected = (seat = executor) => expect(v7DeviceTool('pin-static', seat, other, forkId.value))
      .rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict });
    const result = await runCommand(['pin-static', executor, other, forkId.value], vi.fn(), vi.fn());
    expect(result).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
    await rejected();
    const checkpoint = (await v7DeviceTool('checkpoint', executor)).stdout.trim().split('=')[1] ?? '';
    const savedHead = join(owner, 'archive.json');
    await v7DeviceTool('backup', executor, savedHead, checkpoint);
    const restored = `${executor}-restored`;
    await rename(executor, `${executor}-fenced`);
    await v7DeviceTool('restore', restored, savedHead, checkpoint);
    await rejected(restored);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    const first = parseV7StoredVersion(await readFile(archive));
    if (!first.ok) throw new Error('Invalid original v7 envelope');
    const forged = join(restored, 'forged-signature.json');
    await writeFile(forged, encodeV7StoredVersion({ ...first.value, signature: Buffer.alloc(64).toString('base64url') }));
    expect(await runCommand(['pin-static', restored, forged, id], vi.fn(), vi.fn())).toBe(EXIT_CODE_BY_ERROR_CODE.unauthorized);
    await expect(readFile(output)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await v7DeviceTool('pin-static', restored, archive, id)).stdout.trim()).toBe('static=pinned');
  }), 20_000);

  it('keeps the pin across an output collision and recognizes an independently signed copy of the exact object', () => withFixture(async ({ owner, executor, archive, id }) => {
    const output = join(executor, `static-${id}.json`);
    const parsed = parseV7StoredVersion(await readFile(archive));
    const fixture = v7OwnerFixtureSchema.parse(JSON.parse(await readFile(join(owner, 'owner.json'), 'utf8')));
    const { tenantId, signing } = fixture.genesis.body;
    const author = v7PrivateKey(tenantId, 'owner-signing', fixture.keys.signing, signing);
    if (!parsed.ok || !author) throw new Error('Missing fixture authority');
    const call = () => v7DeviceTool('pin-static', executor, archive, id);
    await writeFile(output, 'occupied', { mode: 0o600 });
    await expect(call()).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict });
    expect((await loadHead(executor)).staticObjectId).toBe(id);
    expect(await readFile(output, 'utf8')).toBe('occupied');
    const invalid = encodeV7StoredVersion({ ...parsed.value, signature: Buffer.alloc(64).toString('base64url') });
    await writeFile(output, invalid);
    await expect(call()).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict });
    expect(await readFile(output)).toEqual(Buffer.from(invalid));
    const signature = sign('sha256', v7SigningBytes(parsed.value.body), { key: author.key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    const alternate = Buffer.from(encodeV7StoredVersion({ ...parsed.value, signature }));
    expect(alternate).not.toEqual(await readFile(archive));
    await writeFile(output, alternate);
    expect((await call()).stdout.trim()).toBe('static=pinned');
    expect(await readFile(output)).toEqual(alternate);
  }), 25_000);

  it('never writes plaintext or state when the head is displaced before the expiry checkpoint', () => withFixture(async ({ executor, archive, id }) => {
    const head = await loadHead(executor);
    const headFile = join(executor, v7SeatFile);
    const checkpoint = (await v7DeviceTool('checkpoint', executor)).stdout.trim();
    const displaced = join(executor, 'displaced-head.json');
    const pinned = await readFile(headFile);
    const expiry = head.grant.body.header.expiresAt;
    const args = ['pin-static', executor, archive, id];
    const clock = vi.fn(() => {
      renameSync(headFile, displaced);
      mkdirSync(headFile);
      return expiry;
    }).mockReturnValueOnce(head.clockFloor);
    expect(await runCommand(args, vi.fn(), vi.fn(), clock)).toBe(EXIT_CODE_BY_ERROR_CODE.approval_invalid);
    await expect(readFile(join(executor, 'opened-static'))).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(displaced)).toEqual(pinned);
    await rmdir(headFile);
    await rename(displaced, headFile);
    expect((await v7DeviceTool('checkpoint', executor)).stdout.trim()).toBe(checkpoint);
    expect(await runCommand(args, vi.fn(), vi.fn(), () => expiry)).toBe(EXIT_CODE_BY_ERROR_CODE.credential_expired);
    expect((await loadHead(executor)).clockFloor).toBe(expiry);
    await expect(v7DeviceTool(...args)).rejects.toMatchObject({ code: EXIT_CODE_BY_ERROR_CODE.conflict });
    await expect(readFile(join(executor, 'opened-static'))).rejects.toMatchObject({ code: 'ENOENT' });
  }), 20_000);

  it('pins clock expiry observed before opening across a restart', () => verifyExpiry(false), 20_000);
  it('pins clock expiry observed during opening across a restart', () => verifyExpiry(true), 20_000);
});
