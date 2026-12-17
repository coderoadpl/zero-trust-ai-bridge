import { chmod, mkdir, mkdtemp, readFile, readdir, readlink, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { z } from 'zod';

import { ok } from '#core/domain/result.ts';
import { v7MaxWireBytes } from '#core/contract/v7-wire.ts';

import { publishV7Bytes, readV7Bytes, readV7File, withV7Lock, writeV7BytesExclusive } from './v7-local-store.ts';

describe('local v7 raw fixture files', () => {
  it('requires an ordinary bounded private file and never follows a symlink or replaces an existing output', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-file-'));
    try {
      const input = join(directory, 'input');
      const output = join(directory, 'output');
      const alias = join(directory, 'alias');
      const other = join(directory, 'directory');
      await mkdir(other);
      await writeFile(input, 'fixture', { mode: 0o600 });
      const read = await readV7Bytes(input, 7, true);
      expect(read).toEqual({ ok: true, value: new TextEncoder().encode('fixture') });
      await chmod(input, 0o644);
      expect(await readV7Bytes(input, 7, true)).toMatchObject({ ok: false });
      expect(await readV7Bytes(input, 6)).toMatchObject({ ok: false });
      expect(await readV7Bytes(other, 7)).toMatchObject({ ok: false });
      await symlink(input, alias);
      await expect(readV7Bytes(alias, 7)).rejects.toMatchObject({ code: 'ELOOP' });
      expect(await readV7Bytes(input, 7)).toEqual(read);
      const value = new Uint8Array([11]);
      await writeV7BytesExclusive(output, value);
      await expect(writeV7BytesExclusive(output, new Uint8Array([19]))).rejects.toMatchObject({ code: 'EEXIST' });
      expect(await readFile(output)).toEqual(Buffer.from(value));
      await writeFile(input, '');
      expect(await readV7Bytes(input, 7)).toMatchObject({ ok: false });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('publishes identical private bytes idempotently and refuses symlinks or invalid output names', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-publish-'));
    try {
      const output = join(directory, 'output');
      const alias = join(directory, 'alias');
      const bytes = new Uint8Array([19]);
      expect(await publishV7Bytes(output, bytes)).toEqual(ok(true));
      expect(await publishV7Bytes(output, bytes)).toEqual(ok(true));
      await symlink(output, alias);
      expect(await publishV7Bytes(alias, bytes)).toMatchObject({ error: { code: 'conflict' } });
      await chmod(output, 0o644);
      expect(await publishV7Bytes(output, bytes)).toMatchObject({ error: { code: 'conflict' } });
      await expect(publishV7Bytes(join(directory, 'a'.repeat(256)), bytes)).rejects.toMatchObject({ code: 'ENAMETOOLONG' });
      expect(await readdir(directory)).toEqual(['alias', 'output']);
      expect(await readFile(output)).toEqual(Buffer.from(bytes));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects unexpected local state and ambiguous lock markers without invoking the custody action', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-marker-'));
    try {
      const input = join(directory, 'input');
      const alias = join(directory, 'alias');
      await writeFile(input, Buffer.alloc(v7MaxWireBytes + 1));
      await symlink(input, alias);
      expect(await readV7File(input, z.string())).toMatchObject({ ok: false });
      await expect(readV7File(alias, z.string())).rejects.toMatchObject({ code: 'ELOOP' });
      const marker = join(directory, '.v7-lock-not-a-valid-marker');
      await mkdir(marker);
      const task = () => Promise.resolve(ok('entered'));
      expect(await withV7Lock(directory, task)).toMatchObject({ ok: false, error: { code: 'conflict' } });
      await rm(marker, { recursive: true });
      const bootId = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
      const namespace = (await readlink('/proc/self/ns/pid')).slice(5, -1);
      const suffix = '1.00000000-0000-4000-8000-000000000022';
      const foreign = join(directory, `.v7-lock-${bootId}.0.1.${suffix}`);
      await mkdir(foreign);
      expect(await withV7Lock(directory, task)).toMatchObject({ ok: false, error: { code: 'conflict' } });
      await rm(foreign, { recursive: true });
      const pidOutsideLinuxRange = '99999999';
      const stale = join(directory, `.v7-lock-${bootId}.${namespace}.${pidOutsideLinuxRange}.${suffix}`);
      await mkdir(stale);
      expect(await withV7Lock(directory, task)).toEqual({ ok: true, value: 'entered' });
    } finally {
      await rm(directory, { force: true, recursive: true });
    }
  });

});
