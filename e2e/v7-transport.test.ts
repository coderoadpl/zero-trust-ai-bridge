import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { generateV7KeyPair } from '#adapters/crypto/v7-keys.ts';
import { sealV7StoredVersion } from '#adapters/crypto/v7-record.ts';
import { parseV7StoredVersion, v7SigningBytes, v7TrialStaticHeader } from '#core/contract/v7-record.ts';
import { v7RelayMediaType } from '#core/contract/v7-relay.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';

import { executeV7Transfer } from '../apps/owner/src/transport/composition.ts';

const origin = 'https://relay-v7.invalid';
const token = 'A'.repeat(43);
const hash = (wire: Uint8Array) => createHash('sha256').update(wire).digest('base64url');

describe('local ciphertext transport and file boundary', () => {
  it('scopes credentials, parses receipts, and refuses changed or unsealed download contents', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-transfer-'));
    const request = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', request);
    try {
      const reader = join(directory, 'reader');
      const writer = join(directory, 'writer');
      const malformed = join(directory, 'malformed');
      const input = join(directory, 'input');
      const output = join(directory, 'output');
      const badWire = join(directory, 'bad-wire');
      const tenantId = '00000000-0000-4000-8000-000000000021';
      const sealed = await sealV7StoredVersion(v7TrialStaticHeader({ tenantId, poolId: tenantId, secretId: tenantId }), new Uint8Array([36]), {
        author: generateV7KeyPair(tenantId, 'owner-signing').privateKey,
        executor: generateV7KeyPair(tenantId, 'executor-recipient').publicKey,
        recovery: generateV7KeyPair(tenantId, 'recovery-recipient').publicKey,
      });
      if (!sealed.ok) throw new Error('Invalid sealed transfer fixture');
      const record = parseV7StoredVersion(sealed.value);
      if (!record.ok) throw new Error('Invalid v7 wire fixture');
      const id = hash(v7SigningBytes(record.value.body));
      const foreign = hash(new Uint8Array([19]));
      for (const [scope, path] of [['reader', reader], ['writer', writer]] as const) {
        await writeFile(path, v7CanonicalBytes({ format: 7, origin, scope, token }), { mode: 0o600 });
      }
      await writeFile(malformed, 'not a v7 configuration', { mode: 0o600 });
      await writeFile(input, sealed.value, { mode: 0o600 });
      await writeFile(badWire, 'not a v7 envelope', { mode: 0o600 });
      expect(await executeV7Transfer(['put', directory, input])).toMatchObject({ ok: false });
      expect(await executeV7Transfer(['put', writer, badWire])).toMatchObject({ ok: false });
      expect(await executeV7Transfer(['put', malformed, input])).toMatchObject({ ok: false });
      expect(await executeV7Transfer(['put', reader, input])).toMatchObject({ ok: false });
      expect(await executeV7Transfer(['get', writer, id, output])).toMatchObject({ ok: false });
      expect(await executeV7Transfer(['put', writer, directory])).toMatchObject({ ok: false });
      expect(request).not.toHaveBeenCalled();
      request.mockResolvedValueOnce(Response.json({ format: 7, id: foreign }));
      expect(await executeV7Transfer(['put', writer, input])).toMatchObject({ ok: false });
      request.mockResolvedValueOnce(Response.json({ format: 7, id: hash(sealed.value) }));
      expect(await executeV7Transfer(['put', writer, input])).toMatchObject({ ok: false });
      request.mockResolvedValueOnce(Response.json({ format: 7, id }));
      expect(await executeV7Transfer(['put', writer, input])).toEqual({ ok: true, value: `object=${id}` });
      request.mockResolvedValueOnce(new Response(Uint8Array.from(sealed.value)));
      expect(await executeV7Transfer(['get', reader, id, output])).toMatchObject({ ok: false });
      const reply = (wire: Uint8Array) => new Response(Uint8Array.from(wire), { headers: { 'Content-Type': v7RelayMediaType } });
      request.mockResolvedValueOnce(reply(new Uint8Array([37])));
      expect(await executeV7Transfer(['get', reader, id, output])).toMatchObject({ ok: false });
      request.mockResolvedValueOnce(reply(sealed.value));
      expect(await executeV7Transfer(['get', reader, foreign, output])).toMatchObject({ ok: false });
      request.mockResolvedValueOnce(reply(sealed.value));
      expect(await executeV7Transfer(['get', reader, id, output])).toEqual({ ok: true, value: `object=${id}` });
      expect(await readFile(output)).toEqual(Buffer.from(sealed.value));
    } finally {
      vi.unstubAllGlobals();
      await rm(directory, { force: true, recursive: true });
    }
  });
});
