import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { v7MailboxLimits } from '#core/contract/v7-mailbox.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';

const digest = 'A'.repeat(43);
const delivery = 'B'.repeat(42) + 'A';
const origin = 'https://mail.invalid';
const record = { format: 7, id: digest, kind: 'intent', payload: 'AA' };
const write = (path: string, value: unknown) => writeFile(path, v7CanonicalBytes(value), { mode: 0o600 });

const cli = async (args: string[], fetch: typeof globalThis.fetch = vi.fn()) => {
  const previous = { argv: process.argv, exit: process.exitCode };
  const output = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  const errors = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
  vi.stubGlobal('fetch', fetch);
  vi.resetModules();
  try {
    process.argv = [process.execPath, 'v7-mail', ...args];
    await import('./main.ts');
    return { exit: process.exitCode, out: output.mock.calls.map(([bytes]) => typeof bytes === 'string' ? bytes : Buffer.from(bytes).toString('utf8')).join(''),
      error: errors.mock.calls.map(([bytes]) => typeof bytes === 'string' ? bytes : Buffer.from(bytes).toString('utf8')).join('') };
  } finally {
    process.argv = previous.argv;
    process.exitCode = previous.exit;
    output.mockRestore();
    errors.mockRestore();
    vi.unstubAllGlobals();
  }
};

const fixture = async (test: (config: string, mail: string, directory: string) => Promise<void>) => {
  const directory = await mkdtemp(join(tmpdir(), 'ztab-v7-mail-cli-'));
  const config = join(directory, 'config.json');
  const mail = join(directory, 'mail.json');
  try {
    await write(config, { format: 7, token: digest, origin });
    await write(mail, record);
    await test(config, mail, directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
};

describe('v7 mailbox command', () => {
  it('sends and ACKs with one canonical status and keeps a polled envelope in a private file', () => fixture(async (config, mail, dir) => {
    const queued = { format: 7, id: digest, status: 'queued' };
    const acked = { ...queued, status: 'acked' };
    const fetch = vi.fn<typeof globalThis.fetch>()
      .mockResolvedValueOnce(Response.json(queued)).mockResolvedValueOnce(Response.json({ format: 7, record, delivery }))
      .mockResolvedValueOnce(Response.json(acked)).mockResolvedValueOnce(Response.json({ format: 7, record: null, delivery: null }));
    expect(await cli([config, 'send', 'intents', mail], fetch)).toMatchObject({ exit: 0, out: new TextDecoder().decode(v7CanonicalBytes(queued)) });
    const output = join(dir, 'polled.json');
    const polled = await cli([config, 'poll', 'intents', output], fetch);
    expect(polled.exit).toBe(0);
    expect(JSON.parse(polled.out)).toEqual({ format: 7, recordId: digest, delivery, executorConnectivity: 'unknown' });
    expect(await readFile(output)).toEqual(Buffer.from(v7CanonicalBytes(record)));
    expect(await cli([config, 'ack', 'intents', digest, delivery], fetch)).toMatchObject({ exit: 0 });
    const empty = await cli([config, 'poll', 'intents', join(dir, 'missing.json')], fetch);
    expect(JSON.parse(empty.out)).toEqual({ format: 7, recordId: null, delivery: null, executorConnectivity: 'unknown' });
    await expect(readFile(join(dir, 'missing.json'))).rejects.toMatchObject({ code: 'ENOENT' });
  }));

  it('refuses unsafe local input before transport and reports known mailbox errors without echoing content', () => fixture(async (config, mail, dir) => {
    const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(Response.json({ format: 7, error: 'queue_full' }, { status: 429 }));
    const broad = join(dir, 'broad');
    const broken = join(dir, 'broken');
    const linked = join(dir, 'link');
    const oversized = join(dir, 'oversized');
    await writeFile(broad, await readFile(config), { mode: 0o644 });
    await write(broken, { format: 6 });
    await symlink(config, linked);
    await writeFile(oversized, Buffer.alloc(v7MailboxLimits.requestBytes + 1), { mode: 0o600 });
    expect((await cli([], fetch)).exit).toBe(2);
    expect((await cli([broad, 'send', 'intents', mail], fetch)).exit).toBe(10);
    expect((await cli([linked, 'send', 'intents', mail], fetch)).exit).toBe(10);
    expect((await cli([dir, 'send', 'intents', mail], fetch)).exit).toBe(10);
    expect((await cli([broken, 'send', 'intents', mail], fetch)).exit).toBe(2);
    expect((await cli([config, 'send', 'intents', oversized], fetch)).exit).toBe(10);
    expect((await cli([config, 'send', 'intents', broken], fetch)).exit).toBe(2);
    expect(fetch).not.toHaveBeenCalled();
    expect(await cli([config, 'poll', 'intents', mail], fetch)).toEqual({ exit: 35, out: '', error: 'v7-mail: queue_full\n' });
  }));
});
