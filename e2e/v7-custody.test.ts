import { spawn } from 'node:child_process';
import { createHash, createPrivateKey, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import { chmod, cp, mkdir, mkdtemp, open, readFile, readdir, rm, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { PGlite } from '@electric-sql/pglite';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { runV7Participant } from '../apps/executor/src/composition.ts';
import { v7SeatFile, v7SeatSchema } from '../core/contract/v7-seat.ts';
import { v7OwnerFixtureSchema } from '../core/contract/v7-enrollment.ts';
import { encodeV7StoredVersion, parseV7StoredVersion, v7SigningBytes } from '../core/contract/v7-record.ts';
import { v7MailboxMediaType, v7MailPollSchema } from '../core/contract/v7-mailbox.ts';
import { v7HealthSchema, v7ObjectLimits, v7RelayMediaType, v7RelayPaths } from '../core/contract/v7-relay.ts';
import { v7CanonicalBytes } from '../core/contract/v7-wire.ts';
import { smokeV7MailboxCredentials } from '../scripts/smoke-v7-approval.ts';
import { makeV7Fixture, repoRoot, requestV7Loopback, runV7Process, v7DeviceTool, v7FixtureDigest } from '../scripts/v7-fixture.ts';

vi.mock('node:fs/promises', { spy: true });

const planeEntry = join(repoRoot, 'apps/control-plane/src/entry.node.ts');
const transportEntry = join(repoRoot, 'apps/owner/src/transport/main.ts');
const environment = { PATH: process.env.PATH };
const listen = async (server: ReturnType<typeof createServer> | ReturnType<typeof createHttpsServer>) => {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Loopback address missing');
  return address.port;
};

const launch = (settings: NodeJS.ProcessEnv) => {
  const child = spawn(process.execPath, [planeEntry], { env: { ...environment, ...settings }, stdio: ['ignore', 'pipe', 'pipe'] });
  const closed = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
    child.once('close', (code, signal) => { resolve({ code, signal }); });
    child.once('error', reject);
  });
  let out = '';
  let errors = '';
  child.stdout.on('data', (data: Buffer) => { out += data.toString(); });
  child.stderr.on('data', (data: Buffer) => { errors += data.toString(); });
  return {
    logs: () => `${out}${errors}`,
    ready: async () => {
      for (let count = 0; count < 200; count++) {
        const port = /^v7: listening ([1-9][0-9]*)$/mu.exec(out)?.[1];
        if (port) return Number(port);
        if (child.exitCode !== null) throw new Error('V7 plane did not boot');
        await delay(50);
      }
      throw new Error('V7 plane readiness timed out');
    },
    close: async () => {
      if (child.exitCode === null) child.kill('SIGTERM');
      expect(await closed).toEqual({ code: 0, signal: null });
    },
    kill: async () => {
      child.kill('SIGKILL');
      expect(await closed).toEqual({ code: null, signal: 'SIGKILL' });
    },
  };
};

const diskHas = async (path: string, probe: string): Promise<boolean> => {
  for (const entry of await readdir(path, { withFileTypes: true })) {
    const child = join(path, entry.name);
    if (entry.isDirectory() && await diskHas(child, probe)) return true;
    if (entry.isFile() && (await readFile(child)).includes(probe)) return true;
  }
  return false;
};

const chunkedPut = (port: number, headers: Record<string, string>, path: string) => new Promise<number | undefined>((resolve, reject) => {
  const outgoing = request({ hostname: '127.0.0.1', port, path, method: 'PUT', headers }, (response) => {
    response.resume();
    response.once('end', () => { resolve(response.statusCode); });
  });
  outgoing.once('error', reject);
  outgoing.write(Buffer.alloc(v7ObjectLimits.objectBytes, 65));
  outgoing.end('A');
});

describe('clean v7 custody cut', () => {
  it('recovers ciphertext and terminal deduplication after an unclean writer stop', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-crash-'));
    let close: (() => Promise<void>) | undefined;
    try {
      const fixture = await makeV7Fixture(root);
      const data = join(root, 'relay-data');
      await mkdir(data, { mode: 0o700 });
      const credentials = smokeV7MailboxCredentials();
      const host = 'v7-crash.invalid';
      const env = { ...fixture.configuration, ...credentials.settings, ZTAB_V7_DATA: data, ZTAB_V7_ORIGIN: `https://${host}`, ZTAB_V7_LISTEN_PORT: '0' };
      const original = launch(env);
      close = original.close;
      let port = await original.ready();
      const object = v7RelayPaths.object.replace(':id', fixture.id);
      const wire = await readFile(fixture.archive);
      expect((await requestV7Loopback(port, object, { host, method: 'PUT', body: wire,
        headers: { 'Content-Type': v7RelayMediaType, Authorization: `Bearer ${fixture.tokens.writer}` },
      })).status).toBe(200);
      const record = { format: 7, id: v7FixtureDigest(randomBytes(32)), kind: 'intent', payload: 'AA' };
      const inbox = '/v7/inbox/intents';
      const mailbox = (path: string, credential: string, body?: unknown) => requestV7Loopback(port, path, {
        host, method: body === undefined ? 'GET' : 'POST', headers: { 'Content-Type': v7MailboxMediaType, Authorization: `Bearer ${credential}` },
        ...(body === undefined ? {} : { body: v7CanonicalBytes(body) }),
      });
      expect(await (await mailbox(inbox, credentials.agent, record)).json()).toMatchObject({ status: 'queued' });
      const delivery = v7MailPollSchema.parse(await (await mailbox(inbox, credentials.executor)).json()).delivery;
      expect(delivery).not.toBeNull();
      expect(await (await mailbox(`${inbox}/ack`, credentials.executor, { format: 7, id: record.id, delivery })).json()).toMatchObject({ status: 'acked' });
      await expect(runV7Process(process.execPath, [planeEntry], { env, timeout: 8000 }))
        .rejects.toMatchObject({ code: 1, stderr: 'v7: startup refused\n', stdout: '' });
      await original.kill();
      close = undefined;
      expect((await readdir(data)).filter((name) => name.startsWith('.v7-lock-'))).toHaveLength(1);
      const restarted = launch(env);
      close = restarted.close;
      port = await restarted.ready();
      const retrieved = await requestV7Loopback(port, object, { host, headers: { Authorization: `Bearer ${fixture.tokens.reader}` } });
      expect(retrieved.status).toBe(200);
      expect(Buffer.from(await retrieved.arrayBuffer())).toEqual(wire);
      expect(await (await mailbox(inbox, credentials.agent, record)).json()).toMatchObject({ status: 'acked' });
      expect(await (await mailbox(inbox, credentials.executor)).json()).toMatchObject({ record: null });
    } finally {
      try { await close?.(); } finally { await rm(root, { force: true, recursive: true }); }
    }
  }, 30_000);

  it('seals offline, transfers only ciphertext through TLS 1.3, rejects legacy access, and restores opaque bytes', async () => {
    const root = await mkdtemp(join(tmpdir(), 'ztab-v7-custody-'));
    const active: (() => Promise<void>)[] = [];
    try {
      const fixture = await makeV7Fixture(root);
      const privateOwner = v7OwnerFixtureSchema.parse(JSON.parse(await readFile(join(fixture.owner, 'owner.json'), 'utf8')));
      const privateExecutor = v7SeatSchema.parse(JSON.parse(await readFile(join(fixture.executor, v7SeatFile), 'utf8'))).body.identity;
      const probes = [fixture.sentinel, privateOwner.keys.signing, privateExecutor.keys.recipient];
      const database = join(root, 'plane');
      await mkdir(database, { mode: 0o700 });
      const key = join(root, 'edge.key');
      const cert = join(root, 'edge.pem');
      await runV7Process('openssl', ['req', '-new', '-newkey', 'rsa:2048', '-noenc', '-x509', '-days', '1',
        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], { timeout: 5000 });
      const captured: Buffer[] = [];
      let upstream = 0;
      const edge = createHttpsServer({ key: await readFile(key), cert: await readFile(cert), minVersion: 'TLSv1.3' }, (incoming, outgoing) => {
        captured.push(Buffer.from(JSON.stringify({ url: incoming.url, headers: incoming.headers })));
        const forward = request({ hostname: '127.0.0.1', port: upstream, path: incoming.url,
          method: incoming.method, headers: incoming.headers }, (response) => {
          outgoing.writeHead(response.statusCode ?? 500, response.headers);
          response.on('data', (part: Buffer) => captured.push(part));
          response.pipe(outgoing);
        });
        forward.on('error', () => { outgoing.writeHead(502); outgoing.end(); });
        incoming.on('data', (part: Buffer) => captured.push(part));
        incoming.pipe(forward);
      });
      const edgePort = await listen(edge);
      active.push(async () => { edge.close(); edge.closeAllConnections(); await once(edge, 'close'); });
      const origin = `https://127.0.0.1:${edgePort}`;
      const host = new URL(origin).host;
      const env = { ...fixture.configuration, ZTAB_V7_DATA: database, ZTAB_V7_ORIGIN: origin, ZTAB_V7_LISTEN_PORT: '0' };
      await expect(runV7Process(process.execPath, [planeEntry], { env: { ...env, ZTAB_MASTER_KEY: 'legacy' } })).rejects.toMatchObject({
        code: 1, stderr: 'v7: startup refused\n', stdout: '',
      });
      const original = launch(env);
      active.push(original.close);
      upstream = await original.ready();
      const object = v7RelayPaths.object.replace(':id', fixture.id);
      const get = async (path: string, init?: Omit<Parameters<typeof requestV7Loopback>[2], 'host'>) => {
        const response = await requestV7Loopback(upstream, path, { host, ...init });
        if (!response.ok) captured.push(Buffer.from(await response.clone().arrayBuffer()));
        return response;
      };
      const health = await get(v7RelayPaths.health);
      expect((await requestV7Loopback(upstream, v7RelayPaths.health, { host })).status).toBe(200);
      for (const raw of ['/v7/%68ealth', '/v7/./health', `http://${host}${v7RelayPaths.health}`]) {
        expect((await requestV7Loopback(upstream, raw, { host })).status, raw).toBe(404);
      }
      expect(v7HealthSchema.parse(await health.json()).status).toBe('ok');
      const wrongHost = await requestV7Loopback(upstream, v7RelayPaths.health, { host: 'a1.test', headers: { 'X-Forwarded-Host': host } });
      expect(wrongHost.status).toBe(404);
      for (const path of ['/', '/health', '/ztab', '/ztab/v7/health', '/cli', '/assets', '/owner', '/oauth/callback', '/v7/inbox']) {
        expect((await get(path)).status, path).toBe(404);
      }
      for (const method of ['HEAD', 'OPTIONS', 'POST', 'DELETE', 'PATCH']) {
        expect((await get(object, { method })).status, method).toBe(404);
      }
      const reader = { Authorization: `Bearer ${fixture.tokens.reader}` };
      const writer = { Authorization: `Bearer ${fixture.tokens.writer}`, 'Content-Type': v7RelayMediaType };
      const wire = await readFile(fixture.archive);
      expect((await get(object, { headers: reader })).status).toBe(404);
      expect((await get(object, { method: 'PUT', headers: writer, body: Buffer.alloc(v7ObjectLimits.objectBytes + 1) })).status).toBe(400);
      expect(await chunkedPut(upstream, { host, ...writer }, object)).toBe(400);
      const unauthorized = await get(object, { method: 'PUT', headers: { ...writer, ...reader }, body: wire });
      expect(unauthorized.status).toBe(401);
      expect(await unauthorized.json()).toEqual({ format: 7, error: 'unauthorized' });
      expect((await get(object, { headers: writer })).status).toBe(401);
      expect((await get(object)).status).toBe(401);
      const modified = Buffer.from(wire.toString().replace(/"signature":"./u, '"signature":"!'));
      expect((await get(object, { method: 'PUT', headers: writer, body: modified })).status).toBe(400);
      const forged = Buffer.from(wire.toString().replace(/"signature":"([A-Za-z0-9_-])/u, (_match, first: string) => `"signature":"${first === 'A' ? 'B' : 'A'}`));
      expect((await get(object, { method: 'PUT', headers: writer, body: forged })).status).toBe(403);
      const wrongObject = v7RelayPaths.object.replace(':id', v7FixtureDigest(randomBytes(32)));
      expect((await get(wrongObject, { method: 'PUT', headers: writer, body: wire })).status).toBe(403);
      const a1Requests: string[] = [];
      const a1 = createServer((incoming, outgoing) => {
        a1Requests.push(incoming.url ?? '');
        outgoing.setHeader('content-type', 'application/json');
        outgoing.end(JSON.stringify({ ok: true, data: { sha: 'local', brokerSha: null, migrationsHead: null,
          database: 'up', broker: 'down', lastVerifiedBackupAt: null } }));
      });
      const a1Port = await listen(a1);
      active.push(async () => { a1.close(); a1.closeAllConnections(); await once(a1, 'close'); });
      const edgeBeforeLegacy = captured.length;
      const old = await runV7Process(process.execPath, ['--import', 'tsx', join(repoRoot, 'apps/cli/src/main.ts'), '--json', 'health'],
        { cwd: repoRoot, env: { ...environment, ZTAB_SERVER: `http://127.0.0.1:${a1Port}/ztab`, ZTAB_V7_ORIGIN: origin }, timeout: 8000 });
      expect(JSON.parse(old.stdout)).toMatchObject({ ok: true });
      expect(a1Requests).toEqual(['/ztab/api/health']);
      expect(captured).toHaveLength(edgeBeforeLegacy);
      const transport = (...args: string[]) => runV7Process(process.execPath, ['--tls-min-v1.3', transportEntry, ...args],
        { env: { ...environment, NODE_EXTRA_CA_CERTS: cert }, timeout: 8000 });
      const writerConfig = join(fixture.owner, 'writer.json');
      const readerConfig = join(fixture.owner, 'reader.json');
      for (const [scope, path] of [['writer', writerConfig], ['reader', readerConfig]] as const) {
        await writeFile(path, v7CanonicalBytes({ format: 7, origin, scope, token: fixture.tokens[scope] }), { mode: 0o600 });
      }
      expect((await transport('put', writerConfig, fixture.archive)).stdout.trim()).toBe(`object=${fixture.id}`);
      const record = parseV7StoredVersion(wire);
      if (!record.ok) throw new Error('Invalid v7 test record');
      const signingBytes = v7SigningBytes(record.value.body);
      const signingKey = createPrivateKey({ key: Buffer.from(privateOwner.keys.signing, 'base64url'), format: 'der', type: 'pkcs8' });
      const alternate = encodeV7StoredVersion({ ...record.value,
        signature: sign('sha256', signingBytes, { key: signingKey, dsaEncoding: 'ieee-p1363' }).toString('base64url') });
      expect(Buffer.from(alternate)).not.toEqual(wire);
      expect((await get(object, { method: 'PUT', headers: writer, body: alternate })).status).toBe(200);
      expect((await get(object, { method: 'PUT', headers: writer, body: forged })).status).toBe(403);
      expect(fixture.id).toBe(createHash('sha256').update(signingBytes).digest('base64url'));
      const downloaded = join(fixture.executor, 'downloaded.json');
      expect((await transport('get', readerConfig, fixture.id, downloaded)).stdout.trim()).toBe(`object=${fixture.id}`);
      expect(await readFile(downloaded)).toEqual(wire);
      await expect(v7DeviceTool('pin-static', fixture.agent, downloaded, fixture.id)).rejects.toMatchObject({ code: 4, stdout: '' });
      await expect(v7DeviceTool('pin-static', fixture.executor, downloaded, v7FixtureDigest(randomBytes(32))))
        .rejects.toMatchObject({ code: 4, stdout: '' });
      expect((await v7DeviceTool('pin-static', fixture.executor, downloaded, fixture.id)).stdout.trim()).toBe('static=pinned');
      const pinned = join(fixture.executor, `static-${fixture.id}.json`);
      expect((await stat(pinned)).mode & 0o777).toBe(0o600);
      expect(await readFile(pinned)).toEqual(wire);
      const alternateFile = join(fixture.executor, 'alternate.json');
      await writeFile(alternateFile, alternate, { mode: 0o600 });
      expect((await v7DeviceTool('pin-static', fixture.executor, alternateFile, fixture.id)).stdout.trim()).toBe('static=pinned');
      expect(await readFile(pinned)).toEqual(wire);
      await writeFile(alternateFile, forged);
      await expect(v7DeviceTool('pin-static', fixture.executor, alternateFile, fixture.id)).rejects.toMatchObject({ stdout: '' });
      expect(await readFile(pinned)).toEqual(wire);
      await writeFile(pinned, forged);
      await expect(v7DeviceTool('pin-static', fixture.executor, downloaded, fixture.id)).rejects.toMatchObject({ stdout: '' });
      expect(await readFile(pinned)).toEqual(forged);
      await writeFile(pinned, wire);
      await writeFile(alternateFile, alternate);
      const seatBytes = await readFile(join(fixture.executor, v7SeatFile));
      const { body: { clockFloor } } = v7SeatSchema.parse(JSON.parse(seatBytes.toString('utf8')));
      const pin = (input = alternateFile, object = fixture.id) => runV7Participant(['pin-static', fixture.executor, input, object], () => clockFloor);
      const disk = await vi.importActual<{ open: typeof open }>('node:fs/promises');
      const pinnedStat = await stat(pinned);
      const syncFailure = Object.assign(new Error('Synthetic static inode sync failure'), { code: 'EIO' });
      const failSync = vi.fn(() => Promise.reject(syncFailure));
      const opens = vi.mocked(open).mockImplementation(async (...args) => {
        const handle = await disk.open(...args);
        const { dev, ino } = await handle.stat();
        if (dev === pinnedStat.dev && ino === pinnedStat.ino) vi.spyOn(handle, 'sync').mockImplementation(failSync);
        return handle;
      });
      try {
        await expect(pin()).rejects.toBe(syncFailure);
        expect(failSync).toHaveBeenCalledOnce();
        expect(await readFile(join(fixture.executor, v7SeatFile))).toEqual(seatBytes);
        expect(await readFile(pinned)).toEqual(wire);
      } finally { opens.mockRestore(); }
      expect(await pin()).toEqual({ ok: true, value: 'static=pinned' });
      expect(await readFile(pinned)).toEqual(wire);
      await writeFile(pinned, forged);
      expect(await pin()).toMatchObject({ error: { code: 'conflict' } });
      expect(await readFile(pinned)).toEqual(forged);
      const otherBody = { ...record.value.body, nonce: randomBytes(12).toString('base64url') };
      const otherSigningBytes = v7SigningBytes(otherBody);
      const other = encodeV7StoredVersion({ ...record.value, body: otherBody,
        signature: sign('sha256', otherSigningBytes, { key: signingKey, dsaEncoding: 'ieee-p1363' }).toString('base64url') });
      const otherFile = join(fixture.executor, 'other.json');
      await writeFile(otherFile, other, { mode: 0o600 });
      expect(await pin(otherFile, v7FixtureDigest(otherSigningBytes))).toMatchObject({ error: { code: 'conflict' } });
      await writeFile(pinned, other);
      expect(await pin()).toMatchObject({ error: { code: 'conflict' } });
      await writeFile(pinned, 'invalid envelope');
      expect(await pin()).toMatchObject({ error: { code: 'conflict' } });
      await chmod(pinned, 0o644);
      expect(await pin()).toMatchObject({ error: { code: 'conflict' } });
      await unlink(pinned);
      await symlink(downloaded, pinned);
      expect(await pin()).toMatchObject({ error: { code: 'conflict' } });
      await unlink(pinned);
      await writeFile(pinned, wire, { mode: 0o600 });
      await expect(stat(join(fixture.executor, 'opened-static'))).rejects.toMatchObject({ code: 'ENOENT' });
      await original.close();
      active.splice(active.indexOf(original.close), 1);
      const damaged = join(root, 'damaged');
      await cp(database, damaged, { recursive: true });
      const incomplete = await PGlite.create(join(damaged, 'objects'));
      try {
        await incomplete.exec('ALTER TABLE sealed_objects DROP COLUMN wire');
      } finally {
        await incomplete.close();
      }
      await expect(runV7Process(process.execPath, [planeEntry], {
        env: { ...env, ZTAB_V7_DATA: damaged }, timeout: 8000,
      })).rejects.toMatchObject({ code: 1, stderr: 'v7: startup refused\n', stdout: '' });
      const archive = join(root, 'restored');
      await cp(database, archive, { recursive: true });
      const rows = await PGlite.create(join(archive, 'objects'));
      try {
        const result = await rows.query('SELECT id, wire FROM sealed_objects');
        const verified = z.tuple([z.strictObject({ id: z.string(), wire: z.instanceof(Uint8Array) })]).parse(result.rows);
        expect(verified[0].id).toBe(fixture.id);
        expect(Buffer.from(verified[0].wire)).toEqual(wire);
      } finally {
        await rows.close();
      }
      const restored = launch({ ...env, ZTAB_V7_DATA: archive });
      active.push(restored.close);
      upstream = await restored.ready();
      const recovered = join(fixture.executor, 'restored.json');
      await transport('get', readerConfig, fixture.id, recovered);
      expect(await readFile(recovered)).toEqual(wire);
      for (const probe of probes) {
        expect(Buffer.concat(captured).includes(probe)).toBe(false);
        expect(`${original.logs()}${restored.logs()}`.includes(probe)).toBe(false);
        expect(await diskHas(archive, probe)).toBe(false);
      }
    } finally {
      for (const close of active.reverse()) await close();
      await rm(root, { force: true, recursive: true });
    }
  }, 60_000);
});
