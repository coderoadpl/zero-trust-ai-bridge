import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import { z } from 'zod';

import { v7HealthSchema, v7RelayMediaType, v7RelayPaths, v7StoredStatusSchema } from '#core/contract/v7-relay.ts';

import { smokeV7Approval, smokeV7MailboxCredentials } from './smoke-v7-approval.ts';
import { imageInventoryCheck, principalCheck, v7ImageCommand } from './smoke-v7-checks.ts';
import { announcedPort, smokeInTestCluster } from './smoke-v7-test-cluster.ts';
import { assertV7CredentialAbsent, assertV7CustodyFiles } from './v7-smoke-custody.ts';
import { makeV7Fixture, repoRoot, requestV7Loopback, runV7Process, v7DeviceTool } from './v7-fixture.ts';

const engineSchema = z.enum(['docker', 'podman', 'test-1']);
const authority = 'v7-smoke.invalid';
type Fixture = Awaited<ReturnType<typeof makeV7Fixture>>;
type ContainerCommand = (args: string[]) => Promise<{ stdout: string; stderr: string }>;

const listening = async (call: ContainerCommand, name: string) => {
  for (let count = 0; count < 120; count++) {
    const { stdout } = await call(['logs', name]);
    const port = announcedPort(stdout);
    if (port !== undefined) return port;
    await delay(250);
  }
  throw new Error('Shipping v7 container did not announce readiness');
};

const verifyPrincipal = async (call: ContainerCommand, image: string, root: string) => {
  const probe = join(root, 'principal-probe');
  await mkdir(probe, { mode: 0o755 });
  const legacy = join(probe, 'legacy');
  await mkdir(legacy);
  await chmod(legacy, 0o777);
  for (const [directory, file] of [['owner', 'owner.json'], ['executor', 'seat-state.json'], ['v7-update', 'main.ts']] as const) {
    await mkdir(join(probe, directory), { mode: 0o700 });
    await writeFile(join(probe, directory, file), 'synthetic permission fixture', { mode: 0o600, flag: 'wx' });
  }
  const result = await call(['run', '--rm', '--network', 'none', '--user', '12345:12345', '--mount', `type=bind,source=${probe},target=/custody`, image,
    'node', '-e', principalCheck]);
  assert.match(result.stdout, /^a1-principal=PASS$/mu);
  assert.equal(await readFile(join(legacy, 'a1-update'), 'utf8'), 'a1 positive control');
};

const roundTrip = async (port: number, fixture: Fixture) => {
  const request = (path: string, options?: Omit<Parameters<typeof requestV7Loopback>[2], 'host'>) =>
    requestV7Loopback(port, path, { host: authority, ...options });
  const health = await request(v7RelayPaths.health);
  for (const endpoint of ['/sign', '/v7/sign', '/ztab/sign']) {
    assert.equal((await request(endpoint, { method: 'POST' })).status, 404);
  }
  assert.equal(health.status, 200);
  v7HealthSchema.parse(await health.json());
  assert.equal((await requestV7Loopback(port, v7RelayPaths.health, { host: 'a1-smoke.invalid' })).status, 404);
  const path = v7RelayPaths.object.replace(':id', fixture.id);
  const wire = await readFile(fixture.archive);
  const writer = { 'Content-Type': v7RelayMediaType, Authorization: `Bearer ${fixture.tokens.writer}` };
  const reader = { Authorization: `Bearer ${fixture.tokens.reader}` };
  assert.equal((await request(path, { method: 'PUT', headers: { ...writer, ...reader }, body: wire })).status, 401);
  assert.equal((await request(path, { headers: writer })).status, 401);
  const put = await request(path, { method: 'PUT', headers: writer, body: wire });
  assert.equal(put.status, 200);
  assert.equal(v7StoredStatusSchema.parse(await put.json()).id, fixture.id);
  const get = await request(path, { headers: reader });
  assert.equal(get.status, 200);
  const downloaded = Buffer.from(await get.arrayBuffer());
  assert.deepEqual(downloaded, wire);
  const local = join(fixture.executor, 'from-plane.json');
  await writeFile(local, downloaded, { mode: 0o600, flag: 'wx' });
  const { stdout, stderr } = await v7DeviceTool('pin-static', fixture.executor, local, fixture.id);
  assertV7CredentialAbsent(stdout, fixture.sentinel);
  assertV7CredentialAbsent(stderr, fixture.sentinel);
  await assertV7CustodyFiles(fixture.executor, fixture.sentinel);
  assert.deepEqual(await readFile(join(fixture.executor, `static-${fixture.id}.json`)), wire);
  await assert.rejects(readFile(join(fixture.executor, 'opened-static')), { code: 'ENOENT' });
  for (const endpoint of ['/', '/health', '/ztab', '/ztab/v7/health', '/cli', '/assets', '/owner', '/sign', '/oauth/callback', '/v7/inbox']) {
    assert.equal((await request(endpoint)).status, 404);
  }
  for (const method of ['HEAD', 'OPTIONS', 'POST', 'DELETE', 'PATCH']) {
    assert.equal((await request(path, { method })).status, 404);
  }
};

const smokeLocal = async (engine: 'docker' | 'podman', name: string, root: string, sentinels: readonly string[], settings: Record<string, string>,
  check: (port: number) => Promise<void>) => {
  const call: ContainerCommand = (args) => runV7Process(engine, args, { cwd: repoRoot, timeout: 240_000, maxBuffer: 8 * 1024 * 1024 });
  try {
    await call(['info']);
  } catch {
    throw new Error(`Container engine ${engine} is not available; smoke:v7 needs an OCI build and runtime`);
  }
  const tag = `${name}:smoke`;
  const imageIdFile = join(root, 'image-id');
  const volume = `${name}-data`;
  try {
    await call(['build', '--target', 'control-plane-v7', '--iidfile', imageIdFile, '--tag', tag, '.']);
    const image = z.string().regex(/^(?:sha256:)?[0-9a-f]{64}$/u).parse((await readFile(imageIdFile, 'utf8')).trim());
    const inspected = await call(['image', 'inspect', image]);
    const [{ Config }] = z.tuple([z.object({ Config: z.object({ Cmd: z.array(z.string()),
      User: z.literal('node') }) })]).parse(JSON.parse(inspected.stdout));
    assert.deepEqual(Config.Cmd, v7ImageCommand);
    const envFlags = Object.entries(settings).flatMap(([key, value]) => ['--env', `${key}=${value}`]);
    await call(['volume', 'create', volume]);
    await call(['run', '-d', '--name', name, '--network', 'host', '--read-only', '--tmpfs', '/tmp',
      '--mount', `type=volume,source=${volume},target=/var/lib/ztab-v7`, ...envFlags, image]);
    await check(await listening(call, name));
    const tree = await call(['exec', name, 'node', '-e', imageInventoryCheck]);
    assert.match(tree.stdout, /^image-inventory=PASS$/mu);
    await verifyPrincipal(call, image, root);
    const logs = await call(['logs', name]);
    for (const sentinel of sentinels) assertV7CredentialAbsent(`${logs.stdout}${logs.stderr}`, sentinel);
  } finally {
    await call(['rm', '-f', name]).catch(() => undefined);
    await call(['volume', 'rm', volume]).catch(() => undefined);
    await call(['image', 'rm', tag]).catch(() => undefined);
  }
};

const smoke = async () => {
  const engine = engineSchema.parse(process.env.ZTAB_V7_CONTAINER_ENGINE ?? 'docker');
  const name = `ztab-v7-${randomUUID()}`;
  const root = await mkdtemp(join(tmpdir(), 'ztab-v7-smoke-'));
  try {
    const fixture = await makeV7Fixture(root);
    const other = join(root, 'mismatched-read');
    await mkdir(other, { mode: 0o700 });
    const mismatched = await makeV7Fixture(other);
    const sentinels = [fixture.sentinel, mismatched.sentinel];
    const credentials = smokeV7MailboxCredentials();
    const settings = { ...fixture.configuration, ...credentials.settings, ZTAB_V7_ORIGIN: `https://${authority}`, ZTAB_V7_LISTEN_PORT: '0' };
    const check = async (port: number) => {
      await roundTrip(port, fixture);
      const observed = await smokeV7Approval(port, authority, fixture, mismatched, credentials);
      process.stdout.write(`SMOKE_V7_INTENDED_GETS=${observed.intendedRequests}\nSMOKE_V7_WRONG_TLS_ATTEMPTS=${observed.mismatchedTlsAttempts}\n` +
        `SMOKE_V7_WRONG_HTTP_REQUESTS=${observed.mismatchedHttpRequests}\n`);
    };
    if (engine === 'test-1') {
      await smokeInTestCluster(name, settings, sentinels, check);
    } else {
      await smokeLocal(engine, name, root, sentinels, settings, check);
    }
    process.stdout.write(`SMOKE_V7_ENGINE=${engine}\nSMOKE_V7_APPROVAL=PASS\nSMOKE_V7_SCOPED_READ=PASS\nSMOKE_V7=PASS\n`);
  } finally {
    await rm(root, { force: true, recursive: true });
  }
};

try {
  await smoke();
} catch (error) {
  const detail = error instanceof Error && /^(Container engine|test-1 )/u.test(error.message) ? error.message : 'shipping image check failed';
  process.stderr.write(`smoke:v7: ${detail}\n`);
  process.exitCode = 1;
}
