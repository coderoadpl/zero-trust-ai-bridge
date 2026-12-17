import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { accessSync, constants as fsConstants } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { EXEC_CREDENTIAL_API_VERSION } from './release-helpers.js';

const ztabBin = fileURLToPath(new URL('../bin/ztab', import.meta.url));
const releaseId = '00000000-0000-4000-8000-000000000083';
const planted = 'ztab-planted-protocol-value-c3a90e5b17d4';
const recordedKubectlExecInfo = '{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1","spec":{"interactive":false}}';

const profiles = {
  kube: { kind: 'kubectl_exec_credential', expirySeconds: 600 },
  gitp: { kind: 'git_credential', host: 'git.example.com', username: 'agent' },
} as const;

type ProfileName = keyof typeof profiles;

const agentProfile = (name: ProfileName) => ({
  id: name === 'kube' ? '00000000-0000-4000-8000-000000000063' : '00000000-0000-4000-8000-000000000064',
  name,
  description: '',
  secret: { pool: 'fleet-test', name: 'protocol-secret' },
  target: profiles[name],
  command: null,
  grantMode: 'approval',
  leaseUntil: null,
});

const release = (status: string, subcommand: string) => ({
  id: releaseId,
  credential: { id: '00000000-0000-4000-8000-000000000071', name: 'node-exec' },
  profile: { id: '00000000-0000-4000-8000-000000000063', name: 'kube' },
  secret: { id: '00000000-0000-4000-8000-000000000043', pool: 'fleet-test', name: 'protocol-secret' },
  profileConfigVersion: 1,
  status,
  clientRef: null,
  claim: { freeArgs: [], hostname: 'device', cwd: '/', cliVersion: '0.1.0', subcommand },
  peer: '127.0.0.1',
  bindingHash: 'b'.repeat(64),
  decidedBy: 'owner',
  openedLease: false,
  createdAt: '2026-11-20T08:00:00.000Z',
  decidedAt: '2026-11-20T08:00:00.000Z',
  collectableUntil: null,
  collectedAt: null,
  expiresAt: null,
  secretVersion: status === 'collected' ? 2 : null,
  refusal: null,
  report: null,
});

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((cleanup) => cleanup()));
});

const listen = async (server: Server): Promise<number> => {
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  cleanups.push(
    () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          resolve();
        });
      }),
  );
  const address = server.address();
  return typeof address === 'object' && address !== null ? address.port : 0;
};

const requestBodySchema = z.object({ profile: z.enum(['kube', 'gitp']), claim: z.object({ subcommand: z.string() }) });

const fakeBridge = async () => {
  const seen: string[] = [];
  let requested: z.output<typeof requestBodySchema> = { profile: 'kube', claim: { subcommand: 'exec-credential' } };
  const answer = (key: string): unknown => {
    if (key === 'GET /api/registry/releases') return [agentProfile('kube'), agentProfile('gitp')];
    if (key === 'POST /api/releases') return release('approved', requested.claim.subcommand);
    if (key === `POST /api/releases/${releaseId}/collect`) {
      return {
        release: release('collected', requested.claim.subcommand),
        profile: agentProfile(requested.profile),
        secret: { pool: 'fleet-test', name: 'protocol-secret', version: 2 },
        value: { kind: 'token', value: planted },
        leaseUntil: null,
      };
    }
    return undefined;
  };
  const server = createServer((request: IncomingMessage, response: ServerResponse) => {
    const key = `${request.method ?? 'GET'} ${request.url ?? '/'}`;
    seen.push(key);
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      if (key === 'POST /api/releases') requested = requestBodySchema.parse(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      const data = answer(key);
      response.writeHead(data === undefined ? 404 : 200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(data === undefined ? { ok: false, error: { code: 'not_found', message: key } } : { ok: true, data }));
    });
  });
  const port = await listen(server);
  return { seen, url: `http://127.0.0.1:${String(port)}` };
};

interface Device {
  dir: string;
  env: NodeJS.ProcessEnv;
  bridge: Awaited<ReturnType<typeof fakeBridge>>;
}

let device: Device;

beforeEach(async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-release-protocols-'));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const tokenFile = join(dir, 'agent-token');
  await writeFile(tokenFile, 'ztab_agent_token\n', { mode: 0o600 });
  const bridge = await fakeBridge();
  device = {
    dir,
    bridge,
    env: { PATH: process.env.PATH ?? '', HOME: dir, ZTAB_SERVER: bridge.url, ZTAB_TOKEN_FILE: tokenFile },
  };
});

interface Exit {
  code: number | null;
  stdout: string;
  stderr: string;
}

const execute = (command: string, args: readonly string[], env: NodeJS.ProcessEnv, stdin = ''): Promise<Exit> =>
  new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: device.dir, env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.once('error', reject);
    child.once('close', (code) => {
      resolve({ code, stdout, stderr });
    });
    child.stdin.end(stdin);
  });

const releaseCalls = (seen: readonly string[]): string[] => seen.filter((key) => key !== 'GET /api/registry/releases');

describe('ztab release git-credential under a real git', () => {
  const git = (args: readonly string[], stdin: string): Promise<Exit> =>
    execute(
      'git',
      ['-c', 'credential.helper=', '-c', `credential.helper=!'${ztabBin}' release git-credential gitp`, 'credential', ...args],
      { ...device.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0' },
      stdin,
    );

  it('fills the credential of the profile host through git credential fill', async () => {
    const filled = await git(['fill'], 'protocol=https\nhost=git.example.com\npath=org/repo.git\n\n');
    expect(filled.code).toBe(0);
    expect(filled.stdout).toContain(`username=agent\npassword=${planted}\n`);
    expect(device.bridge.seen).toEqual(['GET /api/registry/releases', 'POST /api/releases', `POST /api/releases/${releaseId}/collect`]);
    expect(filled.stderr).not.toContain(planted);
  }, 60_000);

  it('answers nothing for another host, so git finds no credential and no release is requested', async () => {
    const other = await git(['fill'], 'protocol=https\nhost=other.example.com\n\n');
    expect(other.code).not.toBe(0);
    expect(other.stdout).not.toContain(planted);
    expect(releaseCalls(device.bridge.seen)).toEqual([]);
  }, 60_000);

  it('runs store and erase without contacting the bridge', async () => {
    const credential = `protocol=https\nhost=git.example.com\nusername=agent\npassword=${planted}\n\n`;
    expect((await git(['approve'], credential)).code).toBe(0);
    expect((await git(['reject'], credential)).code).toBe(0);
    expect(device.bridge.seen).toEqual([]);
  }, 60_000);
});

const derLength = (length: number): Buffer => {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};

const der = (tag: number, ...content: Buffer[]): Buffer => {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(body.byteLength), body]);
};

const derOid = (text: string): Buffer => {
  const [first = 0, second = 0, ...rest] = text.split('.').map(Number);
  const bytes = [first * 40 + second];
  for (const arc of rest) {
    const encoded = [arc % 128];
    for (let value = Math.floor(arc / 128); value > 0; value = Math.floor(value / 128)) encoded.unshift((value % 128) | 0x80);
    bytes.push(...encoded);
  }
  return der(0x06, Buffer.from(bytes));
};

const derTime = (date: Date): Buffer => der(0x17, Buffer.from(`${date.toISOString().replace(/[-:T]/gu, '').slice(2, 14)}Z`));

const derName = (commonName: string): Buffer => der(0x30, der(0x31, der(0x30, derOid('2.5.4.3'), der(0x0c, Buffer.from(commonName)))));

const selfSignedCertificate = (commonName: string): { cert: string; key: string } => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const ecdsaWithSha256 = der(0x30, derOid('1.2.840.10045.4.3.2'));
  const tbs = der(
    0x30,
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.concat([Buffer.from([0x01]), randomBytes(8)])),
    ecdsaWithSha256,
    derName(commonName),
    der(0x30, derTime(new Date(Date.now() - 86_400_000)), derTime(new Date(Date.now() + 86_400_000))),
    derName(commonName),
    publicKey.export({ type: 'spki', format: 'der' }),
  );
  const certificate = der(0x30, tbs, ecdsaWithSha256, der(0x03, Buffer.from([0]), sign('sha256', tbs, privateKey)));
  const lines = certificate.toString('base64').match(/.{1,64}/gu) ?? [];
  return { cert: `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`, key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
};

const kubectlPath = (process.env.PATH ?? '')
  .split(delimiter)
  .map((directory) => join(directory, 'kubectl'))
  .find((candidate) => {
    try {
      accessSync(candidate, fsConstants.X_OK);
      return true;
    } catch {
      return false;
    }
  });

const kubeApiStub = async () => {
  const authorizations: Array<string | undefined> = [];
  const certificate = selfSignedCertificate('kube.ztab.test');
  const server = createHttpsServer({ key: certificate.key, cert: certificate.cert }, (request, response) => {
    authorizations.push(request.headers.authorization);
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ kind: 'PodList', apiVersion: 'v1', metadata: {}, items: [] }));
  });
  const port = await listen(server);
  return { authorizations, url: `https://127.0.0.1:${String(port)}` };
};

const kubeconfig = (server: string, apiVersion: string): string =>
  [
    'apiVersion: v1',
    'kind: Config',
    'clusters:',
    '- name: stub',
    '  cluster:',
    `    server: ${server}`,
    '    insecure-skip-tls-verify: true',
    'contexts:',
    '- name: stub',
    '  context: { cluster: stub, user: ztab-kube }',
    'current-context: stub',
    'users:',
    '- name: ztab-kube',
    '  user:',
    '    exec:',
    `      apiVersion: ${apiVersion}`,
    `      command: ${ztabBin}`,
    '      args: ["release", "exec-credential", "kube"]',
    '      interactiveMode: Never',
    '',
  ].join('\n');

const execCredentialSchema = z.strictObject({
  apiVersion: z.literal(EXEC_CREDENTIAL_API_VERSION),
  kind: z.literal('ExecCredential'),
  status: z.strictObject({ token: z.string().min(1), expirationTimestamp: z.string().regex(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u) }),
});

describe('ztab release exec-credential as a kubectl exec plugin', () => {
  it('answers the recorded kubectl v1 exec info with an ExecCredential that parses as client.authentication.k8s.io/v1', async () => {
    const plugin = await execute(ztabBin, ['release', 'exec-credential', 'kube'], { ...device.env, KUBERNETES_EXEC_INFO: recordedKubectlExecInfo });
    expect(plugin.code).toBe(0);
    const credential = execCredentialSchema.parse(JSON.parse(plugin.stdout));
    expect(credential.status.token).toBe(planted);
    const expiresIn = Date.parse(credential.status.expirationTimestamp) - Date.now();
    expect(expiresIn).toBeGreaterThan(590_000);
    expect(expiresIn).toBeLessThanOrEqual(600_000);
    expect(plugin.stderr).not.toContain(planted);
  }, 60_000);

  it.skipIf(kubectlPath === undefined)('lets a real kubectl authenticate with the released token', async () => {
    const api = await kubeApiStub();
    const config = join(device.dir, 'kubeconfig');
    await writeFile(config, kubeconfig(api.url, EXEC_CREDENTIAL_API_VERSION), { mode: 0o600 });
    const listed = await execute(String(kubectlPath), ['--kubeconfig', config, 'get', '--raw', '/api/v1/namespaces/default/pods'], device.env);
    expect([listed.code, JSON.parse(listed.stdout)]).toEqual([0, { kind: 'PodList', apiVersion: 'v1', metadata: {}, items: [] }]);
    expect(api.authorizations).toEqual([`Bearer ${planted}`]);
    expect(releaseCalls(device.bridge.seen)).toEqual(['POST /api/releases', `POST /api/releases/${releaseId}/collect`]);
  }, 60_000);

  it.skipIf(kubectlPath === undefined)('refuses a kubectl that asks for another apiVersion, before any release', async () => {
    const api = await kubeApiStub();
    const config = join(device.dir, 'kubeconfig');
    await writeFile(config, kubeconfig(api.url, 'client.authentication.k8s.io/v1beta1'), { mode: 0o600 });
    const listed = await execute(String(kubectlPath), ['--kubeconfig', config, 'get', '--raw', '/api/v1/namespaces/default/pods'], device.env);
    expect(listed.code).not.toBe(0);
    expect(api.authorizations.filter((header) => header !== undefined)).toEqual([]);
    expect(device.bridge.seen).toEqual([]);
  }, 60_000);
});
