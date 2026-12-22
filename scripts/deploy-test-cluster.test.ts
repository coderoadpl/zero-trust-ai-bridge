import { createHash, createHmac } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';

import {
  agentCredentialDiffers,
  buildJobManifest,
  closingReportLines,
  configHash,
  databaseSetupSql,
  desiredAgentCredential,
  finalNetworkPolicyProbe,
  firstAssetPath,
  keptAgentCredentialAction,
  networkPolicyProbeCommand,
  networkPolicyProbeVerdict,
  networkPolicyReadBack,
  ownerPeerAllowlist,
  probeNetworkPolicyAgain,
  redact,
  renderTemplate,
  scramSha256Verifier,
  testClusterOwnerEquivalence,
  testServerManifest,
} from './deploy-test-cluster.js';

const xor = (left: Buffer, right: Buffer): Buffer => Buffer.from(left.map((byte, index) => byte ^ (right[index] ?? 0)));

beforeEach(() => {
  vi.stubEnv('ZTAB_TEST_CLUSTER_ORIGIN', 'https://test-1.example.invalid');
  vi.stubEnv('ZTAB_TEST_CLUSTER_TOKEN_DIR', '/home/user/.config/ztab');
});
afterEach(() => { vi.unstubAllEnvs(); });

describe('scramSha256Verifier', () => {
  it('matches the RFC 7677 exchange for user "user" and password "pencil"', () => {
    const verifier = scramSha256Verifier('pencil', Buffer.from('W22ZaJ0SNY7soEsUEjb6gQ==', 'base64'));
    const match = /^SCRAM-SHA-256\$4096:W22ZaJ0SNY7soEsUEjb6gQ==\$([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]+)$/u.exec(verifier);
    const storedKey = Buffer.from(match?.[1] ?? '', 'base64');
    const serverKey = Buffer.from(match?.[2] ?? '', 'base64');
    const nonce = 'rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0';
    const authMessage = `n=user,r=rOprNGfwEbeRWgbNEkqO,r=${nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=${nonce}`;
    const clientProof = Buffer.from('dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=', 'base64');
    const clientKey = xor(clientProof, createHmac('sha256', storedKey).update(authMessage).digest());

    expect(createHmac('sha256', serverKey).update(authMessage).digest('base64')).toBe('6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=');
    expect(createHash('sha256').update(clientKey).digest().equals(storedKey)).toBe(true);
  });

  it('salts every verifier freshly by default', () => {
    expect(scramSha256Verifier('same')).not.toBe(scramSha256Verifier('same'));
  });
});

describe('databaseSetupSql', () => {
  it('creates the role and database only when absent and closes the database to other roles', () => {
    const sql = databaseSetupSql('SCRAM-SHA-256$4096:c2FsdA==$a2V5:a2V5');

    expect(sql).toContain("WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ztab')\\gexec");
    expect(sql).toContain("ALTER ROLE ztab WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD 'SCRAM-SHA-256$4096:c2FsdA==$a2V5:a2V5';");
    expect(sql).toContain("WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'ztab')\\gexec");
    expect(sql).toContain('REVOKE ALL ON DATABASE ztab FROM PUBLIC;');
  });
});

describe('manifest rendering', () => {
  it('renders a build Job isolated to the A1 runtime with bounded pnpm fan-out and snapshots', async () => {
    const container = z.object({
      name: z.string(),
      args: z.array(z.string()),
      resources: z.object({ limits: z.object({ memory: z.string() }) }),
    });
    const job = z.object({
      metadata: z.object({ name: z.string() }),
      spec: z.object({ template: z.object({ spec: z.object({ containers: z.array(container) }) }) }),
    }).parse(parse(await buildJobManifest('abc1234')));
    const kaniko = job.spec.template.spec.containers.find(({ name }) => name === 'kaniko');

    expect(job.metadata.name).toBe('ztab-build-abc1234');
    expect(kaniko?.resources.limits.memory).toBe('2Gi');
    expect(kaniko?.args).toEqual(expect.arrayContaining([
      '--destination=registry.ztab.svc.cluster.local:5000/ztab/server:abc1234',
      '--digest-file=/dev/termination-log',
      '--target=runtime',
      '--skip-unused-stages=true',
      '--build-arg=APP_COMMIT_SHA=abc1234',
      '--build-arg=ZTAB_PUBLIC_BASE_PATH=/ztab',
      '--build-arg=PNPM_MAX_WORKERS=1',
      '--build-arg=npm_config_network_concurrency=4',
      '--snapshot-mode=redo',
      '--compressed-caching=false',
      '--ignore-path=/opt/ztab-pnpm/store',
    ]));
  });

  it('fills every placeholder and refuses a placeholder without a value', () => {
    expect(renderTemplate('image: "{{IMAGE}}" sha: {{COMMIT_SHA}}', { IMAGE: 'localhost:30510/ztab/server:abc', COMMIT_SHA: 'abc' })).toBe(
      'image: "localhost:30510/ztab/server:abc" sha: abc',
    );
    expect(() => renderTemplate('{{IMAGE}} {{MISSING}}', { IMAGE: 'x' })).toThrow('No value for {{MISSING}}');
  });

  it('changes the config hash with any rendered value and ignores the hash placeholder itself', () => {
    const template = 'a: {{A}}\nhash: {{CONFIG_HASH}}';

    expect(configHash(template, { A: '1' })).toBe(configHash(template, { A: '1' }));
    expect(configHash(template, { A: '1' })).not.toBe(configHash(template, { A: '2' }));
    expect(configHash(template, { A: '1' })).toMatch(/^[0-9a-f]{16}$/u);
  });
});

const manifestsDir = new URL('../ops/k8s/test-cluster/', import.meta.url);

const configMapData = (manifest: string, name: string): string[] => {
  const documents = manifest.split(/^---$/mu).filter((document) => /^kind: ConfigMap$/mu.test(document) && new RegExp(`^  name: ${name}$`, 'mu').test(document));
  expect(documents, `one ConfigMap ${name}`).toHaveLength(1);
  const [, data = ''] = (documents[0] ?? '').split(/^data:$/mu);
  return data.split('\n').filter((line) => line.startsWith('  ')).map((line) => line.trim());
};

describe('release on the test cluster instance only (OA-19)', () => {
  const releaseLines = (text: string): string[] => text.split('\n').filter((line) => line.includes('ZTAB_RELEASE_ENABLED'));

  it('switches release on in the ConfigMap of the server and nowhere else', () => {
    const server = readFileSync(new URL('server.yaml', manifestsDir), 'utf8');
    expect(configMapData(server, 'ztab-server-config').filter((line) => line.startsWith('ZTAB_RELEASE_ENABLED:'))).toEqual(['ZTAB_RELEASE_ENABLED: "true"']);
    expect(releaseLines(server)).toHaveLength(1);
    for (const file of readdirSync(manifestsDir).filter((name) => name !== 'server.yaml')) expect(releaseLines(readFileSync(new URL(file, manifestsDir), 'utf8')), file).toEqual([]);
    for (const file of ['../Dockerfile', '../ops/launchd/zero-trust-ai-bridge.plist.template', '../ops/systemd/zero-trust-ai-bridge.service.template']) {
      expect(releaseLines(readFileSync(new URL(file, import.meta.url), 'utf8')), file).toEqual([]);
    }
    expect(releaseLines(readFileSync(new URL('../.env.example', import.meta.url), 'utf8'))).toEqual(['ZTAB_RELEASE_ENABLED=false']);
  });
});

describe('WebSocket bearer authentication on test-1 only', () => {
  it('renders the sandbox server with bearer auth and real HTTP egress', async () => {
    const manifest = await testServerManifest('abc1234', 'localhost:30510/ztab/server:abc1234', ['10.42.0.0/24']);
    const settings = configMapData(manifest, 'ztab-server-config');
    expect(settings.filter((line) => line.startsWith('ZTAB_WS_AGENT_AUTH:'))).toEqual(['ZTAB_WS_AGENT_AUTH: "bearer"']);
    expect(settings).toContain('ZTAB_HTTP_ADAPTER: real');
    expect(settings).toContain('ZTAB_RELEASE_ENABLED: "true"');
  });

  it('keeps bearer mode out of all other deployment files', () => {
    const sandboxManifest = fileURLToPath(new URL('server.yaml', manifestsDir));
    const ops = new URL('../ops/', import.meta.url);
    const files = readdirSync(ops, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile() && !entry.name.endsWith('.test.ts') && !entry.name.endsWith('.md'))
      .map((entry) => join(entry.parentPath, entry.name));
    files.push(fileURLToPath(new URL('../Dockerfile', import.meta.url)));
    for (const file of files.filter((path) => path !== sandboxManifest)) {
      expect(readFileSync(file, 'utf8'), file).not.toContain('ZTAB_WS_AGENT_AUTH');
    }
    const example = readFileSync(new URL('../.env.example', import.meta.url), 'utf8');
    expect(example.split('\n').filter((line) => line.includes('ZTAB_WS_AGENT_AUTH'))).toEqual(['ZTAB_WS_AGENT_AUTH=device-proof']);
  });
});

describe('server memory bound on test-1', () => {
  const mebibytes = (quantity: string): number => {
    const match = /^(\d+)(Mi|Gi)$/u.exec(quantity);
    if (match === null) throw new Error(`Unsupported memory quantity ${quantity}`);
    return Number(match[1]) * (match[2] === 'Gi' ? 1024 : 1);
  };

  it('caps the V8 heap well below a container limit that leaves the VM headroom', async () => {
    const container = z.object({
      name: z.string(),
      command: z.array(z.string()).optional(),
      startupProbe: z.object({ periodSeconds: z.number(), failureThreshold: z.number() }).optional(),
      resources: z.object({ requests: z.object({ memory: z.string() }), limits: z.object({ memory: z.string() }) }),
    });
    const deployment = z.object({
      kind: z.literal('Deployment'),
      spec: z.object({ template: z.object({ spec: z.object({ containers: z.array(container) }) }) }),
    });
    const manifest = await testServerManifest('abc1234', 'localhost:30510/ztab/server:abc1234', ['10.42.0.0/24']);
    const server = manifest
      .split(/^---$/mu)
      .map((document) => deployment.safeParse(parse(document)))
      .flatMap((parsed) => (parsed.success ? parsed.data.spec.template.spec.containers : []))
      .find(({ name }) => name === 'server');
    const heapFlag = server?.command?.find((argument) => argument.startsWith('--max-old-space-size='));
    const limit = mebibytes(server?.resources.limits.memory ?? '0Mi');

    expect(server?.command?.slice(-3)).toEqual(['--import', 'tsx', 'apps/server/src/entry.node.ts']);
    expect(limit).toBeLessThanOrEqual(768);
    expect(mebibytes(server?.resources.requests.memory ?? '0Mi')).toBeLessThanOrEqual(limit);
    expect(Number(heapFlag?.split('=')[1])).toBeLessThanOrEqual(limit / 2);
    expect((server?.startupProbe?.periodSeconds ?? 0) * (server?.startupProbe?.failureThreshold ?? 0)).toBeGreaterThanOrEqual(300);
  });
});

describe('deployment helpers', () => {
  it('ends a run with the owner-equivalence warning', () => {
    const lines = closingReportLines('abc1234');

    expect(lines[0]).toBe('deployed abc1234: https://test-1.example.invalid/ztab/');
    expect(lines.at(-1)).toBe(`warning: ${testClusterOwnerEquivalence}`);
  });

  it('admits loopback and the cluster pod ranges as owner peers', () => {
    expect(ownerPeerAllowlist(['10.42.0.0/24'])).toBe('127.0.0.0/8,::1/128,10.42.0.0/24');
  });

  it('finds the first asset under the base path in the built page', () => {
    const html = '<link rel="icon" href="/favicon.svg"><script type="module" crossorigin src="/ztab/assets/index-Ab12.js"></script>';

    expect(firstAssetPath(html, '/ztab')).toBe('/ztab/assets/index-Ab12.js');
    expect(firstAssetPath('<script src="/assets/index.js"></script>', '/ztab')).toBeNull();
  });

  it('redacts every secret value from command output', () => {
    expect(redact('postgres://ztab:s3cret@db/ztab and s3cret again', ['s3cret', ''])).toBe('postgres://ztab:[redacted]@db/ztab and [redacted] again');
  });
});

describe('agent credential drift', () => {
  const kept = {
    executionMode: desiredAgentCredential.executionMode,
    grants: [
      {
        operationId: 'http.request',
        constraints: {
          secret: { required: true, regex: '[a-z0-9-]+', kind: 'pattern' as const },
          pool: { value: 'fleet-test', kind: 'exact' as const, required: true },
        },
      },
    ],
  };

  it('replaces a working kept token whose listed credential drifted or is missing and keeps an equal one', () => {
    expect(keptAgentCredentialAction('kept-id', [{ ...kept, id: 'kept-id' }], desiredAgentCredential)).toBe('keep');
    expect(keptAgentCredentialAction('kept-id', [{ ...kept, id: 'kept-id', executionMode: 'auto' }], desiredAgentCredential)).toBe('replace');
    expect(keptAgentCredentialAction('kept-id', [{ ...kept, id: 'other-id' }], desiredAgentCredential)).toBe('replace');
    expect(keptAgentCredentialAction('kept-id', [], desiredAgentCredential)).toBe('replace');
    expect(keptAgentCredentialAction('kept-id', [{ ...kept, id: 'kept-id', grants: [] }], desiredAgentCredential)).toBe('replace');
  });

  it('keeps a credential whose mode and grants equal the desired ones in any key order', () => {
    expect(agentCredentialDiffers(kept, desiredAgentCredential)).toBe(false);
  });

  it('replaces a kept credential whose mode or grants differ from the desired ones', () => {
    const weakerGrant = [{ operationId: 'http.request', constraints: { pool: { kind: 'exact' as const, value: 'fleet-test', required: true } } }];

    expect(agentCredentialDiffers({ ...kept, executionMode: 'auto' }, desiredAgentCredential)).toBe(true);
    expect(agentCredentialDiffers({ ...kept, grants: weakerGrant }, desiredAgentCredential)).toBe(true);
    expect(agentCredentialDiffers({ ...kept, grants: [...kept.grants, ...weakerGrant] }, desiredAgentCredential)).toBe(true);
  });
});

describe('network policy probe', () => {
  const connecting = 'Connecting to ztab-server.ztab.svc.cluster.local:47310 (10.43.12.7:47310)\n';

  it('asks the liveness route with a Host the server allows and prints the status lines', () => {
    const command = networkPolicyProbeCommand('ztab-server.ztab.svc.cluster.local');

    expect(command).toContain("--header 'Host: localhost'");
    expect(command).toContain('http://ztab-server.ztab.svc.cluster.local:47310/api/health/live');
    expect(command).toMatch(/^wget -T 5 -S -O \/dev\/null .* 2>&1$/u);
  });

  it('fails the read-back unless the probe is blocked', () => {
    const unknown = networkPolicyReadBack("wget: bad address 'ztab-server.ztab.svc.cluster.local:47310'\n", []);
    const reached = networkPolicyReadBack(`${connecting}  HTTP/1.1 403 Forbidden\n`, []);

    expect(unknown.ok).toBe(false);
    expect(unknown.line).toContain('probe unverifiable');
    expect(reached.ok).toBe(false);
    expect(reached.line).toContain('probe reached');
    for (const output of ['sh: wget: not found\n', '', `${connecting}wget: short read\n`]) {
      expect(networkPolicyReadBack(output, []).ok).toBe(false);
    }
    for (const output of [
      `${connecting}wget: download timed out\n`,
      `${connecting}wget: can't connect to remote host (10.43.12.7): Connection refused\n`,
      `${connecting}wget: can't connect to remote host (10.43.12.7): Connection timed out\n`,
    ]) {
      expect(networkPolicyReadBack(output, [])).toEqual({
        ok: true,
        line: 'a pod in ztab without the Traefik labels cannot reach ztab-server:47310 (probe blocked)',
      });
    }
  });

  const unverifiable = "wget: bad address 'ztab-server.ztab.svc.cluster.local:47310'\n";
  const blocked = `${connecting}wget: can't connect to remote host (10.43.12.7): Connection refused\n`;
  const reachedOutput = `${connecting}  HTTP/1.1 403 Forbidden\n`;
  const scripted = (outputs: readonly string[]) => {
    const calls = { probes: 0, pauses: 0 };
    const probe = (): string => {
      calls.probes += 1;
      return outputs[Math.min(calls.probes, outputs.length) - 1] ?? '';
    };
    const pause = (): Promise<void> => {
      calls.pauses += 1;
      return Promise.resolve();
    };
    return { calls, probe, pause };
  };

  it('tries again only on an unverifiable probe and at most three times', async () => {
    expect(probeNetworkPolicyAgain('unverifiable', 1)).toBe(true);
    expect(probeNetworkPolicyAgain('unverifiable', 2)).toBe(true);
    expect(probeNetworkPolicyAgain('unverifiable', 3)).toBe(false);
    expect(probeNetworkPolicyAgain('blocked', 1)).toBe(false);

    const never = scripted([unverifiable]);
    expect(await finalNetworkPolicyProbe(never.probe, never.pause)).toBe(unverifiable);
    expect(never.calls).toEqual({ probes: 3, pauses: 2 });

    const late = scripted([unverifiable, blocked, unverifiable]);
    expect(await finalNetworkPolicyProbe(late.probe, late.pause)).toBe(blocked);
    expect(late.calls).toEqual({ probes: 2, pauses: 1 });

    const first = scripted([blocked, unverifiable]);
    expect(await finalNetworkPolicyProbe(first.probe, first.pause)).toBe(blocked);
    expect(first.calls).toEqual({ probes: 1, pauses: 0 });
  });

  it('a reached probe fails at once', async () => {
    expect(probeNetworkPolicyAgain('reached', 1)).toBe(false);

    const reached = scripted([reachedOutput, blocked]);
    const output = await finalNetworkPolicyProbe(reached.probe, reached.pause);

    expect(reached.calls).toEqual({ probes: 1, pauses: 0 });
    expect(networkPolicyReadBack(output, []).ok).toBe(false);
  });

  it('prints the probe output when the read-back fails', () => {
    const lines = ['Connecting to ztab-server.ztab.svc.cluster.local:47310 (10.43.12.7:47310)', 'one fixture-secret', 'two', 'three', 'four', 'five', 'six', 'seven'];
    const failed = networkPolicyReadBack(`${lines.join('\n')}\n`, ['fixture-secret']);

    expect(failed.ok).toBe(false);
    expect(failed.line).toBe(
      [
        'a pod in ztab without the Traefik labels cannot reach ztab-server:47310 (probe unverifiable); last probe output:',
        '  Connecting to ztab-server.ztab.svc.cluster.local:47310 (10.43.12.7:47310)',
        '  one [redacted]',
        '  two',
        '  three',
        '  four',
        '  five',
      ].join('\n'),
    );
    expect(networkPolicyReadBack(reachedOutput, []).line).toBe(
      `a pod in ztab without the Traefik labels cannot reach ztab-server:47310 (probe reached); last probe output:\n  ${connecting.trimEnd()}\n    HTTP/1.1 403 Forbidden`,
    );
    expect(networkPolicyReadBack('', []).line).toBe('a pod in ztab without the Traefik labels cannot reach ztab-server:47310 (probe unverifiable); the last probe printed nothing');
    expect(networkPolicyReadBack(blocked, ['fixture-secret']).line).not.toContain('probe output');
  });

  it('calls a 403 answer reached', () => {
    expect(networkPolicyProbeVerdict(`${connecting}  HTTP/1.1 403 Forbidden\nwget: server returned error: HTTP/1.1 403 Forbidden\n`)).toBe('reached');
    expect(networkPolicyProbeVerdict(`${connecting}  HTTP/1.1 200 OK\nsaving to '/dev/null'\n`)).toBe('reached');
  });

  it('calls a name that does not resolve unverifiable', () => {
    expect(networkPolicyProbeVerdict("wget: bad address 'ztab-server.ztab.svc.cluster.local:47310'\n")).toBe('unverifiable');
    expect(networkPolicyProbeVerdict('sh: wget: not found\n')).toBe('unverifiable');
    expect(networkPolicyProbeVerdict('')).toBe('unverifiable');
  });

  it('calls only a connect that timed out or was refused blocked', () => {
    expect(networkPolicyProbeVerdict(`${connecting}wget: download timed out\n`)).toBe('blocked');
    expect(networkPolicyProbeVerdict(`${connecting}wget: can't connect to remote host (10.43.12.7): Connection refused\n`)).toBe('blocked');
    expect(networkPolicyProbeVerdict(`${connecting}wget: can't connect to remote host (10.43.12.7): Connection timed out\n`)).toBe('blocked');
    expect(networkPolicyProbeVerdict(`${connecting}wget: short read\n`)).toBe('unverifiable');
    expect(networkPolicyProbeVerdict('wget: download timed out\n')).toBe('unverifiable');
  });
});
