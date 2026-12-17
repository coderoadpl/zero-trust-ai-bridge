import type * as childProcess from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import type * as fsModule from 'node:fs';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseAllDocuments, stringify } from 'yaml';
import { z } from 'zod';

import { planV7StagingOverlay, renderV7StagingOverlay, verifyV7StagingOverlay } from './v7-staging-overlay.ts';

const io = vi.hoisted(() => ({
  build: vi.fn<(path: string, args: [string, ...string[]], options: { cwd: string; env: Record<string, string> }) => string>(),
  load: vi.fn<(path: string | URL) => string | undefined>(),
}));
vi.mock('node:child_process', () => ({ execFileSync: io.build }));
vi.mock('node:fs', async (importOriginal) => {
  const fs = await importOriginal<typeof fsModule>();
  return { ...fs, readFileSync: (path: string | URL, encoding?: 'utf8') =>
    io.load(path) ?? (encoding === undefined ? fs.readFileSync(path) : fs.readFileSync(path, encoding)) };
});

const hash = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const encoded = (length: number, byte: number) => Buffer.alloc(length, byte).toString('base64url');
const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const input = {
  origin: 'https://zero-trust-ai-bridge-v7.example.invalid',
  image: `ghcr.io/coderoadpl/ztab-control-plane-v7-staging@sha256:${'a'.repeat(64)}`,
  pullRef: 'ztab-v7-staging-pull',
  identity: {
    ZTAB_V7_READER_SHA256: encoded(32, 1), ZTAB_V7_WRITER_SHA256: encoded(32, 2),
    ZTAB_V7_MAIL_AGENT_SHA256: encoded(32, 3), ZTAB_V7_MAIL_OWNER_SHA256: encoded(32, 4),
    ZTAB_V7_MAIL_EXECUTOR_SHA256: encoded(32, 5), ZTAB_V7_TENANT: '00000000-0000-4000-8000-000000000001',
    ZTAB_V7_SIGNER_SPKI: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
  },
};
const active = { ...input, activation: { S1: true, S2a: true, S3: true } };
const namespace = 'zero-trust-ai-bridge';
const name = 'ztab-control-plane-v7';
const networking = 'networking.k8s.io/v1';
const label = { 'app.kubernetes.io/name': name };
const candidate = planV7StagingOverlay(input, 'https://zero-trust-ai-bridge-v7.example.invalid');
const publicCandidate = planV7StagingOverlay(active, 'https://zero-trust-ai-bridge-v7.example.invalid');
const docs = (yaml: string) => parseAllDocuments(yaml);
const document = (yaml: string, kind: string) => {
  const result = docs(yaml).find((doc) => doc.get('kind') === kind);
  if (!result) throw new Error(`Missing ${kind}`);
  return result;
};
const pod = ['spec', 'template', 'spec'];
const plane = [...pod, 'containers', 0];
const rule = ['spec', 'rules', 0];
const httpPath = [...rule, 'http', 'paths', 0];
const annotation = ['metadata', 'annotations'];
const spec = (yaml: string, kind: string): unknown => document(yaml, kind).toJS();
const joined = (documents: readonly { toJS(): unknown }[]) => documents.map((doc) => stringify(doc.toJS())).join('---\n');
const change = (yaml: string, kind: string, path: (string | number)[], value: unknown) => {
  const documents = docs(yaml);
  const target = documents.find((doc) => doc.get('kind') === kind);
  if (!target) throw new Error(`Missing ${kind}`);
  target.setIn(path, value);
  return joined(documents);
};
const manifestPath = '../ops/k8s/overlays/staging-1/v7/';
const source = (file: string) => new URL(`${manifestPath}${file}`, import.meta.url);
const pin = (directory: string) => {
  const path = join(directory, 'kustomize');
  const bytes = 'synthetic pin used only with mocked subprocess';
  writeFileSync(path, bytes);
  return { path, sha256: hash(bytes) };
};
const sandbox = () => {
  const directory = mkdtempSync(join(tmpdir(), 'ztab-v7-staging-test-'));
  return directory;
};
afterEach(() => { io.build.mockReset(); io.load.mockReset(); });

describe('v7 staging overlay policy', () => {
  it('pins exact object inventories and emits reproducible bytes, canonical input and render hashes', () => {
    const inventory = [
      { apiVersion: 'apps/v1', kind: 'Deployment', name, namespace },
      { apiVersion: 'v1', kind: 'Service', name, namespace },
      { apiVersion: 'v1', kind: 'PersistentVolumeClaim', name: 'ztab-v7-staging-data', namespace },
      { apiVersion: networking, kind: 'NetworkPolicy', name: 'ztab-v7-staging-traefik-only', namespace },
    ];
    expect(candidate.inventory).toEqual(inventory);
    expect(publicCandidate.inventory).toEqual([...inventory, { apiVersion: networking, kind: 'Ingress', name, namespace }]);
    const reordered = { ...input, identity: Object.fromEntries(Object.entries(input.identity).reverse()) };
    expect(planV7StagingOverlay(reordered, 'https://zero-trust-ai-bridge-v7.example.invalid')).toEqual(candidate);
    expect(verifyV7StagingOverlay(input, joined(docs(candidate.yaml).reverse()), 'https://zero-trust-ai-bridge-v7.example.invalid')).toEqual(candidate);
    expect(verifyV7StagingOverlay(active, publicCandidate.yaml, 'https://zero-trust-ai-bridge-v7.example.invalid')).toEqual(publicCandidate);
    expect(candidate.renderSha256).toBe(hash(candidate.yaml));
    expect(publicCandidate.inputSha256).not.toBe(candidate.inputSha256);
    expect(publicCandidate.renderSha256).not.toBe(candidate.renderSha256);
    expect(JSON.stringify({ ...candidate, yaml: undefined })).not.toContain(input.identity.ZTAB_V7_SIGNER_SPKI);
  });

  it('requires an independent origin pin and supports another operator-selected origin', () => {
    const origin = 'https://other-staging.example.invalid';
    const alternate = { ...active, origin };
    const report = planV7StagingOverlay(alternate, origin);
    expect(report.yaml).toContain(new URL(origin).hostname);
    expect(verifyV7StagingOverlay(alternate, report.yaml, origin)).toEqual(report);
    for (const pin of ['', 'http://other-staging.example.invalid', `${origin}/`, `${origin}:443`]) {
      expect(() => planV7StagingOverlay(alternate, pin)).toThrow('Invalid v7 staging inputs');
    }
    expect(() => planV7StagingOverlay(alternate, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Invalid v7 staging inputs');
    expect(() => verifyV7StagingOverlay(alternate, report.yaml, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Invalid v7 staging inputs');
  });

  it('assembles the pinned relay and init with only staged env, privileges, ports and volumes', () => {
    const originHost = new URL(input.origin).hostname;
    expect(spec(candidate.yaml, 'Deployment')).toMatchObject({ spec: {
      replicas: 1, strategy: { type: 'Recreate' }, selector: { matchLabels: label },
      template: { metadata: { labels: label }, spec: {
        automountServiceAccountToken: false, enableServiceLinks: false, imagePullSecrets: [{ name: input.pullRef }],
        securityContext: { runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000,
          fsGroupChangePolicy: 'OnRootMismatch', seccompProfile: { type: 'RuntimeDefault' } },
        initContainers: [{ image: input.image, resources: { requests: { cpu: '25m', memory: '32Mi' }, limits: { cpu: '100m', memory: '64Mi' } },
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } },
          volumeMounts: [{ name: 'data', mountPath: '/var/lib/ztab-v7' }] }],
        containers: [{ image: input.image, ports: [{ name: 'http', containerPort: 47317, protocol: 'TCP' }], readinessProbe: {
          httpGet: { path: '/v7/health', port: 'http', httpHeaders: [{ name: 'Host', value: originHost }] },
        }, resources: { requests: { cpu: '250m', memory: '384Mi' }, limits: { cpu: '500m', memory: '640Mi' } },
        securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } },
        volumeMounts: [{ name: 'data', mountPath: '/var/lib/ztab-v7' }, { name: 'tmp', mountPath: '/tmp' }] }],
        volumes: [{ name: 'data', persistentVolumeClaim: { claimName: 'ztab-v7-staging-data' } }, { name: 'tmp', emptyDir: { sizeLimit: '32Mi' } }],
      } },
    } });
    const container = z.object({ spec: z.object({ template: z.object({ spec: z.object({ containers: z.tuple([z.object({
      env: z.array(z.strictObject({ name: z.string(), value: z.string() })),
    })]) }) }) }) }).parse(spec(candidate.yaml, 'Deployment')).spec.template.spec.containers[0];
    expect(Object.fromEntries(container.env.map(({ name, value }) => [name, value]))).toEqual({
      ...input.identity, ZTAB_V7_ORIGIN: input.origin, ZTAB_V7_DATA: '/var/lib/ztab-v7/data',
      ZTAB_V7_LISTEN_HOST: '0.0.0.0', ZTAB_V7_LISTEN_PORT: '47317',
    });
    expect(candidate.yaml).not.toMatch(/invalid:\/\/|UNRENDERED|envFrom|secretKeyRef|hostPath|kubernetes.io\/hostname/u);
    expect(spec(candidate.yaml, 'Service')).toMatchObject({ spec: { type: 'ClusterIP', selector: label,
      ports: [{ name: 'http', port: 47317, targetPort: 'http', protocol: 'TCP' }] } });
    expect(spec(candidate.yaml, 'PersistentVolumeClaim')).toMatchObject({ spec: { storageClassName: 'local-path',
      accessModes: ['ReadWriteOnce'], resources: { requests: { storage: '1Gi' } } } });
    expect(spec(candidate.yaml, 'NetworkPolicy')).toMatchObject({ spec: { podSelector: { matchLabels: label },
      policyTypes: ['Ingress', 'Egress'], egress: [], ingress: [{ from: [{
        namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } },
        podSelector: { matchLabels: { 'app.kubernetes.io/name': 'traefik' } },
      }], ports: [{ protocol: 'TCP', port: 47317 }] }] } });
    expect(spec(publicCandidate.yaml, 'Ingress')).toMatchObject({ metadata: { annotations: {
      'cert-manager.io/cluster-issuer': 'letsencrypt', 'traefik.ingress.kubernetes.io/router.entrypoints': 'websecure',
      'traefik.ingress.kubernetes.io/router.tls.options': 'zero-trust-ai-bridge-ztab-v7-staging-tls13@kubernetescrd',
    } }, spec: { ingressClassName: 'traefik', tls: [{ hosts: [originHost], secretName: 'ztab-v7-staging-tls' }], rules: [{ host: originHost,
      http: { paths: [{ path: '/v7', pathType: 'Prefix', backend: { service: { name, port: { name: 'http' } } } }] },
    }] } });
  });

  it.each([
    ['tag', { image: `${input.image.split('@')[0]}:latest` }], ['missing digest', { image: input.image.split('@')[0] }],
    ['wrong repository', { image: input.image.replace('-staging', '') }], ['non-lowercase digest', { image: input.image.toUpperCase() }],
    ['legacy origin', { origin: 'https://test-1.example.invalid' }], ['wrong port', { origin: `${input.origin}:443` }],
    ['private input', { privateKey: 'not-for-relay' }], ['namespace override', { namespace: 'ztab' }],
    ['other pull identity', { pullRef: 'a1-pull' }], ['unconfirmed activation', { activation: { S1: true, S2a: true } }],
    ['shared reader and writer', { identity: { ...input.identity, ZTAB_V7_WRITER_SHA256: input.identity.ZTAB_V7_READER_SHA256 } }],
    ['shared admission across planes', { identity: { ...input.identity, ZTAB_V7_MAIL_EXECUTOR_SHA256: input.identity.ZTAB_V7_READER_SHA256 } }],
    ['noncanonical digest', { identity: { ...input.identity, ZTAB_V7_READER_SHA256: `${encoded(32, 1)}=` } }],
    ['noncanonical public SPKI', { identity: { ...input.identity, ZTAB_V7_SIGNER_SPKI: `${input.identity.ZTAB_V7_SIGNER_SPKI}=` } }],
    ['malformed public SPKI', { identity: { ...input.identity, ZTAB_V7_SIGNER_SPKI: encoded(91, 1) } }],
    ['malformed tenant', { identity: { ...input.identity, ZTAB_V7_TENANT: 'A1' } }],
    ['raw admission env', { identity: { ...input.identity, ZTAB_V7_MAIL_OWNER_TOKEN: 'not-for-relay' } }],
    ['missing role', { identity: { ...input.identity, ZTAB_V7_MAIL_OWNER_SHA256: undefined } }],
  ])('refuses %s before invoking a renderer', (_label, delta) => {
    expect(() => renderV7StagingOverlay({ ...input, ...delta }, {}, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Invalid v7 staging inputs');
    expect(io.build).not.toHaveBeenCalled();
  });

  it.each<{ label: string; kind: string; path: (string | number)[]; value: unknown }>([
    { label: 'namespace override', kind: 'Deployment', path: ['metadata', 'namespace'], value: 'ztab' },
    { label: 'tagged plane image', kind: 'Deployment', path: [...plane, 'image'], value: 'plane:latest' },
    { label: 'other init image', kind: 'Deployment', path: [...pod, 'initContainers', 0, 'image'], value: 'other:latest' },
    { label: 'secret reference', kind: 'Deployment', path: [...plane, 'env', 0, 'valueFrom'], value: { secretKeyRef: { name: 'legacy', key: 'secret' } } },
    { label: 'legacy env', kind: 'Deployment', path: [...plane, 'env', 0, 'name'], value: 'DATABASE_URL' },
    { label: 'unbounded env', kind: 'Deployment', path: [...plane, 'envFrom'], value: [{ secretRef: { name: 'legacy' } }] },
    { label: 'hostname pin', kind: 'Deployment', path: [...pod, 'nodeSelector'], value: { 'kubernetes.io/hostname': 'test-1' } },
    { label: 'hostPath', kind: 'Deployment', path: [...pod, 'volumes', 0, 'hostPath'], value: { path: '/var' } },
    { label: 'privilege', kind: 'Deployment', path: [...plane, 'securityContext', 'privileged'], value: true },
    { label: 'legacy PVC', kind: 'Deployment', path: [...pod, 'volumes', 0, 'persistentVolumeClaim', 'claimName'], value: 'ztab-data' },
    { label: 'NodePort', kind: 'Service', path: ['spec', 'type'], value: 'NodePort' },
    { label: 'allow-all egress', kind: 'NetworkPolicy', path: ['spec', 'egress'], value: [{}] },
    { label: 'split selectors', kind: 'NetworkPolicy', path: ['spec', 'ingress', 0, 'from'], value: [
      { namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } } },
      { podSelector: { matchLabels: { 'app.kubernetes.io/name': 'traefik' } } },
    ] },
    { label: 'wildcard', kind: 'Ingress', path: [...rule, 'host'], value: '*.sslip.io' },
    { label: 'wrong Host', kind: 'Ingress', path: [...rule, 'host'], value: 'a1.example.test' },
    { label: 'A1 path', kind: 'Ingress', path: [...httpPath, 'path'], value: '/ztab' },
    { label: 'legacy API path', kind: 'Ingress', path: [...httpPath, 'path'], value: '/api' },
    { label: 'rewrites', kind: 'Ingress', path: [...annotation, 'traefik.ingress.kubernetes.io/router.middlewares'], value: 'a1@kubernetescrd' },
    { label: 'plain HTTP', kind: 'Ingress', path: [...annotation, 'traefik.ingress.kubernetes.io/router.entrypoints'], value: 'web,websecure' },
    { label: 'wrong TLS ref', kind: 'Ingress', path: ['spec', 'tls', 0, 'secretName'], value: 'a1-tls' },
    { label: 'wrong TLS Host', kind: 'Ingress', path: ['spec', 'tls', 0, 'hosts', 0], value: 'a1.example.test' },
  ])('rejects rendered $label', ({ kind, path, value }) => {
    const altered = change(publicCandidate.yaml, kind, path, value);
    expect(() => verifyV7StagingOverlay(active, altered, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Rendered v7 staging resources violate policy');
  });

  it('rejects early Ingress, a second executor workload, extra Secret, duplicate, malformed and missing resources', () => {
    const executor = document(candidate.yaml, 'Deployment');
    executor.setIn(['metadata', 'name'], 'ztab-executor');
    const extra = ['apiVersion: v1', 'kind: Secret', 'metadata: { name: injected, namespace: zero-trust-ai-bridge }'].join('\n');
    for (const bad of [publicCandidate.yaml, `${candidate.yaml}---\n${String(executor)}`, `${candidate.yaml}---\n${extra}`,
      `${candidate.yaml}---\n${String(document(candidate.yaml, 'Service'))}`, `not: [valid`, 'kind: [Service]', '&foo [*foo]']) {
      expect(() => verifyV7StagingOverlay(input, bad, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Rendered v7 staging resources violate policy');
    }
    expect(() => verifyV7StagingOverlay(input, '', 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Rendered v7 staging resources are incomplete');
  });

  it('checks sealed source, rejecting changes before subprocess execution', () => {
    const raw = readFileSync(source('kustomization.yaml'), 'utf8');
    const patch = readFileSync(source('staging-patch.yaml'), 'utf8');
    expect(raw).not.toContain('ingress.yaml');
    expect(patch).toContain('invalid://unrendered');
    for (const altered of [raw.replace('pvc.yaml', 'https://example.test/remote-base'), raw.replace('pvc.yaml', 'ingress.yaml')]) {
      io.load.mockImplementation((path) => String(path) === source('kustomization.yaml').href ? altered : undefined);
      expect(() => renderV7StagingOverlay(input, {}, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Unreviewed staging template');
    }
    io.load.mockImplementation((path) => String(path) === source('kustomization.yaml').href ? '[' : undefined);
    expect(() => renderV7StagingOverlay(input, {}, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Unreadable staging template');
    expect(io.build).not.toHaveBeenCalled();
  });
});

describe('v7 staging data init', () => {
  const command = z.string().parse(document(candidate.yaml, 'Deployment').getIn([...pod, 'initContainers', 0, 'command', 2]));
  const fakeFs = (uid = 1000, mode = 0o2700, existing = false) => ({
    constants: { O_DIRECTORY: 1, O_NOFOLLOW: 2 },
    mkdirSync: vi.fn(() => { if (existing) throw Object.assign(new Error(), { code: 'EEXIST' }); }),
    openSync: vi.fn(() => 4),
    fstatSync: vi.fn(() => ({ uid, mode })),
    fchmodSync: vi.fn((_fd: number, requested: number) => { mode = requested; }),
    closeSync: vi.fn(),
  });
  const run = (fs: ReturnType<typeof fakeFs>) => { runInNewContext(command, { require: () => fs }); };

  it('creates exact mode with the expected owner and opens without following a symlink', () => {
    const fs = fakeFs();
    run(fs);
    expect(fs.mkdirSync).toHaveBeenCalledWith('/var/lib/ztab-v7/data', { mode: 0o700 });
    expect(fs.openSync).toHaveBeenCalledWith('/var/lib/ztab-v7/data', 3);
    expect(fs.fchmodSync).toHaveBeenCalledWith(4, 0o700);
    expect(fs.closeSync).toHaveBeenCalledWith(4);
  });

  it('reuses safe data without mutating it and fails on existing unsafe or foreign data', () => {
    const safe = fakeFs(1000, 0o700, true);
    run(safe);
    expect(safe.fchmodSync).not.toHaveBeenCalled();
    const foreign = fakeFs(1001, 0o700, true);
    const writable = fakeFs(1000, 0o770, true);
    expect(() => { run(foreign); }).toThrow('Unexpected v7 data owner');
    expect(() => { run(writable); }).toThrow('Unexpected v7 data mode');
    for (const fs of [foreign, writable]) {
      expect(fs.fchmodSync).not.toHaveBeenCalled();
      expect(fs.closeSync).toHaveBeenCalledWith(4);
    }
    const missingAccess = fakeFs();
    missingAccess.mkdirSync.mockImplementation(() => { throw Object.assign(new Error('read-only'), { code: 'EROFS' }); });
    expect(() => { run(missingAccess); }).toThrow('read-only');
    expect(missingAccess.openSync).not.toHaveBeenCalled();
  });
});

describe('v7 staging offline renderer', () => {
  it.each([{ config: input, expected: candidate, active: false }, { config: active, expected: publicCandidate, active: true }])(
    'materializes a private tree for active=$active and cleans it after build', ({ config, expected, active }) => {
      const directory = sandbox();
      const directories: string[] = [];
      try {
        const tool = pin(directory);
        io.build.mockImplementation((path, args, options) => {
          directories.push(options.cwd);
          const overlay = join(options.cwd, 'overlays/staging-1/v7');
          expect(path).toBe(tool.path);
          expect(args).toEqual(['build', overlay, '--load-restrictor=LoadRestrictionsRootOnly']);
          expect(options.env).toEqual({});
          expect(readFileSync(join(overlay, 'kustomization.yaml'), 'utf8').includes('ingress.yaml')).toBe(active);
          expect(existsSync(join(overlay, 'ingress.yaml'))).toBe(active);
          expect(readFileSync(join(overlay, 'staging-patch.yaml'), 'utf8')).toContain(input.image);
          expect(readFileSync(join(options.cwd, 'bases/control-plane-v7/deployment.yaml'), 'utf8')).toContain(input.image);
          return expected.yaml;
        });
        expect(renderV7StagingOverlay(config, tool, 'https://zero-trust-ai-bridge-v7.example.invalid')).toEqual(expected);
        expect(renderV7StagingOverlay(config, tool, 'https://zero-trust-ai-bridge-v7.example.invalid')).toEqual(expected);
        expect(new Set(directories).size).toBe(2);
        expect(directories.some((path) => existsSync(path))).toBe(false);
      } finally {
        rmSync(directory, { recursive: true, force: true });
      }
    },
  );

  it('refuses relative, unreadable and mismatched pins without calling the tool', () => {
    const directory = sandbox();
    try {
      const tool = pin(directory);
      expect(() => renderV7StagingOverlay(input, { ...tool, path: 'kustomize' }, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Invalid standalone Kustomize pin');
      expect(() => renderV7StagingOverlay(input, { ...tool, args: ['--enable-alpha-plugins'] }, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Invalid standalone Kustomize pin');
      expect(() => renderV7StagingOverlay(input, { ...tool, path: join(directory, 'missing') }, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Pinned standalone Kustomize is unreadable');
      expect(() => renderV7StagingOverlay(input, { ...tool, sha256: '0'.repeat(64) }, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Standalone Kustomize checksum mismatch');
      expect(io.build).not.toHaveBeenCalled();
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('fails closed without leaking subprocess diagnostics and cleans up on tool or policy failure', () => {
    const directory = sandbox();
    const directories: string[] = [];
    try {
      const tool = pin(directory);
      io.build.mockImplementationOnce((_path, _args, options) => {
        directories.push(options.cwd);
        throw new Error(`unexpected stderr with ${input.identity.ZTAB_V7_MAIL_OWNER_SHA256}`);
      }).mockImplementationOnce((_path, _args, options) => {
        directories.push(options.cwd);
        return publicCandidate.yaml;
      });
      expect(() => renderV7StagingOverlay(input, tool, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow(/^Offline Kustomize build failed$/u);
      expect(() => renderV7StagingOverlay(input, tool, 'https://zero-trust-ai-bridge-v7.example.invalid')).toThrow('Rendered v7 staging resources violate policy');
      expect(directories).toHaveLength(2);
      expect(directories.some((path) => existsSync(path))).toBe(false);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});

const integrationRequested = process.env.ZTAB_V7_STAGING_RENDER === '1';
it.runIf(integrationRequested)('offline integration: pinned Kustomize renders both sealed and active candidates', async () => {
  const { execFileSync } = await vi.importActual<typeof childProcess>('node:child_process');
  const mode = z.enum(['standalone', 'kubectl']).parse(process.env.ZTAB_V7_STAGING_KUSTOMIZE_MODE);
  const tool = { path: process.env.ZTAB_V7_STAGING_KUSTOMIZE_PATH, sha256: process.env.ZTAB_V7_STAGING_KUSTOMIZE_SHA256 };
  io.build.mockImplementation((path, [build, ...args], options) => execFileSync(path, [mode === 'kubectl' ? 'kustomize' : build, ...args], {
    ...options, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15_000, maxBuffer: 1024 * 1024,
  }));
  expect(renderV7StagingOverlay(input, tool, 'https://zero-trust-ai-bridge-v7.example.invalid')).toEqual(candidate);
  expect(renderV7StagingOverlay(active, tool, 'https://zero-trust-ai-bridge-v7.example.invalid')).toEqual(publicCandidate);
  expect(io.build).toHaveBeenCalledTimes(2);
});
