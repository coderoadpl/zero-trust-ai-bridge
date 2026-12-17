import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { createV7TrialObjects, v7PlaneMemory, v7RegistryRepository } from './v7-test-cluster.ts';
import { inventoryV7Origins, renderV7Trial, v7TrialHost, v7TrialHostExcluding } from './v7-trial-manifest.ts';

const installation = '00000000-0000-4000-8000-000000000002';
const digest = `sha256:${'7'.repeat(64)}`;
const config = {
  format: 7, host: 'v7-trial.example.test', ZTAB_V7_TENANT: '00000000-0000-4000-8000-000000000001',
  ZTAB_V7_SIGNER_SPKI: Buffer.alloc(91, 1).toString('base64url'),
  ZTAB_V7_READER_SHA256: Buffer.alloc(32, 2).toString('base64url'),
  ZTAB_V7_WRITER_SHA256: Buffer.alloc(32, 3).toString('base64url'),
  ZTAB_V7_MAIL_OWNER_SHA256: Buffer.alloc(32, 4).toString('base64url'),
  ZTAB_V7_MAIL_AGENT_SHA256: Buffer.alloc(32, 5).toString('base64url'),
  ZTAB_V7_MAIL_EXECUTOR_SHA256: Buffer.alloc(32, 6).toString('base64url'),
};

describe('v7 test-1 trial kit', () => {
  it('separates DNS syntax from mandatory case-insensitive legacy-host exclusion', () => {
    expect(v7TrialHost.parse('LEGACY.EXAMPLE.TEST')).toBe('legacy.example.test');
    for (const pin of [undefined, '', '/', 'https://legacy.example.test', 'legacy.localhost']) {
      expect(() => v7TrialHostExcluding(pin)).toThrow();
    }
    const host = v7TrialHostExcluding('LEGACY.EXAMPLE.TEST');
    expect(host.safeParse('legacy.example.test').success).toBe(false);
    expect(host.safeParse('LEGACY.EXAMPLE.TEST').success).toBe(false);
    expect(host.parse('TRIAL.EXAMPLE.TEST')).toBe('trial.example.test');
    expect(() => renderV7Trial({ ...config, host: 'LEGACY.EXAMPLE.TEST' }, digest, 'legacy.example.test')).toThrow('Trial host must differ');
    expect(() => inventoryV7Origins({ items: [] }, { items: [] }, 'LEGACY.EXAMPLE.TEST', 'legacy.example.test')).toThrow('Trial host must differ');
  });

  it('renders only the single-purpose namespace, TLS origin, restricted plane digest, PGlite PVC and no legacy mounts', () => {
    const { items } = renderV7Trial(config, digest, 'test-1.example.invalid', installation);
    expect(items.find(({ kind }) => kind === 'Deployment')).toMatchObject({ spec: { template: { spec: {
      initContainers: [{ image: `${v7RegistryRepository}@${digest}`, resources: { limits: { memory: '64Mi' } },
        volumeMounts: [{ name: 'data', mountPath: '/volume' }] }],
    } } } });
    expect(items.map(({ metadata }) => metadata.namespace)).toEqual(Array(6).fill('ztab-zk'));
    expect(items.find(({ kind }) => kind === 'Deployment')).toMatchObject({ spec: {
      replicas: 1, strategy: { type: 'Recreate' }, template: { spec: {
        automountServiceAccountToken: false,
        containers: [{ image: `${v7RegistryRepository}@${digest}`, resources: { limits: { memory: v7PlaneMemory } },
          readinessProbe: { httpGet: { httpHeaders: [{ name: 'Host', value: config.host }] } },
          volumeMounts: [{ name: 'data', mountPath: '/var/lib/ztab-v7' }, { name: 'tmp', mountPath: '/tmp' }] }],
        volumes: [{ name: 'data', persistentVolumeClaim: { claimName: `v7-trial-data-${installation}` } }, { name: 'tmp' }],
      } },
    } });
    expect(items.find(({ kind }) => kind === 'PersistentVolumeClaim')).toMatchObject({ spec: { accessModes: ['ReadWriteOnce'] } });
    expect(items.find(({ kind }) => kind === 'NetworkPolicy')).toMatchObject({ spec: { egress: [], policyTypes: ['Ingress', 'Egress'] } });
    expect(items.find(({ kind }) => kind === 'Ingress')).toMatchObject({ metadata: { annotations: {
      'traefik.ingress.kubernetes.io/router.entrypoints': 'websecure', 'traefik.ingress.kubernetes.io/router.priority': '2000',
    } }, spec: { tls: [{ hosts: [config.host] }], rules: [{ host: config.host, http: { paths: [{ path: '/' }] } }] } });
    expect(JSON.stringify(items)).not.toMatch(/\/ztab\/|hostPath|SECRET_TOKEN|ZTAB_MASTER_KEY|ZTAB_V7_DATA|PLACEHOLDER/u);
  });

  it('rejects the legacy host, non-host authorities, mutable images and non-public relay input', () => {
    for (const host of ['test-1.example.invalid', 'v7.example.test/ztab', 'v7.example.test:443', '*.example.test', '127.0.0.1']) {
      expect(() => renderV7Trial({ ...config, host }, digest, 'test-1.example.invalid')).toThrow();
    }
    expect(() => renderV7Trial({ ...config, token: 'private' }, digest, 'test-1.example.invalid')).toThrow();
    expect(() => renderV7Trial({ ...config, ZTAB_V7_MAIL_EXECUTOR_SHA256: config.ZTAB_V7_READER_SHA256 }, digest, 'test-1.example.invalid')).toThrow();
    expect(() => renderV7Trial(config, 'latest', 'test-1.example.invalid')).toThrow();
  });

  it('requires a separately supplied legacy host for rendering and route inventory', () => {
    for (const legacy of ['', 'https://test-1.example.invalid', 'test-1.example.invalid/ztab', config.host]) {
      expect(() => renderV7Trial(config, digest, legacy)).toThrow();
      expect(() => inventoryV7Origins({ items: [] }, { items: [] }, config.host, legacy)).toThrow();
    }
    const legacy = 'other-legacy.example.invalid';
    expect(inventoryV7Origins({ items: [] }, { items: [] }, config.host, legacy).legacy.host).toBe(legacy);
    expect(() => renderV7Trial({ ...config, host: legacy }, digest, legacy)).toThrow('Trial host must differ');
  });

  const path = (value: string, pathType = 'Prefix', service = 'ztab-server') => ({ path: value, pathType, backend: { service: { name: service, port: { name: 'http' } } } });
  const a1 = (service?: string) => ({ metadata: { namespace: 'ztab', name: 'ztab', annotations: {
    'traefik.ingress.kubernetes.io/router.priority': '1000',
    'traefik.ingress.kubernetes.io/router.middlewares': 'ztab-ztab-strip-prefix@kubernetescrd',
  } }, spec: { ingressClassName: 'traefik', rules: [{ http: { paths: [path('/ztab', 'Exact', service), path('/ztab/', 'Prefix', service)] } }] } });
  const middleware = (prefix = '/ztab') => ({ items: [{ metadata: { namespace: 'ztab', name: 'ztab-strip-prefix' }, spec: { stripPrefix: { prefixes: [prefix] } } }] });
  const inventory = (items: unknown[], configuration = middleware()) => inventoryV7Origins({ items }, configuration, config.host, 'test-1.example.invalid');

  it('requires the real A1 fallback and records backend and middleware configuration, not just names', () => {
    const valid = inventory([a1()]);
    expect(valid.expectedA1Fallback).toBe(true);
    expect(valid.proposed.routes).toEqual([]);
    expect(valid.legacy.fallback).toMatchObject({ ingressClass: 'traefik', entrypoints: [], priority: 1000, middleware: [{
      reference: 'ztab-ztab-strip-prefix@kubernetescrd', configuration: { stripPrefix: { prefixes: ['/ztab'] } },
    }], routes: [{ path: '/ztab', pathType: 'Exact', host: null, backend: { service: { name: 'ztab-server', port: { name: 'http' } } } }, { path: '/ztab/' }] });
    for (const invalid of [inventory([]), inventory([a1('different')]), inventory([a1()], middleware('/different'))]) {
      expect(invalid.expectedA1Fallback).toBe(false);
      expect(invalid.legacy).not.toEqual(valid.legacy);
    }
  });

  it('flags a hostless API subpath shadow even when /v7/health is unaffected, including unknown precedence', () => {
    const partial = (priority: string, entrypoints = 'websecure', ingressClassName = 'traefik') => ({ metadata: {
      namespace: 'other', name: 'partial', annotations: { 'traefik.ingress.kubernetes.io/router.priority': priority,
        'traefik.ingress.kubernetes.io/router.entrypoints': entrypoints },
    }, spec: { ingressClassName, rules: [{ http: { paths: [path('/v7/mail', 'Exact', 'other')] } }] } });
    for (const priority of ['3000', '2000', '']) expect(inventory([a1(), partial(priority)]).proposed.routes.map(({ name }) => name)).toEqual(['partial']);
    expect(inventory([a1(), partial('3000', 'web'), partial('3000', 'websecure', 'nginx')]).proposed.routes).toEqual([]);
    expect(inventory([a1(), partial('1000')]).proposed.routes).toEqual([]);
  });

  it('admits a provably lower default Traefik catchall without accepting an unclassified matcher', () => {
    const hostless = (pathType: string) => ({ metadata: { namespace: 'other', name: 'catchall' }, spec: {
      ingressClassName: 'traefik', rules: [{ http: { paths: [path('/', pathType, 'other')] } }],
    } });
    expect(inventory([a1(), hostless('Prefix')]).proposed.routes).toEqual([]);
    expect(inventory([a1(), hostless('ImplementationSpecific')]).proposed.routes.map(({ name }) => name)).toEqual(['catchall']);
  });

  it('flags explicit host and wildcard TLS claims, but not wildcards for a different DNS depth', () => {
    const claim = (name: string, spec: unknown) => ({ metadata: { namespace: 'other', name }, spec });
    const items = [a1(), claim('wildcard', { tls: [{ hosts: ['*.example.test'] }] }),
      claim('exact', { rules: [{ host: config.host, http: { paths: [path('/v7')] } }] }),
      claim('not-matching', { rules: [{ host: '*.test', http: { paths: [path('/v7')] } }] })];
    expect(inventory(items).proposed.routes.map(({ name }) => name)).toEqual(['exact', 'wildcard']);
  });

  const deploy = (fail?: string) => {
    const created: unknown[] = [];
    const kubectl = vi.fn((args: string[], input?: string | Buffer) => {
      if (args[0] === 'get') return JSON.stringify({ metadata: { name: 'test-1' }, status: { allocatable: { memory: '4Gi' } } });
      if (args[0] === 'top') return 'test-1 48m 4% 2944Mi 80%';
      if (args[0] !== 'create') throw new Error('unexpected command');
      const object = z.object({ kind: z.string() }).parse(JSON.parse(String(input)));
      created.push(JSON.parse(String(input)));
      if (object.kind === fail) throw new Error('create failed');
      return 'created';
    });
    return { kubectl, created };
  };

  it.each(['PersistentVolumeClaim', 'ConfigMap'])('never submits the Deployment after a failed %s create', (kind) => {
    const { kubectl, created } = deploy(kind);
    expect(() => createV7TrialObjects(renderV7Trial(config, digest, 'test-1.example.invalid', installation), kubectl)).toThrow('create failed');
    expect(created).toEqual(kind === 'PersistentVolumeClaim' ? [expect.objectContaining({ kind })] :
      [expect.objectContaining({ kind: 'PersistentVolumeClaim' }), expect.objectContaining({ kind })]);
  });

  it('creates new storage and settings before the workload, and ingress last, without touching retained storage', () => {
    const { kubectl, created } = deploy();
    const first = renderV7Trial(config, digest, 'test-1.example.invalid', installation);
    const next = renderV7Trial(config, digest, 'test-1.example.invalid');
    createV7TrialObjects(next, kubectl);
    expect(created).toEqual(['PersistentVolumeClaim', 'ConfigMap', 'NetworkPolicy', 'Service', 'Deployment', 'Ingress']
      .map((kind) => next.items.find((item) => item.kind === kind)));
    expect(JSON.stringify(created)).not.toContain(`v7-trial-data-${installation}`);
    expect(() => createV7TrialObjects({ ...next, items: next.items.map((item) => item.kind === 'PersistentVolumeClaim' ?
      first.items.find((retained) => retained.kind === item.kind) : item) }, kubectl)).toThrow('installation-specific');
  });

  it('refuses before creating any object unless the actual rendered plane limit plus reserve fits', () => {
    const manifest = renderV7Trial(config, digest, 'test-1.example.invalid', installation);
    const kubectl = vi.fn((args: string[]) => {
      switch (args[0]) {
        case 'get': return JSON.stringify({ metadata: { name: 'test-1' }, status: { allocatable: { memory: '4Gi' } } });
        case 'top': return 'test-1 48m 4% 2945Mi 80%';
        default: throw new Error('unexpected resource creation');
      }
    });
    expect(() => createV7TrialObjects(manifest, kubectl)).toThrow('1151 MiB available; need 1152 MiB');
    expect(kubectl.mock.calls.flatMap(([args]) => args)).not.toContain('create');
    expect(() => createV7TrialObjects({ ...manifest, items: manifest.items.map((item) => item.kind === 'Service' ?
      { ...item, metadata: { ...item.metadata, namespace: 'ztab' } } : item) }, kubectl)).toThrow(z.ZodError);
  });
});
