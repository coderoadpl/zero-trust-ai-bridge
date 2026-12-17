import { readFileSync } from 'node:fs';

import { describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';

import { buildManifest, v7BuildDestination } from './smoke-v7-test-cluster.ts';
import { createV7BuildJob, createV7TrialDeployment, createV7Workload, v7PlaneMemory, v7RegistryRepository } from './v7-test-cluster.ts';

const builtImage = `${v7RegistryRepository}@sha256:${'a'.repeat(64)}`;
const node = (memory: string) => JSON.stringify({ metadata: { name: 'test-1' }, status: { allocatable: { memory } } });
const metrics = (memory: string) => `test-1   584m   14%   ${memory}   69%\n`;
const reader = (capacity: string, usage: string) => vi.fn<(args: string[], input?: string | Buffer) => string>((args) => {
  if (args[1] === 'networkpolicy') return JSON.stringify(parse(readFileSync(new URL('../ops/k8s/ztab-zk/registry-access.yaml', import.meta.url), 'utf8')));
  if (args[0] === 'get') return node(capacity);
  if (args[0] === 'top') return usage;
  return 'created';
});
const container = (memory: string) => ({ name: 'plane', resources: { requests: { cpu: '250m', memory }, limits: { cpu: '1', memory } } });
const trial = (memory: string, initContainers: object[] = []) => ({
  apiVersion: 'apps/v1', kind: 'Deployment', metadata: { namespace: 'ztab-zk', name: 'plane' },
  spec: { replicas: 1, strategy: { type: 'Recreate' }, template: { spec: {
    nodeSelector: { 'kubernetes.io/hostname': 'test-1' }, containers: [container(memory)], initContainers,
  } } },
});

const created = (kubectl: ReturnType<typeof reader>) => kubectl.mock.calls.some(([args]) => args[0] === 'create');

describe('test-1 v7 memory preflight', () => {
  it('creates only after reading node allocatable and actual use, with exactly 512 MiB above the limit', () => {
    const kubectl = reader(`${(2600 + 1152) * 1024}Ki`, metrics('2600Mi'));
    const manifest = { kind: 'Pod' };
    expect(createV7Workload(manifest, v7PlaneMemory, kubectl)).toBe('created');
    expect(kubectl.mock.calls).toEqual([
      [['get', 'node', 'test-1', '--output', 'json']],
      [['top', 'node', 'test-1', '--no-headers']],
      [['create', '-f', '-'], JSON.stringify(manifest)],
    ]);
  });

  it('refuses one KiB below the threshold without submitting a workload', () => {
    const kubectl = reader(`${(2600 + 1152) * 1024 - 1}Ki`, metrics('2600Mi'));
    expect(() => createV7Workload({}, v7PlaneMemory, kubectl)).toThrow('1151 MiB available; need 1152 MiB');
    expect(created(kubectl)).toBe(false);
  });

  it.each(['', 'other-node 48m 4% 1000Mi 26%', 'test-1 48m 4% <unknown> 26%', `${metrics('1Gi')}${metrics('1Gi')}`])(
    'refuses missing, ambiguous or invalid metrics: %j', (usage) => {
      const kubectl = reader('4Gi', usage);
      expect(() => createV7Workload({}, v7PlaneMemory, kubectl)).toThrow('allocatable or kubectl top unavailable or invalid');
      expect(created(kubectl)).toBe(false);
    },
  );

  it('refuses a failed metrics call without attempting creation', () => {
    const kubectl = reader('4Gi', metrics('2Gi')).mockImplementationOnce(() => { throw new Error('API unavailable'); });
    expect(() => createV7Workload({}, v7PlaneMemory, kubectl)).toThrow('memory preflight refused');
    expect(created(kubectl)).toBe(false);
  });

  it('requires 1152 MiB available for the measured build manifest before creating a Job', () => {
    const build = buildManifest('fixture-build', v7BuildDestination('fixture-sha'));
    const below = reader('4Gi', metrics('2945Mi'));
    expect(() => createV7BuildJob(build, below)).toThrow('1151 MiB available; need 1152 MiB');
    expect(created(below)).toBe(false);
    expect(createV7BuildJob(build, reader('4Gi', metrics('2944Mi')))).toBe('created');
  });

  it('refuses a 2 GiB Kaniko manifest at 1200 MiB before creating any Job', () => {
    const build = buildManifest('fixture-build', v7BuildDestination('fixture-sha'));
    const [kaniko] = build.spec.template.spec.containers;
    if (!kaniko) throw new Error('Expected Kaniko');
    kaniko.resources.limits.memory = '2Gi';
    const kubectl = reader('4Gi', metrics('2896Mi'));
    expect(() => createV7BuildJob(build, kubectl)).toThrow('1200 MiB available; need 2560 MiB');
    expect(created(kubectl)).toBe(false);
    const enough = reader('4Gi', metrics('1536Mi'));
    expect(createV7BuildJob(build, enough)).toBe('created');
    expect(enough.mock.lastCall?.[0]).toEqual(['create', '-f', '-', '--output', 'json']);
    expect(JSON.parse(String(enough.mock.lastCall?.[1]))).toEqual(build);
  });

  it('refuses to create a builder when the checked-in egress policy is missing or differs', () => {
    const build = buildManifest('fixture-build', v7BuildDestination('fixture-sha'));
    for (const spec of [undefined, { egress: [{}] }]) {
      const kubectl = reader('4Gi', metrics('1536Mi')).mockImplementation((args) => {
        if (args[0] === 'get' && args[1] === 'node') return node('4Gi');
        if (args[0] === 'top') return metrics('1536Mi');
        if (args[1] === 'networkpolicy' && spec) return JSON.stringify({ metadata: { namespace: 'ztab-zk', name: 'v7-builder-egress' }, spec });
        throw new Error('Unavailable');
      });
      expect(() => createV7BuildJob(build, kubectl)).toThrow('v7 builder egress policy');
      expect(created(kubectl)).toBe(false);
    }
  });

  it('uses the manifest limits even when the receiver is larger than Kaniko', () => {
    const build = buildManifest('fixture-build', v7BuildDestination('fixture-sha'));
    const receiver = build.spec.template.spec.initContainers[0];
    if (!receiver) throw new Error('Expected the build receiver');
    receiver.resources.limits.memory = '3Gi';
    const kubectl = reader('4Gi', metrics('1536Mi'));
    expect(() => createV7BuildJob(build, kubectl)).toThrow('2560 MiB available; need 3584 MiB');
    expect(created(kubectl)).toBe(false);
  });

  it('preflights the largest sequential container in a trial Deployment', () => {
    const kubectl = reader('4Gi', metrics('3010Mi'));
    const deployment = trial('512Mi', [{ ...container('600Mi'), name: 'init' }]);
    expect(() => createV7TrialDeployment(deployment, builtImage, kubectl)).toThrow('1086 MiB available; need 1112 MiB');
    expect(created(kubectl)).toBe(false);
    const safeDeployment = trial('512Mi');
    expect(createV7TrialDeployment(safeDeployment, builtImage, kubectl)).toBe('created');
    expect(JSON.parse(String(kubectl.mock.lastCall?.[1]))).toMatchObject({ spec: { template: { spec: {
      containers: [{ ...container('512Mi'), image: builtImage }],
    } } } });
  });

  it('replaces template image tags with the trusted v7 digest and refuses non-v7 build references', () => {
    const kubectl = reader('4Gi', metrics('2Gi'));
    const deployment = trial('512Mi');
    const plane = deployment.spec.template.spec.containers[0];
    if (!plane) throw new Error('Missing fixture plane');
    const manifest = { ...deployment, spec: { ...deployment.spec, template: { spec: {
      ...deployment.spec.template.spec, containers: [{ ...plane, image: 'untrusted:tag' }],
    } } } };
    expect(() => createV7TrialDeployment(manifest, `${v7RegistryRepository}:tag`, kubectl)).toThrow('isolated v7 build');
    expect(kubectl).not.toHaveBeenCalled();
    expect(createV7TrialDeployment(manifest, builtImage, kubectl)).toBe('created');
    expect(String(kubectl.mock.lastCall?.[1])).toContain(builtImage);
    expect(String(kubectl.mock.lastCall?.[1])).not.toContain('untrusted:tag');
  });

  it('refuses oversize or overlapping trial containers and replicas before reaching Kubernetes', () => {
    const kubectl = reader('4Gi', metrics('2Gi'));
    const deployment = trial('600Mi');
    for (const invalid of [trial('641Mi'), trial('512Mi', [{ ...container('600Mi'), restartPolicy: 'Always' }]),
      { ...deployment, spec: { ...deployment.spec, replicas: 2 } }]) {
      expect(() => createV7TrialDeployment(invalid, builtImage, kubectl)).toThrow('test-1 trial');
    }
    expect(kubectl).not.toHaveBeenCalled();
  });
});
