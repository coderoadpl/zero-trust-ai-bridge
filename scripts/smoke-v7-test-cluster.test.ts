import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';
import { parseAllDocuments } from 'yaml';
import { z } from 'zod';

import { announcedPort, buildManifest, forwardedPort, kanikoMemoryPeak, runtimeManifest, v7BuildDestination } from './smoke-v7-test-cluster.ts';

import { v7RegistryRepository } from './v7-test-cluster.ts';

const push = v7BuildDestination('fixture-sha');
const pull = `${v7RegistryRepository}@sha256:${'a'.repeat(64)}`;
const yaml = (path: string): unknown[] => parseAllDocuments(readFileSync(new URL(path, import.meta.url), 'utf8')).map((doc) => z.unknown().parse(doc.toJS()));

describe('test-1 v7 OCI smoke', () => {
  it('builds the shipping target in ztab-zk and publishes only to the isolated registry', () => {
    expect(push).toBe('ztab-v7-registry.ztab-v7-images.svc.cluster.local:5000/ztab-zk/control-plane-v7:fixture-sha');
    const build = buildManifest('fixture-build', push);
    expect(build).toMatchObject({ kind: 'Job', metadata: { namespace: 'ztab-zk', name: 'fixture-build' }, spec: { backoffLimit: 0 } });
    expect(build.spec.template.metadata.labels).toEqual({ 'app.kubernetes.io/name': 'ztab-v7-build' });
    expect(build.spec.template.spec.automountServiceAccountToken).toBe(false);
    expect(build.spec.template.spec).toMatchObject({ nodeSelector: { 'kubernetes.io/hostname': 'test-1' },
      initContainers: [{ resources: { limits: { memory: '64Mi' } } }],
    });
    const [kaniko] = build.spec.template.spec.containers;
    expect(kaniko?.args).toEqual(expect.arrayContaining([
      '--dockerfile=Dockerfile', '--target=control-plane-v7', '--skip-unused-stages=true',
      '--context=tar:///workspace/context.tar.gz', '--digest-file=/dev/termination-log', `--destination=${push}`,
      '--snapshot-mode=redo', '--compressed-caching=false', '--single-snapshot',
    ]));
    expect(kaniko?.resources).toMatchObject({ requests: { memory: '640Mi' }, limits: { memory: '640Mi' } });
    expect(kaniko?.command).toEqual(['/busybox/sh', '-ec', expect.stringContaining('/sys/fs/cgroup/memory.peak'), 'kaniko']);
  });

  it('requires a final, in-budget measurement from the build container', () => {
    expect(kanikoMemoryPeak('pushed image\nKANIKO_MEMORY_PEAK_BYTES=400000000\n')).toBe(400000000);
    for (const logs of ['pushed image', 'KANIKO_MEMORY_PEAK_BYTES=0', 'KANIKO_MEMORY_PEAK_BYTES=1073741824',
      'KANIKO_MEMORY_PEAK_BYTES=400000000\npushed image']) {
      expect(() => kanikoMemoryPeak(logs)).toThrow('Kaniko memory peak missing or outside its container limit');
    }
  });

  it('allows publishing to v7 but blocks every A1 registry write and delete by the v7 builder', () => {
    const build = buildManifest('fixture-build', push);
    const [egress] = yaml('../ops/k8s/ztab-zk/registry-access.yaml');
    const [registryNamespace, ingress, storage, registry, service] = yaml('../ops/k8s/ztab-zk/registry.yaml');
    const builder = build.spec.template.metadata.labels;
    const backend = { 'app.kubernetes.io/name': 'ztab-v7-registry' };
    expect(build.spec.template.spec).toMatchObject({ hostNetwork: false, automountServiceAccountToken: false });
    const v7Images = { matchLabels: { 'kubernetes.io/metadata.name': 'ztab-v7-images' } };
    const v7Builders = { matchLabels: { 'kubernetes.io/metadata.name': 'ztab-zk' } };
    expect(registryNamespace).toMatchObject({ kind: 'Namespace', metadata: { name: 'ztab-v7-images' } });
    expect(storage).toMatchObject({ kind: 'PersistentVolumeClaim', metadata: { namespace: 'ztab-v7-images', name: 'ztab-v7-registry-data' } });
    expect(registry).toMatchObject({ kind: 'Deployment', metadata: { namespace: 'ztab-v7-images' }, spec: {
      template: { metadata: { labels: backend }, spec: { volumes: [{ name: 'data', persistentVolumeClaim: { claimName: 'ztab-v7-registry-data' } }, { name: 'tmp' }] } },
    } });
    expect(service).toMatchObject({ kind: 'Service', metadata: { namespace: 'ztab-v7-images' }, spec: {
      selector: backend, ports: [{ port: 5000, nodePort: 30517 }],
    } });
    expect(ingress).toMatchObject({ metadata: { namespace: 'ztab-v7-images' }, spec: {
      podSelector: { matchLabels: backend }, policyTypes: ['Ingress'],
      ingress: [{ from: [{ namespaceSelector: v7Builders, podSelector: { matchLabels: builder } }], ports: [{ protocol: 'TCP', port: 5000 }] }],
    } });
    const policy = z.object({ metadata: z.object({ namespace: z.literal('ztab-zk') }), spec: z.object({
      podSelector: z.object({ matchLabels: z.record(z.string(), z.string()) }), policyTypes: z.tuple([z.literal('Egress')]),
      egress: z.array(z.object({ to: z.array(z.unknown()), ports: z.array(z.object({ port: z.number(), protocol: z.string() })) })),
    }) }).parse(egress);
    expect(policy.spec.podSelector.matchLabels).toEqual(builder);
    expect(policy.spec.egress).toMatchObject([
      { to: [{ namespaceSelector: v7Images, podSelector: { matchLabels: backend } }], ports: [{ protocol: 'TCP', port: 5000 }] },
      { to: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } },
        podSelector: { matchLabels: { 'k8s-app': 'kube-dns' } } }], ports: [{ protocol: 'UDP', port: 53 }, { protocol: 'TCP', port: 53 }] },
      { to: [{ ipBlock: { cidr: '0.0.0.0/0', except: ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16'] } }],
        ports: [{ protocol: 'TCP', port: 443 }] },
    ]);
    expect(policy.spec.egress.filter(({ ports }) => ports.some(({ port }) => [5000, 30510].includes(port))))
      .toEqual([{ to: [{ namespaceSelector: v7Images, podSelector: { matchLabels: backend } }], ports: [{ protocol: 'TCP', port: 5000 }] }]);
    expect(builder).not.toEqual({ 'app.kubernetes.io/name': 'ztab-build' });
  });

  it('boots the unmodified image entrypoint on fresh storage separate from the principal probe', () => {
    const settings = { ZTAB_V7_LISTEN_PORT: '0', ZTAB_V7_ORIGIN: 'https://v7-smoke.invalid' };
    const pod = runtimeManifest('fixture', pull, settings);
    expect(pod).toMatchObject({ kind: 'Pod', metadata: { namespace: 'ztab-zk', name: 'fixture' } });
    expect(pod.spec).not.toHaveProperty('hostNetwork');
    expect(pod.spec.nodeSelector).toEqual({ 'kubernetes.io/hostname': 'test-1' });
    expect(pod.spec.automountServiceAccountToken).toBe(false);
    expect(pod.spec.volumes.map((volume) => volume.name)).toEqual(['data', 'custody', 'tmp']);
    expect(pod.spec.volumes.every((volume) => 'emptyDir' in volume)).toBe(true);
    const [prepare, legacy] = pod.spec.initContainers;
    expect(prepare?.volumeMounts.map((mount) => mount.name)).toEqual(['data', 'custody']);
    expect(legacy?.securityContext).toMatchObject({ runAsUser: 12345, runAsNonRoot: true });
    expect(legacy?.volumeMounts.map((mount) => mount.name)).toEqual(['custody']);
    const [plane] = pod.spec.containers;
    expect(plane).toMatchObject({
      image: pull,
      env: Object.entries(settings).map(([name, value]) => ({ name, value })),
      resources: { requests: { cpu: '250m', memory: '640Mi' }, limits: { cpu: '1', memory: '640Mi' } },
    });
    expect(plane?.volumeMounts.map((mount) => mount.name)).toEqual(['data', 'tmp']);
    expect(plane).not.toHaveProperty('args');
    expect(plane).not.toHaveProperty('command');
    expect(plane?.securityContext).not.toHaveProperty('runAsUser');
  });

  it('uses only an explicit readiness announcement and a matching IPv4 loopback forward', () => {
    expect(announcedPort('v7: listening 45601\n')).toBe(45601);
    expect(announcedPort('v7: startup refused\n')).toBeUndefined();
    expect(announcedPort('v7: listening 0\n')).toBeUndefined();
    expect(() => announcedPort('v7: listening 65536\n')).toThrow();
    expect(forwardedPort('Forwarding from 127.0.0.1:45602 -> 45601\n', 45601)).toBe(45602);
    expect(forwardedPort('Forwarding from 0.0.0.0:45602 -> 45601\n', 45601)).toBeUndefined();
    expect(forwardedPort('Forwarding from 127.0.0.1:45602 -> 45601\n', 45603)).toBeUndefined();
  });
});
