import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';

import { parse } from 'yaml';

import { z } from 'zod';

export const trialNamespace = 'ztab-zk';
export const trialNode = 'test-1';
export const v7Registry = 'ztab-v7-registry.ztab-v7-images.svc.cluster.local:5000';
export const v7RegistryRepository = 'localhost:30517/ztab-zk/control-plane-v7';
export const v7PlaneMemory = '640Mi';
const reserveMiB = 512n;
const mib = 1024n ** 2n;
const slot = 'ztab-v7-workload-slot';
const kubeconfig = join(homedir(), '.config/kube-agent/test-1.yaml');

export const test1Command = (args: string[]) => ({ binary: 'kubectl', args: ['--kubeconfig', kubeconfig, '--namespace', trialNamespace, ...args] });

export const test1Kubectl = (args: string[], input?: string | Buffer) => {
  const command = test1Command(args);
  return execFileSync(command.binary, command.args, {
    input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 30_000, maxBuffer: 8 * 1024 * 1024,
  });
};

type Kubectl = typeof test1Kubectl;
const quantity = z.string().regex(/^[1-9][0-9]{0,15}(?:Ki|Mi|Gi)?$/u);
const scales = new Map([['', 1n], ['Ki', 1024n], ['Mi', mib], ['Gi', 1024n ** 3n]]);
const bytes = (value: string) => {
  const [whole = '', suffix = ''] = quantity.parse(value).split(/(?=[A-Z])/u);
  return BigInt(whole) * (scales.get(suffix) ?? 1n);
};
const allocatable = z.object({ metadata: z.object({ name: z.literal(trialNode) }), status: z.object({ allocatable: z.object({ memory: quantity }) }) });
const topRow = z.tuple([z.literal(trialNode), z.string().regex(/^[0-9]+m?$/u), z.string().regex(/^[0-9]+%$/u), quantity, z.string().regex(/^[0-9]+%$/u)]);
const workloads = z.object({ items: z.tuple([]) });

const readTop = (kubectl: Kubectl) => topRow.parse(kubectl(['top', 'node', trialNode, '--no-headers']).trim().split(/[^\S\n]+/u));

const requireV7Memory = (limit: string, kubectl: Kubectl = test1Kubectl) => {
  let available: bigint;
  try {
    const node = allocatable.parse(JSON.parse(kubectl(['get', 'node', trialNode, '--output', 'json'])));
    available = bytes(node.status.allocatable.memory) - bytes(readTop(kubectl)[3]);
  } catch {
    throw new Error('test-1 memory preflight refused: node allocatable or kubectl top unavailable or invalid');
  }
  const needed = bytes(limit) + reserveMiB * mib;
  if (available < needed) {
    const availableMiB = (available > 0n ? available : 0n) / mib;
    throw new Error(`test-1 memory preflight refused: ${availableMiB} MiB available; need ${(needed + mib - 1n) / mib} MiB (${limit} pod limit + ${reserveMiB} MiB reserve)`);
  }
};

export const createV7Workload = (manifest: object, limit: string, kubectl: Kubectl = test1Kubectl) => {
  requireV7Memory(limit, kubectl);
  return kubectl(['create', '-f', '-'], JSON.stringify(manifest));
};

export const withV7TrialSlot = async <T>(run: () => T | Promise<T>): Promise<T> => {
  try {
    test1Kubectl(['create', 'configmap', slot]);
  } catch {
    throw new Error('test-1 v7 workload slot unavailable; check the ztab-zk lock and existing workloads');
  }
  try {
    if (!workloads.safeParse(JSON.parse(test1Kubectl(['get', 'pods,jobs,deployments', '--output', 'json']))).success) {
      throw new Error('test-1 v7 workload refused: ztab-zk already contains a pod, job or deployment');
    }
    return await run();
  } finally {
    try {
      const top = readTop(test1Kubectl);
      process.stdout.write(`TEST_1_NODE_AFTER=${top.join(' ')}\n`);
    } catch {
      process.stderr.write('test-1 post-run node metrics unavailable\n');
    } finally {
      test1Kubectl(['delete', 'configmap', slot, '--wait=true', '--timeout=25s']);
    }
  }
};

const podContainer = z.looseObject({ resources: z.looseObject({ limits: z.looseObject({ memory: quantity }) }), restartPolicy: z.never().optional() });
const sequentialPod = z.looseObject({
  nodeName: z.never().optional(), nodeSelector: z.looseObject({ 'kubernetes.io/hostname': z.literal(trialNode) }),
  resources: z.never().optional(), ephemeralContainers: z.never().optional(),
  runtimeClassName: z.never().optional(), overhead: z.never().optional(),
  containers: z.tuple([podContainer]), initContainers: z.array(podContainer).default([]),
});
const podTemplate = z.looseObject({ spec: sequentialPod });
const workNamespace = z.looseObject({ namespace: z.literal(trialNamespace) });
const deployment = z.looseObject({
  apiVersion: z.literal('apps/v1'), kind: z.literal('Deployment'), metadata: workNamespace,
  spec: z.looseObject({ replicas: z.literal(1), strategy: z.strictObject({ type: z.literal('Recreate') }), template: podTemplate }),
});
const buildJob = z.looseObject({
  apiVersion: z.literal('batch/v1'), kind: z.literal('Job'), metadata: workNamespace,
  spec: z.looseObject({
    parallelism: z.literal(1).optional(), completions: z.literal(1).optional(),
    template: z.looseObject({ spec: sequentialPod.extend({ restartPolicy: z.literal('Never'), hostNetwork: z.literal(false).optional() }) }),
  }),
});

const sequentialLimit = ({ containers, initContainers }: z.infer<typeof sequentialPod>) =>
  initContainers.reduce((largest, { resources }) => {
    const limit = resources.limits.memory;
    return bytes(limit) > bytes(largest) ? limit : largest;
  }, containers[0].resources.limits.memory);

const policyName = 'v7-builder-egress';
const builderNetworkPolicy = z.object({
  metadata: z.object({ namespace: z.literal(trialNamespace), name: z.literal(policyName) }), spec: z.record(z.string(), z.unknown()),
});
const requireBuilderEgress = (kubectl: Kubectl) => {
  const expected = builderNetworkPolicy.parse(parse(readFileSync(new URL('../ops/k8s/ztab-zk/registry-access.yaml', import.meta.url), 'utf8')));
  try {
    const live = builderNetworkPolicy.parse(JSON.parse(kubectl(['get', 'networkpolicy', policyName, '--output', 'json'])));
    if (isDeepStrictEqual(live.spec, expected.spec)) return;
  } catch {
    throw new Error('test-1 build refused: install the isolated v7 builder egress policy in ztab-zk');
  }
  throw new Error('test-1 build refused: v7 builder egress policy differs from the checked-in manifest');
};

export const createV7BuildJob = (manifest: unknown, kubectl: Kubectl = test1Kubectl) => {
  const parsed = buildJob.safeParse(manifest);
  if (!parsed.success) throw new Error('test-1 build needs one bounded Kaniko pod with bounded sequential init containers in ztab-zk on test-1');
  requireV7Memory(sequentialLimit(parsed.data.spec.template.spec), kubectl);
  requireBuilderEgress(kubectl);
  return kubectl(['create', '-f', '-', '--output', 'json'], JSON.stringify(parsed.data));
};

const trialShape = (manifest: unknown) => {
  const parsed = deployment.safeParse(manifest);
  if (!parsed.success) throw new Error('test-1 trial needs one Recreate replica, one app container, and bounded non-restarting init containers in ztab-zk on test-1');
  const spec = parsed.data.spec.template.spec;
  const limit = sequentialLimit(spec);
  if (bytes(limit) > bytes(v7PlaneMemory)) throw new Error(`test-1 trial pod may not exceed ${v7PlaneMemory}`);
  return { manifest: parsed.data, spec, limit };
};

export const createV7TrialObjects = (input: unknown, kubectl: Kubectl = test1Kubectl) => {
  const list = z.strictObject({ apiVersion: z.literal('v1'), kind: z.literal('List'), items: z.array(z.looseObject({
    apiVersion: z.string(), kind: z.enum(['ConfigMap', 'PersistentVolumeClaim', 'Deployment', 'Service', 'NetworkPolicy', 'Ingress']), metadata: workNamespace.extend({ name: z.string() }),
  })).length(6) }).parse(input);
  const order = ['PersistentVolumeClaim', 'ConfigMap', 'NetworkPolicy', 'Service', 'Deployment', 'Ingress'] as const;
  const pick = (kind: typeof order[number]) => {
    const matching = list.items.filter((item) => item.kind === kind);
    if (matching.length !== 1 || !matching[0]) throw new Error(`test-1 trial needs exactly one ${kind}`);
    return matching[0];
  };
  const objects = order.map(pick);
  const { spec, limit } = trialShape(pick('Deployment'));
  const pvc = pick('PersistentVolumeClaim').metadata.name;
  const config = pick('ConfigMap').metadata.name;
  const installation = /^v7-trial-data-([0-9a-f-]{36})$/u.exec(pvc)?.[1];
  const volumes = z.tuple([
    z.strictObject({ name: z.literal('data'), persistentVolumeClaim: z.strictObject({ claimName: z.literal(pvc) }) }),
    z.strictObject({ name: z.literal('tmp'), emptyDir: z.strictObject({ sizeLimit: quantity }) }),
  ]);
  const source = z.object({ envFrom: z.tuple([z.strictObject({ configMapRef: z.strictObject({ name: z.literal(config) }) })]) });
  if (!installation || config !== `v7-trial-settings-${installation}` ||
    !volumes.safeParse(spec.volumes).success || !source.safeParse(spec.containers[0]).success) {
    throw new Error('test-1 trial requires an installation-specific PVC and public ConfigMap');
  }
  requireV7Memory(limit, kubectl);
  return objects.map((item) => kubectl(['create', '-f', '-'], JSON.stringify(item))).join('');
};

export const createV7TrialDeployment = (input: unknown, image: string, kubectl: Kubectl = test1Kubectl) => {
  const { manifest, spec, limit } = trialShape(input);
  if (!image.startsWith(`${v7RegistryRepository}@`) || !/^sha256:[0-9a-f]{64}$/u.test(image.slice(v7RegistryRepository.length + 1))) {
    throw new Error('test-1 trial needs the digest of the isolated v7 build');
  }
  spec.containers = [{ ...spec.containers[0], image }];
  return createV7Workload(manifest, limit, kubectl);
};
