import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

import { z } from 'zod';

import { imageInventoryCheck, principalCheck, principalSetup } from './smoke-v7-checks.ts';
import { builtImageReference, completedKanikoDigest, createdBuildUid } from './kaniko-image.ts';
import { assertV7CredentialAbsent } from './v7-smoke-custody.ts';
import { repoRoot } from './v7-fixture.ts';
import { createV7BuildJob, createV7Workload, test1Command as clusterCommand, test1Kubectl as kubectl, trialNamespace as namespace, trialNode, v7PlaneMemory, v7Registry, v7RegistryRepository, withV7TrialSlot } from './v7-test-cluster.ts';

const workspaceImage = 'public.ecr.aws/docker/library/busybox:1.37.0-glibc@sha256:42a9ff19af33811ee466b24c66384461d37c32dcc28d1d27d49b8aca816bd5ee';
const builderImage = 'gcr.io/kaniko-project/executor:v1.23.2-debug@sha256:c3109d5926a997b100c4343944e06c6b30a6804b2f9abe0994d3de6ef92b028e';
const builderMemoryMiB = 640;
const observeBuild = `/kaniko/executor "$@"
IFS= read -r peak < /sys/fs/cgroup/memory.peak
printf 'KANIKO_MEMORY_PEAK_BYTES=%s\\n' "$peak"`;
const receiver = 'receive-context';
const builder = 'kaniko';
const plane = 'plane';
const legacy = 'legacy-principal';
const podDefaults = { restartPolicy: 'Never', automountServiceAccountToken: false, enableServiceLinks: false };
const lockedContainer = { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } };
const runUntil = async <T>(timeout: number, message: string, test: () => T | undefined): Promise<T> => {
  const until = Date.now() + timeout;
  do {
    const result = test();
    if (result !== undefined) return result;
    await delay(500);
  } while (Date.now() < until);
  throw new Error(message);
};

const git = (args: string[]) => execFileSync('git', args, { cwd: repoRoot, timeout: 30_000, maxBuffer: 32 * 1024 * 1024 });

export const v7BuildDestination = (tag: string) => `${v7Registry}/ztab-zk/control-plane-v7:${tag}`;

export const buildManifest = (name: string, image: string) => ({
  apiVersion: 'batch/v1', kind: 'Job', metadata: { name, namespace },
  spec: {
    backoffLimit: 0, activeDeadlineSeconds: 480, ttlSecondsAfterFinished: 300,
    template: {
      metadata: { labels: { 'app.kubernetes.io/name': 'ztab-v7-build' } },
      spec: {
        ...podDefaults, hostNetwork: false,
        nodeSelector: { 'kubernetes.io/hostname': trialNode },
        initContainers: [{
          name: receiver, image: workspaceImage, command: ['sh', '-c', 'until [ -f /workspace/context.ready ]; do sleep 1; done'],
          resources: { requests: { cpu: '10m', memory: '16Mi' }, limits: { cpu: '100m', memory: '64Mi' } },
          securityContext: { ...lockedContainer, runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000 },
          volumeMounts: [{ name: 'workspace', mountPath: '/workspace' }],
        }],
        containers: [{
          name: builder, image: builderImage,
          command: ['/busybox/sh', '-ec', observeBuild, builder],
          args: ['--context=tar:///workspace/context.tar.gz', '--dockerfile=Dockerfile', '--target=control-plane-v7', '--skip-unused-stages=true',
            `--destination=${image}`, '--digest-file=/dev/termination-log', '--insecure', '--image-download-retry=6', '--push-retry=3',
            '--snapshot-mode=redo', '--compressed-caching=false', '--single-snapshot', '--cleanup'],
          resources: { requests: { cpu: '500m', memory: `${builderMemoryMiB}Mi` }, limits: { cpu: '2', memory: `${builderMemoryMiB}Mi` } },
          volumeMounts: [{ name: 'workspace', mountPath: '/workspace', readOnly: true }],
        }],
        volumes: [{ name: 'workspace', emptyDir: { sizeLimit: '1Gi' } }],
      },
    },
  },
});

const data = { name: 'data', mountPath: '/var/lib/ztab-v7' };
const custody = { name: 'custody', mountPath: '/custody' };
const temp = { name: 'tmp', mountPath: '/tmp' };

export const runtimeManifest = (name: string, image: string, settings: Record<string, string>) => ({
  apiVersion: 'v1', kind: 'Pod', metadata: { name, namespace },
  spec: {
    ...podDefaults, activeDeadlineSeconds: 180, terminationGracePeriodSeconds: 10,
    nodeSelector: { 'kubernetes.io/hostname': trialNode },
    securityContext: { appArmorProfile: { type: 'Unconfined' } },
    volumes: [{ name: data.name, emptyDir: { sizeLimit: '128Mi' } },
      { name: custody.name, emptyDir: { sizeLimit: '4Mi' } }, { name: temp.name, emptyDir: { sizeLimit: '32Mi' } }],
    initContainers: [
      {
        name: 'prepare-volumes', image, command: ['node', '-e', principalSetup],
        resources: { requests: { memory: '64Mi' }, limits: { memory: '64Mi' } },
        securityContext: { ...lockedContainer, runAsUser: 0, runAsGroup: 0, capabilities: { drop: ['ALL'], add: ['CHOWN'] } },
        volumeMounts: [{ ...data, mountPath: '/volume' }, custody],
      },
      {
        name: legacy, image, command: ['node', '-e', principalCheck],
        resources: { requests: { memory: '64Mi' }, limits: { memory: '64Mi' } },
        securityContext: { ...lockedContainer, runAsNonRoot: true, runAsUser: 12345, runAsGroup: 12345 },
        volumeMounts: [custody],
      },
    ],
    containers: [{
      name: plane, image, securityContext: lockedContainer,
      resources: { requests: { cpu: '250m', memory: v7PlaneMemory }, limits: { cpu: '1', memory: v7PlaneMemory } },
      env: Object.entries(settings).map(([key, value]) => ({ name: key, value })), volumeMounts: [data, temp],
    }],
  },
});

const buildPods = z.object({ items: z.array(z.object({
  metadata: z.object({ name: z.string() }),
  status: z.object({ initContainerStatuses: z.array(z.object({ name: z.string(), state: z.object({ running: z.object({}).optional() }) })).optional() }).optional(),
})) });
const jobStatus = z.object({ status: z.object({ succeeded: z.number().optional(), failed: z.number().optional() }).optional() });
const runtimeStatus = z.object({ status: z.object({ phase: z.string(),
  containerStatuses: z.array(z.object({ name: z.string(), imageID: z.string() })).optional(),
}) });
const portNumber = z.int().min(1).max(65535);
export const kanikoMemoryPeak = (logs: string) => {
  const match = /^KANIKO_MEMORY_PEAK_BYTES=([1-9][0-9]*)$/u.exec(logs.trimEnd().split('\n').at(-1) ?? '');
  const peak = z.int().positive().max(builderMemoryMiB * 1024 * 1024).safeParse(Number(match?.[1]));
  if (!peak.success) throw new Error('test-1 Kaniko memory peak missing or outside its container limit');
  return peak.data;
};
export const announcedPort = (logs: string) => {
  const value = /^v7: listening ([1-9][0-9]*)$/mu.exec(logs)?.[1];
  return value === undefined ? undefined : portNumber.parse(Number(value));
};
export const forwardedPort = (logs: string, target: number) => {
  const match = /^Forwarding from 127\.0\.0\.1:([1-9][0-9]*) -> ([1-9][0-9]*)$/mu.exec(logs);
  return match && Number(match[2]) === target ? portNumber.parse(Number(match[1])) : undefined;
};

const remove = (kind: 'job' | 'pod', name: string) => kubectl(['delete', kind, name, '--ignore-not-found', '--cascade=foreground', '--wait=true', '--timeout=25s']);
const logs = (name: string, container: string) => kubectl(['logs', name, '--container', container]);

const buildInCluster = async (name: string, image: string, source: string) => {
  const archive = git(['archive', '--format=tar.gz', source]);
  const uid = createdBuildUid(createV7BuildJob(buildManifest(name, image)), name);
  try {
    const pod = await runUntil(120_000, 'test-1 build receiver never started', () => {
      const output = kubectl(['get', 'pods', '--selector', `batch.kubernetes.io/controller-uid=${uid}`, '--output', 'json']);
      return buildPods.parse(JSON.parse(output)).items.find(({ status }) => status?.initContainerStatuses?.some(
        ({ name: container, state }) => container === receiver && state.running !== undefined))?.metadata.name;
    });
    kubectl(['exec', pod, '--container', receiver, '--', 'sh', '-ec',
      `wget -q -T 5 -O /dev/null http://${v7Registry}/v2/
       nslookup registry.ztab.svc.cluster.local >/dev/null
       if wget -q -T 3 -O /dev/null http://registry.ztab.svc.cluster.local:5000/v2/; then exit 1; fi`]);
    kubectl(['exec', '--stdin', pod, '--container', receiver, '--', 'sh', '-c',
      'cat > /workspace/context.tar.gz && touch /workspace/context.ready'], archive);
    await runUntil(360_000, 'test-1 Kaniko build timed out', () => {
      const { status } = jobStatus.parse(JSON.parse(kubectl(['get', 'job', name, '--output', 'json'])));
      if ((status?.failed ?? 0) > 0) {
        const detail = logs(`job/${name}`, builder).trimEnd().split('\n').at(-1)?.slice(0, 800);
        throw new Error(`test-1 Kaniko build failed${detail ? `: ${detail}` : ''}`);
      }
      if ((status?.succeeded ?? 0) > 0) return true;
    });
    const digest = completedKanikoDigest(kubectl(['get', 'pod', pod, '--output', 'json']), name, uid, pod);
    const peak = kanikoMemoryPeak(logs(pod, builder));
    process.stdout.write(`KANIKO_MEMORY_LIMIT_MIB=${builderMemoryMiB}\nKANIKO_MEMORY_PEAK_BYTES=${peak}\n`);
    return digest;
  } finally {
    remove('job', name);
  }
};

const withForward = async (name: string, target: number, check: (port: number) => Promise<void>) => {
  const command = clusterCommand(['port-forward', '--address', '127.0.0.1', `pod/${name}`, `:${target}`]);
  const forward = spawn(command.binary, command.args, {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const isStopped = () => forward.pid === undefined || forward.exitCode !== null || forward.signalCode !== null;
  const stopped = new Promise<void>((resolve) => {
    const finish = () => { resolve(); };
    forward.once('error', finish);
    forward.once('close', finish);
  });
  let output = '';
  forward.stdout.setEncoding('utf8').on('data', (part: string) => { output = (output + part).slice(-4096); });
  forward.stderr.resume();
  try {
    const port = await runUntil(15_000, 'test-1 loopback forwarding did not become ready', () => {
      if (isStopped()) throw new Error('test-1 loopback forwarding stopped');
      return forwardedPort(output, target);
    });
    await check(port);
  } finally {
    if (!isStopped()) forward.kill();
    await stopped;
  }
};

export const buildV7TestImage = async (name: string) => {
  if (git(['status', '--porcelain', '--untracked-files=no']).length !== 0) throw new Error('test-1 v7 build requires committed build inputs');
  const source = git(['rev-parse', 'HEAD']).toString('utf8').trim();
  kubectl(['get', 'resourcequota', 'project-quota']);
  const digest = await buildInCluster(`${name}-build`, v7BuildDestination(`${source.slice(0, 12)}-${name}`), source);
  return { source, image: builtImageReference(v7RegistryRepository, digest) };
};

export const smokeInTestCluster = async (name: string, settings: Record<string, string>, sentinels: readonly string[], check: (port: number) => Promise<void>) => {
  await withV7TrialSlot(async () => {
    const { source, image } = await buildV7TestImage(name);
    try {
      createV7Workload(runtimeManifest(name, image, settings), v7PlaneMemory);
      const { port, imageID } = await runUntil(75_000, 'test-1 v7 runtime did not announce readiness', () => {
        const { status } = runtimeStatus.parse(JSON.parse(kubectl(['get', 'pod', name, '--output', 'json'])));
        if (status.phase === 'Failed') throw new Error('test-1 v7 runtime failed before readiness');
        if (status.phase !== 'Running') return;
        const value = announcedPort(logs(name, plane));
        const id = status.containerStatuses?.find((container) => container.name === plane)?.imageID;
        if (value !== undefined && id) return { port: value, imageID: id };
      });
      const inventory = kubectl(['exec', name, '--container', plane, '--', 'node', '-e', imageInventoryCheck]);
      assert.match(inventory, /^image-inventory=PASS$/mu);
      assert.match(logs(name, legacy), /^a1-principal=PASS$/mu);
      await withForward(name, port, check);
      const relayOutput = logs(name, plane);
      for (const sentinel of sentinels) assertV7CredentialAbsent(relayOutput, sentinel);
      const peak = kubectl(['exec', name, '--container', plane, '--', 'node', '-e',
        'process.stdout.write(require("node:fs").readFileSync("/sys/fs/cgroup/memory.peak"))']).trim();
      const peakBytes = z.int().positive().max(640 * 1024 * 1024).parse(Number(peak));
      process.stdout.write(`SMOKE_V7_SOURCE=${source}\nSMOKE_V7_IMAGE=${image}\nSMOKE_V7_IMAGE_ID=${imageID}\nSMOKE_V7_MEMORY_LIMIT=${v7PlaneMemory}\nSMOKE_V7_MEMORY_PEAK_BYTES=${peakBytes}\n`);
    } finally {
      remove('pod', name);
    }
  });
};
