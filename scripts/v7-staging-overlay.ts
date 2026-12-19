import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';

import { parseAllDocuments, stringify } from 'yaml';
import { z } from 'zod';

import { v7Base64url, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';

const namespace = 'zero-trust-ai-bridge';
const originSchema = z.url().refine((value) => {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return url.protocol === 'https:' && url.origin === value && url.hostname.includes('.');
});
const name = 'ztab-control-plane-v7';
const pvcName = 'ztab-v7-staging-data';
const pullRef = 'ztab-v7-staging-pull';
const labels = { 'app.kubernetes.io/name': name };
const metadata = { name, labels };
const port = 47317;
const mountPath = '/var/lib/ztab-v7';
const dataDir = `${mountPath}/data`;
const invalidImage = 'invalid://unrendered';
const invalidHost = 'unrendered.invalid';
const unrendered = 'UNRENDERED';
const sha256 = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex');

const signer = v7Base64url(91).refine((value) => {
  try {
    const bytes = Buffer.from(value, 'base64url');
    const key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
    return key.export({ format: 'jwk' }).crv === 'P-256' && key.export({ type: 'spki', format: 'der' }).equals(bytes);
  } catch {
    return false;
  }
});
const digests = z.object({
  ZTAB_V7_READER_SHA256: v7DigestSchema,
  ZTAB_V7_WRITER_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_AGENT_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_OWNER_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_EXECUTOR_SHA256: v7DigestSchema,
});
const identity = z.strictObject({ ZTAB_V7_TENANT: uuidSchema, ZTAB_V7_SIGNER_SPKI: signer, ...digests.shape });
const inputSchema = z.strictObject({
  origin: originSchema,
  image: z.string().regex(/^ghcr\.io\/coderoadpl\/ztab-control-plane-v7-staging@sha256:[0-9a-f]{64}$/u),
  pullRef: z.literal(pullRef),
  identity: identity.refine((value) => new Set(digests.keyof().options.map((key) => value[key])).size === 5),
  activation: z.strictObject({ S1: z.literal(true), S2a: z.literal(true), S3: z.literal(true) }).optional(),
});
const toolSchema = z.strictObject({
  path: z.string().refine(isAbsolute),
  sha256: z.string().regex(/^[0-9a-f]{64}$/u),
});

const api = 'networking.k8s.io/v1';
const deploymentHeader = { apiVersion: 'apps/v1', kind: 'Deployment' };
const kustomizationHeader = { apiVersion: 'kustomize.config.k8s.io/v1beta1', kind: 'Kustomization' };
const baseDir = 'bases/control-plane-v7';
const overlayDir = 'overlays/staging-1/v7';
const baseKustomization = { ...kustomizationHeader, resources: ['deployment.yaml', 'service.yaml'] };
const overlayKustomization = (active: boolean) => ({
  ...kustomizationHeader,
  namespace,
  resources: [`../../../${baseDir}`, 'pvc.yaml', 'network-policy.yaml', ...(active ? ['ingress.yaml'] : [])],
  patches: [{ path: 'staging-patch.yaml' }],
});
const podSecurity = { runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, seccompProfile: { type: 'RuntimeDefault' } };
const containerSecurity = { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } };
const healthProbe = (healthHost: string) => ({ httpGet: { path: '/v7/health', port: 'http', httpHeaders: [{ name: 'Host', value: healthHost }] } });
const plane = (image: string, healthHost: string) => ({
  name: 'plane', image, imagePullPolicy: 'Always', ports: [{ name: 'http', containerPort: port, protocol: 'TCP' }],
  startupProbe: { ...healthProbe(healthHost), periodSeconds: 5, timeoutSeconds: 3, failureThreshold: 36 },
  readinessProbe: healthProbe(healthHost),
  livenessProbe: { ...healthProbe(healthHost), periodSeconds: 20, timeoutSeconds: 5, failureThreshold: 3 },
  resources: { requests: { cpu: '250m', memory: '384Mi' }, limits: { cpu: '500m', memory: '640Mi' } },
  securityContext: containerSecurity,
});
const pod = { automountServiceAccountToken: false, enableServiceLinks: false, securityContext: podSecurity };
const deployment = (spec: object) => ({
  ...deploymentHeader, metadata,
  spec: { replicas: 1, strategy: { type: 'Recreate' }, selector: { matchLabels: labels }, template: { metadata: { labels }, spec } },
});
const service = {
  apiVersion: 'v1', kind: 'Service', metadata,
  spec: { type: 'ClusterIP', selector: labels, ports: [{ name: 'http', port, targetPort: 'http', protocol: 'TCP' }] },
};
const pvc = {
  apiVersion: 'v1', kind: 'PersistentVolumeClaim', metadata: { name: pvcName },
  spec: { storageClassName: 'local-path', accessModes: ['ReadWriteOnce'], resources: { requests: { storage: '1Gi' } } },
};
const policy = {
  apiVersion: api, kind: 'NetworkPolicy', metadata: { name: 'ztab-v7-staging-traefik-only' },
  spec: {
    podSelector: { matchLabels: labels }, policyTypes: ['Ingress', 'Egress'], egress: [],
    ingress: [{ from: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'kube-system' } },
      podSelector: { matchLabels: { 'app.kubernetes.io/name': 'traefik' } } }], ports: [{ protocol: 'TCP', port }] }],
  },
};
const ingress = (routeHost: string) => ({
  apiVersion: api, kind: 'Ingress', metadata: { name, annotations: {
    'cert-manager.io/cluster-issuer': 'letsencrypt',
    'traefik.ingress.kubernetes.io/router.entrypoints': 'websecure',
    'traefik.ingress.kubernetes.io/router.tls': 'true',
    'traefik.ingress.kubernetes.io/router.tls.options': 'zero-trust-ai-bridge-ztab-v7-staging-tls13@kubernetescrd',
  } },
  spec: {
    ingressClassName: 'traefik', tls: [{ hosts: [routeHost], secretName: 'ztab-v7-staging-tls' }],
    rules: [{ host: routeHost, http: { paths: [{ path: '/v7', pathType: 'Prefix', backend: { service: { name, port: { name: 'http' } } } }] } }],
  },
});
const prepareData = `const fs = require('node:fs');
const path = '${dataDir}';
let created = false;
try {
  fs.mkdirSync(path, { mode: 0o700 });
  created = true;
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
}
const fd = fs.openSync(path, fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
try {
  const dir = fs.fstatSync(fd);
  if (dir.uid !== 1000) throw new Error('Unexpected v7 data owner');
  if (created) fs.fchmodSync(fd, 0o700);
  if ((fs.fstatSync(fd).mode & 0o7777) !== 0o700) throw new Error('Unexpected v7 data mode');
} finally {
  fs.closeSync(fd);
}`;
const dataMount = { name: 'data', mountPath };
const staging = (image: string, stagedOrigin: string, authority: Record<string, string>) => ({
  imagePullSecrets: [{ name: pullRef }],
  securityContext: { fsGroup: 1000, fsGroupChangePolicy: 'OnRootMismatch' },
  initContainers: [{
    name: 'prepare-data', image, imagePullPolicy: 'Always', command: ['node', '-e', prepareData], securityContext: containerSecurity,
    resources: { requests: { cpu: '25m', memory: '32Mi' }, limits: { cpu: '100m', memory: '64Mi' } }, volumeMounts: [dataMount],
  }],
  containers: [{
    name: 'plane',
    env: Object.entries({ ZTAB_V7_ORIGIN: stagedOrigin, ZTAB_V7_DATA: dataDir, ZTAB_V7_LISTEN_HOST: '0.0.0.0',
      ZTAB_V7_LISTEN_PORT: String(port), ...authority }).map(([name, value]) => ({ name, value })),
    volumeMounts: [dataMount, { name: 'tmp', mountPath: '/tmp' }],
  }],
  volumes: [{ name: 'data', persistentVolumeClaim: { claimName: pvcName } }, { name: 'tmp', emptyDir: { sizeLimit: '32Mi' } }],
});
const patch = (spec: object) => ({ ...deploymentHeader, metadata: { name }, spec: { template: { spec } } });
const tree = (base: object, overlay: object, overlayPatch: object) => ({
  [`${baseDir}/kustomization.yaml`]: baseKustomization,
  [`${baseDir}/deployment.yaml`]: base,
  [`${baseDir}/service.yaml`]: service,
  [`${overlayDir}/kustomization.yaml`]: overlay,
  [`${overlayDir}/pvc.yaml`]: pvc,
  [`${overlayDir}/network-policy.yaml`]: policy,
  [`${overlayDir}/staging-patch.yaml`]: overlayPatch,
});
const authorityTemplate = Object.fromEntries(Object.keys(identity.shape).map((key) => [key, unrendered]));
const base = (image: string, healthHost: string) => deployment({ ...pod, containers: [plane(image, healthHost)] });
const templates = {
  ...tree(base(invalidImage, invalidHost), overlayKustomization(false), patch(staging(invalidImage, invalidHost, authorityTemplate))),
  [`${overlayDir}/ingress.yaml`]: ingress(unrendered),
};
const parseYaml = (source: string) => parseAllDocuments(source).map((doc): unknown => {
  if ([...doc.errors, ...doc.warnings].length !== 0) throw new Error('Malformed staging YAML');
  const value: unknown = doc.toJS({ maxAliasCount: 0 });
  return value;
});
const inNamespace = <T extends { metadata: { name: string } }>(resource: T) => ({
  ...resource, metadata: { ...resource.metadata, namespace },
});
const prepare = (input: unknown, expectedOrigin: string) => {
  const pin = originSchema.safeParse(expectedOrigin);
  const parsed = inputSchema.safeParse(input);
  if (!pin.success || !parsed.success || parsed.data.origin !== pin.data) throw new Error('Invalid v7 staging inputs');
  const configuration = parsed.data;
  const host = new URL(pin.data).hostname;
  for (const [file, expected] of Object.entries(templates)) {
    try {
      const source = readFileSync(new URL(`../ops/k8s/${file}`, import.meta.url), 'utf8');
      if (isDeepStrictEqual(parseYaml(source), [expected])) continue;
    } catch {
      throw new Error(`Unreadable staging template: ${file}`);
    }
    throw new Error(`Unreviewed staging template: ${file}`);
  }
  const active = configuration.activation !== undefined;
  const stagedPod = staging(configuration.image, configuration.origin, configuration.identity);
  const resources = [deployment({ ...pod, ...stagedPod, securityContext: { ...podSecurity, ...stagedPod.securityContext },
    containers: stagedPod.containers.map((container) => ({ ...plane(configuration.image, host), ...container })),
  }), service, pvc, policy, ...(active ? [ingress(host)] : [])].map(inNamespace);
  return { configuration, resources, stagedPod, active, host };
};
const yamlString = (value: unknown) => stringify(value, { aliasDuplicateObjects: false, sortMapEntries: true, lineWidth: 0 });
const report = ({ configuration, resources }: ReturnType<typeof prepare>) => {
  const yaml = resources.map(yamlString).join('---\n');
  return {
    yaml, inputSha256: sha256(yamlString(configuration)), renderSha256: sha256(yaml),
    inventory: resources.map(({ apiVersion, kind, metadata: { name, namespace } }) => ({ apiVersion, kind, name, namespace })),
  };
};
const renderedResource = z.looseObject({ kind: z.string(), metadata: z.looseObject({ name: z.string(), namespace: z.string() }) });
const verify = (prepared: ReturnType<typeof prepare>, yaml: string) => {
  const expected = new Map<string, unknown>(prepared.resources.map((resource) => [resource.kind, resource]));
  try {
    for (const doc of parseYaml(yaml)) {
      const { kind } = renderedResource.parse(doc);
      if (!isDeepStrictEqual(doc, expected.get(kind))) throw new Error('Unexpected resource');
      expected.delete(kind);
    }
  } catch {
    throw new Error('Rendered v7 staging resources violate policy');
  }
  if (expected.size !== 0) throw new Error('Rendered v7 staging resources are incomplete');
  return report(prepared);
};

export const planV7StagingOverlay = (input: unknown, expectedOrigin: string) => report(prepare(input, expectedOrigin));
export const verifyV7StagingOverlay = (input: unknown, yaml: string, expectedOrigin: string) => verify(prepare(input, expectedOrigin), yaml);

export const renderV7StagingOverlay = (input: unknown, pin: unknown, expectedOrigin: string) => {
  const prepared = prepare(input, expectedOrigin);
  const { host } = prepared;
  const tool = toolSchema.safeParse(pin);
  if (!tool.success) throw new Error('Invalid standalone Kustomize pin');
  const { path, sha256: digest } = tool.data;
  let actualDigest: string;
  try {
    actualDigest = sha256(readFileSync(path));
  } catch {
    throw new Error('Pinned standalone Kustomize is unreadable');
  }
  if (actualDigest !== digest) throw new Error('Standalone Kustomize checksum mismatch');
  const files = {
    ...tree(base(prepared.configuration.image, host), overlayKustomization(prepared.active), patch(prepared.stagedPod)),
    ...(prepared.active ? { [`${overlayDir}/ingress.yaml`]: ingress(host) } : {}),
  };
  const directory = mkdtempSync(join(tmpdir(), 'ztab-v7-staging-'));
  try {
    for (const [file, document] of Object.entries(files)) {
      const destination = join(directory, file);
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, yamlString(document), { flag: 'wx', mode: 0o600 });
    }
    let rendered: string;
    try {
      rendered = execFileSync(path, ['build', join(directory, overlayDir), '--load-restrictor=LoadRestrictionsRootOnly'], {
        cwd: directory, env: {}, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15_000, maxBuffer: 1024 * 1024,
      });
    } catch {
      throw new Error('Offline Kustomize build failed');
    }
    return verify(prepared, rendered);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
};
