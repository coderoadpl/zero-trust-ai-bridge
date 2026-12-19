import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { parseAllDocuments, stringify } from 'yaml';
import { z } from 'zod';

import { parsePolicy, publicFindings, scanLines } from '../oss-hygiene.js';

import { Prod1Failure } from './envelope.js';

export const overlayPath = 'ops/k8s/overlays/prod-1/server';
const imageName = 'ztab-server';
const sourceCommitAnnotation = 'zero-trust-ai-bridge/source-commit';
export const zeroDigest = `sha256:${'0'.repeat(64)}`;
export const zeroCommit = '0'.repeat(40);
export const secretContractFile = 'secret-contract.yaml.template';

const digestPattern = /^sha256:[0-9a-f]{64}$/u;
const commitPattern = /^[0-9a-f]{40}$/u;
const imageRepositoryPattern = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\.[a-z0-9-]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+$/u;
const secretLikeKey = /KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL/u;
const configMapName = 'ztab-server-config';
const serverEnvSecret = 'ztab-server-env';
const providerAdapterKeys = ['ZTAB_GMAIL_ADAPTER', 'ZTAB_DRIVE_ADAPTER', 'ZTAB_HTTP_ADAPTER'] as const;
const providerCustodyKey = /^(?:GOOGLE_|ZTAB_FAKE_)|_ADAPTER$|^ZTAB_BROKER_URL$/u;
const brokerOriginPattern = /^http:\/\/ztab-broker\.ztab-broker\.svc\.cluster\.local:[0-9]{1,5}$/u;
const appLabel = 'app.kubernetes.io/name';
const namespaceLabel = 'kubernetes.io/metadata.name';
const filteringDns = 'ztab-egress/ztab-filtering-dns';
const allowedEgressPeers: Readonly<Record<string, readonly string[]>> = {
  'ztab-server': [filteringDns, 'ztab-broker/ztab-broker'],
  'ztab-off-node-backup': [filteringDns, 'ztab-egress/ztab-egress-proxy'],
};
const allowedSecretReaders: Readonly<Record<string, readonly string[]>> = {
  'ztab-server': [serverEnvSecret],
  'ztab-off-node-backup': ['ztab-off-node-backup'],
};

export interface OverlayFile {
  name: string;
  text: string;
}

export interface PolicyViolation {
  rule: string;
  detail: string;
}

interface PolicyOptions {
  requirePromoted: boolean;
  hygienePolicy: unknown;
  privateTerms?: string;
}

export interface RenderedOverlay {
  digest: string;
  imageReference: string;
  sourceCommit: string;
  documents: Record<string, unknown>[];
  text: string;
}

const kustomizationSchema = z.strictObject({
  apiVersion: z.literal('kustomize.config.k8s.io/v1beta1'),
  kind: z.literal('Kustomization'),
  namespace: z.string().min(1),
  commonAnnotations: z.record(z.string(), z.string()),
  resources: z.array(z.string().regex(/^[a-z0-9-]+\.yaml$/u)).min(1),
  images: z
    .array(z.strictObject({ name: z.string(), newName: z.string(), digest: z.string() }))
    .length(1),
});

type Kustomization = z.output<typeof kustomizationSchema>;

const resourceSchema = z.looseObject({
  apiVersion: z.string(),
  kind: z.string(),
  metadata: z.looseObject({
    name: z.string(),
    namespace: z.string().optional(),
    labels: z.record(z.string(), z.string()).optional(),
    annotations: z.record(z.string(), z.string()).optional(),
  }),
});

const containerSchema = z.looseObject({
  name: z.string(),
  image: z.string(),
  env: z.array(z.looseObject({ name: z.string() })).optional(),
  envFrom: z
    .array(z.looseObject({ secretRef: z.looseObject({ name: z.string() }).optional(), configMapRef: z.looseObject({ name: z.string() }).optional() }))
    .optional(),
  securityContext: z
    .looseObject({
      allowPrivilegeEscalation: z.boolean().optional(),
      readOnlyRootFilesystem: z.boolean().optional(),
      privileged: z.boolean().optional(),
      runAsUser: z.number().optional(),
      capabilities: z.looseObject({ drop: z.array(z.string()).optional(), add: z.array(z.string()).optional() }).optional(),
    })
    .optional(),
  resources: z.looseObject({ limits: z.record(z.string(), z.union([z.string(), z.number()])).optional() }).optional(),
});

const podSpecSchema = z.looseObject({
  automountServiceAccountToken: z.boolean().optional(),
  dnsPolicy: z.string().optional(),
  dnsConfig: z.looseObject({ nameservers: z.array(z.string()).optional() }).optional(),
  hostNetwork: z.boolean().optional(),
  hostPID: z.boolean().optional(),
  hostIPC: z.boolean().optional(),
  securityContext: z
    .looseObject({
      runAsNonRoot: z.boolean().optional(),
      runAsUser: z.number().optional(),
      runAsGroup: z.number().optional(),
      fsGroup: z.number().optional(),
      seccompProfile: z.looseObject({ type: z.string() }).optional(),
    })
    .optional(),
  containers: z.array(containerSchema).min(1),
  initContainers: z.array(containerSchema).optional(),
  volumes: z
    .array(
      z.looseObject({
        name: z.string(),
        hostPath: z.unknown().optional(),
        secret: z.looseObject({ secretName: z.string().optional(), defaultMode: z.number().optional() }).optional(),
        projected: z.looseObject({ defaultMode: z.number().optional() }).optional(),
      }),
    )
    .optional(),
});

const worldReadable = 0o004;
const defaultSecretMode = 0o644;

type PodSpec = z.output<typeof podSpecSchema>;

const templatedPodSchema = z.looseObject({ spec: z.looseObject({ template: z.looseObject({ spec: z.unknown() }) }) });
const cronPodSchema = z.looseObject({
  spec: z.looseObject({ jobTemplate: z.looseObject({ spec: z.looseObject({ template: z.looseObject({ spec: z.unknown() }) }) }) }),
});

const labelSelectorSchema = z.looseObject({ matchLabels: z.record(z.string(), z.string()).optional() });

const egressRuleSchema = z.looseObject({
  to: z
    .array(
      z.looseObject({
        ipBlock: z.unknown().optional(),
        namespaceSelector: labelSelectorSchema.optional(),
        podSelector: labelSelectorSchema.optional(),
      }),
    )
    .optional(),
  ports: z.array(z.unknown()).optional(),
});

const networkPolicySchema = z.looseObject({
  spec: z.looseObject({
    podSelector: labelSelectorSchema,
    policyTypes: z.array(z.string()).optional(),
    ingress: z.array(z.unknown()).optional(),
    egress: z.array(egressRuleSchema).optional(),
  }),
});

const externalSecretSchema = z.looseObject({
  kind: z.literal('ExternalSecret'),
  metadata: z.looseObject({ name: z.string() }),
  spec: z.looseObject({ data: z.array(z.looseObject({ secretKey: z.string() })) }),
});

const configMapSchema = z.looseObject({ data: z.record(z.string(), z.string()) });

const workloadKinds = new Set(['Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'Pod', 'ReplicaSet']);
const clusterScopedKinds = new Set(['Namespace', 'ClusterRole', 'ClusterRoleBinding', 'StorageClass', 'PersistentVolume']);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const parseYamlDocuments = (file: OverlayFile): unknown[] =>
  parseAllDocuments(file.text).map((document) => {
    if (document.errors.length > 0) throw new Prod1Failure(`${file.name} is not valid YAML`);
    const value: unknown = document.toJS();
    return value;
  });

export const loadOverlay = async (directory: string): Promise<OverlayFile[]> => {
  const entries = await readdir(directory, { withFileTypes: true });
  if (!entries.every((entry) => entry.isFile())) throw new Prod1Failure('The overlay directory may contain files only');
  const files = await Promise.all(entries.map(async (entry) => ({ name: entry.name, text: await readFile(join(directory, entry.name), 'utf8') })));
  return files.sort((left, right) => left.name.localeCompare(right.name));
};

const parseKustomization = (files: readonly OverlayFile[]): Kustomization => {
  const file = files.find((candidate) => candidate.name === 'kustomization.yaml');
  if (file === undefined) throw new Prod1Failure('kustomization.yaml is missing');
  const parsed = kustomizationSchema.safeParse(parseYamlDocuments(file)[0]);
  if (!parsed.success) throw new Prod1Failure('kustomization.yaml must be a self-contained overlay with one pinned image');
  return parsed.data;
};

const rawPodSpec = (kind: string, document: unknown): unknown => {
  if (kind === 'CronJob') return cronPodSchema.parse(document).spec.jobTemplate.spec.template.spec;
  if (kind === 'Pod') return z.looseObject({ spec: z.unknown() }).parse(document).spec;
  return templatedPodSchema.parse(document).spec.template.spec;
};

const podSpecOf = (kind: string, document: unknown): PodSpec | null =>
  workloadKinds.has(kind) ? podSpecSchema.parse(rawPodSpec(kind, document)) : null;

const containersOf = (spec: PodSpec) => [...(spec.initContainers ?? []), ...spec.containers];

const podLabelsSchema = z.looseObject({ metadata: z.looseObject({ labels: z.record(z.string(), z.string()).optional() }).optional() });

const podAppOf = (kind: string, document: unknown): string => {
  const template = (() => {
    if (kind === 'Pod') return document;
    if (kind === 'CronJob') return cronPodSchema.parse(document).spec.jobTemplate.spec.template;
    return templatedPodSchema.parse(document).spec.template;
  })();
  return podLabelsSchema.parse(template).metadata?.labels?.[appLabel] ?? '';
};

export const renderOverlay = (files: readonly OverlayFile[]): RenderedOverlay => {
  const kustomization = parseKustomization(files);
  const [image] = kustomization.images;
  if (image === undefined) throw new Prod1Failure('kustomization.yaml must pin exactly one image');
  const imageReference = `${image.newName}@${image.digest}`;
  const documents = kustomization.resources.flatMap((resource) => {
    const file = files.find((candidate) => candidate.name === resource);
    if (file === undefined) throw new Prod1Failure(`Resource ${resource} is missing from the overlay`);
    return parseYamlDocuments(file).filter((document) => document !== null);
  });
  const rendered = documents.map((document) => {
    const copy: unknown = structuredClone(document);
    const resource = resourceSchema.parse(copy);
    if (!isRecord(copy) || !isRecord(copy.metadata)) throw new Prod1Failure('Overlay resources must be objects');
    if (!clusterScopedKinds.has(resource.kind)) copy.metadata.namespace = kustomization.namespace;
    copy.metadata.annotations = { ...resource.metadata.annotations, ...kustomization.commonAnnotations };
    const raw = workloadKinds.has(resource.kind) ? rawPodSpec(resource.kind, copy) : null;
    if (isRecord(raw)) {
      for (const container of [raw.initContainers, raw.containers].flatMap((list): unknown[] => (Array.isArray(list) ? list : []))) {
        if (isRecord(container) && container.image === image.name) container.image = imageReference;
      }
    }
    return copy;
  });
  return {
    digest: image.digest,
    imageReference,
    sourceCommit: kustomization.commonAnnotations[sourceCommitAnnotation] ?? '',
    documents: rendered,
    text: rendered.map((document) => stringify(document, { sortMapEntries: true })).join('---\n'),
  };
};

const validateKustomization = (kustomization: Kustomization, files: readonly OverlayFile[], requirePromoted: boolean): PolicyViolation[] => {
  const violations: PolicyViolation[] = [];
  const add = (rule: string, detail: string): void => {
    violations.push({ rule, detail });
  };
  const [image] = kustomization.images;
  if (image?.name !== imageName) add('pinned-digest', `the only image must be ${imageName}`);
  if (image !== undefined && !digestPattern.test(image.digest)) add('pinned-digest', 'image digest must be sha256:<64 hex>');
  if (image !== undefined && !imageRepositoryPattern.test(image.newName)) add('pinned-digest', 'image repository must not carry a tag or digest');
  if (requirePromoted && image?.digest === zeroDigest) add('pinned-digest', 'image digest is still the unpromoted placeholder');
  const commit = kustomization.commonAnnotations[sourceCommitAnnotation];
  if (commit === undefined || !commitPattern.test(commit)) add('source-commit', `${sourceCommitAnnotation} must be a 40-hex commit`);
  if (requirePromoted && commit === zeroCommit) add('source-commit', 'source commit is still the unpromoted placeholder');
  const listed = new Set(kustomization.resources);
  for (const file of files) {
    if (file.name !== 'kustomization.yaml' && file.name !== secretContractFile && !listed.has(file.name)) {
      add('self-contained', `${file.name} is not listed in kustomization.yaml`);
    }
  }
  return violations;
};

const validateTexts = (files: readonly OverlayFile[], options: PolicyOptions): PolicyViolation[] => {
  const violations: PolicyViolation[] = [];
  for (const file of files) {
    if (/test-cluster/iu.test(file.text)) violations.push({ rule: 'no-test-cluster', detail: `${file.name} references the test cluster` });
    if (file.text.includes('{{')) violations.push({ rule: 'no-templating', detail: `${file.name} contains template markers` });
    if (/^kind:\s*Secret\s*$/mu.test(file.text)) violations.push({ rule: 'no-secret-objects', detail: `${file.name} declares a Secret` });
  }
  const lines = files.flatMap((file) =>
    file.text.split('\n').map((text, index) => ({ path: `${overlayPath}/${file.name}`, line: index + 1, text })),
  );
  const findings = scanLines(lines, parsePolicy(options.hygienePolicy), options.privateTerms ?? '');
  const visible = publicFindings(findings);
  for (const finding of visible.findings) {
    violations.push({ rule: 'oss-hygiene', detail: `${finding.path}:${String(finding.line)} ${finding.detector}` });
  }
  if (visible.privateTermCount > 0) {
    violations.push({ rule: 'oss-hygiene', detail: `${String(visible.privateTermCount)} private-term match(es)` });
  }
  return violations;
};

const exactLabel = (selector: z.output<typeof labelSelectorSchema> | undefined, label: string): string | null => {
  const labels = selector?.matchLabels ?? {};
  const keys = Object.keys(selector ?? {});
  if (keys.some((key) => key !== 'matchLabels') || Object.keys(labels).length !== 1) return null;
  return labels[label] ?? null;
};

const secretReferences = (spec: PodSpec): string[] => [
  ...containersOf(spec).flatMap((container) => (container.envFrom ?? []).flatMap((source) => (source.secretRef === undefined ? [] : [source.secretRef.name]))),
  ...(spec.volumes ?? []).flatMap((volume) => {
    if (volume.projected !== undefined) return ['<projected>'];
    return volume.secret === undefined ? [] : [volume.secret.secretName ?? '<unnamed>'];
  }),
];

const validateCustody = (name: string, app: string, spec: PodSpec): PolicyViolation[] => {
  const violations: PolicyViolation[] = [];
  const allowed = new Set(allowedSecretReaders[app] ?? []);
  for (const secret of secretReferences(spec)) {
    if (!allowed.has(secret)) violations.push({ rule: 'secret-readers', detail: `${name}: may not read Secret ${secret}` });
  }
  for (const container of containersOf(spec)) {
    for (const entry of container.env ?? []) {
      if (providerCustodyKey.test(entry.name)) {
        violations.push({ rule: 'custody', detail: `${name}: container ${container.name} may not override ${entry.name}` });
      }
    }
  }
  if (spec.dnsPolicy !== 'None' || (spec.dnsConfig?.nameservers ?? []).length === 0) {
    violations.push({ rule: 'filtering-dns', detail: `${name}: pod must resolve only through the filtering DNS (dnsPolicy None)` });
  }
  return violations;
};

const validatePodSpec = (name: string, spec: PodSpec, imageReference: string): PolicyViolation[] => {
  const violations: PolicyViolation[] = [];
  const add = (rule: string, detail: string): void => {
    violations.push({ rule, detail: `${name}: ${detail}` });
  };
  if (spec.automountServiceAccountToken !== false) add('service-account', 'automountServiceAccountToken must be false');
  if (spec.hostNetwork === true || spec.hostPID === true || spec.hostIPC === true) add('host-namespaces', 'host namespaces are forbidden');
  if (spec.volumes?.some((volume) => volume.hostPath !== undefined) === true) add('host-namespaces', 'hostPath volumes are forbidden');
  const pod = spec.securityContext;
  if (pod?.runAsNonRoot !== true || pod.runAsUser === 0) add('non-root', 'pod must run as non-root');
  if (pod?.seccompProfile?.type !== 'RuntimeDefault') add('seccomp', 'pod must use the RuntimeDefault seccomp profile');
  const restrictedSecretVolumes = (spec.volumes ?? []).filter((volume) => {
    const source = volume.secret ?? volume.projected;
    return source !== undefined && ((source.defaultMode ?? defaultSecretMode) & worldReadable) === 0;
  });
  if (restrictedSecretVolumes.length > 0 && (pod?.fsGroup === undefined || pod.fsGroup !== pod.runAsGroup)) {
    add('volume-access', `fsGroup must equal runAsGroup so the pod can read ${restrictedSecretVolumes.map((volume) => volume.name).join(', ')}`);
  }
  for (const container of containersOf(spec)) {
    const at = (detail: string): string => `container ${container.name} ${detail}`;
    if (container.image !== imageReference) add('pinned-digest', at('must use the pinned server image'));
    const context = container.securityContext;
    if (context?.allowPrivilegeEscalation !== false) add('non-root', at('must disable privilege escalation'));
    if (context?.privileged === true || context?.runAsUser === 0) add('non-root', at('must not be privileged or root'));
    if (context?.readOnlyRootFilesystem !== true) add('read-only-root', at('must use a read-only root filesystem'));
    if (context?.capabilities?.drop?.includes('ALL') !== true || (context.capabilities.add?.length ?? 0) > 0) {
      add('capabilities', at('must drop ALL capabilities and add none'));
    }
    const limits = container.resources?.limits;
    if (limits?.cpu === undefined || limits.memory === undefined) add('resource-limits', at('must set cpu and memory limits'));
  }
  return violations;
};

const isDefaultDeny = (document: unknown): boolean => {
  const policy = networkPolicySchema.parse(document).spec;
  const selectsAll = Object.keys(policy.podSelector.matchLabels ?? {}).length === 0 && Object.keys(policy.podSelector).every((key) => key === 'matchLabels');
  const types = new Set(policy.policyTypes ?? []);
  return selectsAll && types.has('Ingress') && types.has('Egress') && (policy.ingress ?? []).length === 0 && (policy.egress ?? []).length === 0;
};

const validateEgress = (name: string, document: unknown): PolicyViolation[] => {
  const policy = networkPolicySchema.parse(document).spec;
  const app = exactLabel(policy.podSelector, appLabel);
  const allowed = new Set(app === null ? [] : (allowedEgressPeers[app] ?? []));
  const violations: PolicyViolation[] = [];
  const add = (detail: string): void => {
    violations.push({ rule: 'egress', detail: `${name}: ${detail}` });
  };
  for (const rule of policy.egress ?? []) {
    if ((rule.to ?? []).length === 0) add('an egress rule without destinations allows every address');
    if ((rule.ports ?? []).length === 0) add('an egress rule without ports allows every port');
    for (const peer of rule.to ?? []) {
      if (peer.ipBlock !== undefined) {
        add('ipBlock egress is forbidden; reach providers only through the broker and object storage only through the egress proxy');
        continue;
      }
      const target = `${exactLabel(peer.namespaceSelector, namespaceLabel) ?? '?'}/${exactLabel(peer.podSelector, appLabel) ?? '?'}`;
      if (!allowed.has(target)) add(`egress to ${target} is not allowed for ${app ?? 'unselected pods'}`);
    }
  }
  return violations;
};

const validateServerConfig = (document: unknown): PolicyViolation[] => {
  const violations: PolicyViolation[] = [];
  const data = configMapSchema.parse(document).data;
  if (data.ZTAB_RELEASE_ENABLED !== 'false') violations.push({ rule: 'server-config', detail: 'ZTAB_RELEASE_ENABLED must be false' });
  if (data.ZTAB_OWNER_ALLOW_REMOTE !== 'false') violations.push({ rule: 'server-config', detail: 'ZTAB_OWNER_ALLOW_REMOTE must be false' });
  if (data.ZTAB_DB_DRIVER !== 'pglite') violations.push({ rule: 'server-config', detail: 'ZTAB_DB_DRIVER must be pglite' });
  for (const key of providerAdapterKeys) {
    if (data[key] !== 'fake') violations.push({ rule: 'custody', detail: `${key} must be fake: ZTAB holds no provider token and calls providers only through the broker` });
  }
  if (!brokerOriginPattern.test(data.ZTAB_BROKER_URL ?? '')) {
    violations.push({ rule: 'custody', detail: 'ZTAB_BROKER_URL must be the in-cluster ztab-broker service origin' });
  }
  for (const key of Object.keys(data)) {
    if (key === 'ZTAB_WS_AGENT_AUTH') violations.push({ rule: 'server-config', detail: 'ZTAB_WS_AGENT_AUTH is test-only' });
    if (key.startsWith('GOOGLE_') || key.startsWith('ZTAB_FAKE_')) violations.push({ rule: 'custody', detail: `${key} is forbidden on the server` });
    if (secretLikeKey.test(key)) violations.push({ rule: 'no-secret-objects', detail: `${key} belongs in the secret contract` });
  }
  return violations;
};

const validateSecretContract = (files: readonly OverlayFile[]): PolicyViolation[] => {
  const file = files.find((candidate) => candidate.name === secretContractFile);
  if (file === undefined) return [{ rule: 'custody', detail: `${secretContractFile} is required` }];
  const serverEnv = parseYamlDocuments(file)
    .map((document) => externalSecretSchema.safeParse(document))
    .find((parsed) => parsed.success && parsed.data.metadata.name === serverEnvSecret);
  const keys = serverEnv?.success === true ? serverEnv.data.spec.data.map((entry) => entry.secretKey) : [];
  return keys.length === 1 && keys[0] === 'ZTAB_MASTER_KEY'
    ? []
    : [{ rule: 'custody', detail: `${serverEnvSecret} may carry ZTAB_MASTER_KEY only; provider and backup credentials live elsewhere` }];
};

const validateDocuments = (rendered: RenderedOverlay): PolicyViolation[] => {
  const violations: PolicyViolation[] = [];
  const resources = rendered.documents.map((document) => ({ document, resource: resourceSchema.parse(document) }));
  let defaultDeny = false;
  let restrictedNamespace = false;
  let serverConfig = false;
  for (const { document, resource } of resources) {
    const name = `${resource.kind}/${resource.metadata.name}`;
    if (resource.kind === 'Secret') violations.push({ rule: 'no-secret-objects', detail: `${name} must come from the secret contract` });
    if (resource.kind === 'Namespace') {
      const labels = resource.metadata.labels ?? {};
      restrictedNamespace = ['enforce', 'audit', 'warn'].every((mode) => labels[`pod-security.kubernetes.io/${mode}`] === 'restricted');
    }
    if (resource.kind === 'NetworkPolicy') {
      if (isDefaultDeny(document)) defaultDeny = true;
      violations.push(...validateEgress(name, document));
    }
    if (resource.kind === 'ConfigMap' && resource.metadata.name === configMapName) {
      serverConfig = true;
      violations.push(...validateServerConfig(document));
    }
    const spec = podSpecOf(resource.kind, document);
    if (spec !== null) {
      violations.push(...validatePodSpec(name, spec, rendered.imageReference));
      violations.push(...validateCustody(name, podAppOf(resource.kind, document), spec));
    }
  }
  if (!defaultDeny) violations.push({ rule: 'network-policy', detail: 'a default-deny Ingress+Egress NetworkPolicy is required' });
  if (!restrictedNamespace) violations.push({ rule: 'pod-security', detail: 'the namespace must enforce the restricted Pod Security Standard' });
  if (!serverConfig) violations.push({ rule: 'server-config', detail: `ConfigMap ${configMapName} is required` });
  return violations;
};

export const validateOverlay = (files: readonly OverlayFile[], options: PolicyOptions): PolicyViolation[] => {
  const textViolations = validateTexts(files, options);
  try {
    const kustomization = parseKustomization(files);
    const rendered = renderOverlay(files);
    return [
      ...textViolations,
      ...validateKustomization(kustomization, files, options.requirePromoted),
      ...validateDocuments(rendered),
      ...validateSecretContract(files),
    ];
  } catch (cause) {
    if (cause instanceof Prod1Failure) return [...textViolations, { rule: 'render', detail: cause.message }];
    if (cause instanceof z.ZodError) return [...textViolations, { rule: 'render', detail: 'an overlay resource has an unexpected shape' }];
    throw cause;
  }
};

const digestLine = /^(\s+digest:\s*)sha256:[0-9a-f]{64}[ \t]*$/gmu;
const commitLine = /^(\s+zero-trust-ai-bridge\/source-commit:\s*)'[0-9a-f]{40}'[ \t]*$/gmu;

export const promoteKustomization = (text: string, digest: string, commit: string): string => {
  if (!digestPattern.test(digest) || digest === zeroDigest) throw new Prod1Failure('Digest must be a non-placeholder sha256:<64 hex>');
  if (!commitPattern.test(commit) || commit === zeroCommit) throw new Prod1Failure('Commit must be a non-placeholder 40-hex SHA');
  if ([...text.matchAll(digestLine)].length !== 1 || [...text.matchAll(commitLine)].length !== 1) {
    throw new Prod1Failure('kustomization.yaml must hold exactly one digest and one source-commit line');
  }
  return text.replace(digestLine, `$1${digest}`).replace(commitLine, `$1'${commit}'`);
};
