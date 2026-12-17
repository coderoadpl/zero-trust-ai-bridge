import type { OperationsCatalogOutput } from '#core/contract/index.js';
import { OPERATION_CUSTODIES, type OperationCustody, type OperationMeta } from '#core/domain/index.js';

import type { OperationDescriptor, OperationHandlers, OperationRegistryPort } from './ports.js';
import { hasSecretsCustodyHandlers } from './provider-context.js';
import { DENIED_SCOPES } from './scopes.js';

type RiskClass = OperationMeta['riskClass'];

interface OperationMetaCandidate {
  id: string;
  provider: string;
  version: string;
  title: string;
  scopes: readonly string[];
  input: OperationMeta['input'];
  constrainable: OperationMeta['constrainable'];
  idempotent: boolean;
  readOnly: boolean;
  reversible?: boolean;
  undoReversible?: boolean;
  riskClass: RiskClass;
  custody?: string;
  resourceAutoPolicy?: boolean;
}

export interface OperationDescriptorCandidate {
  meta: OperationMetaCandidate;
  handlers: Partial<OperationHandlers<never>>;
}

const registryInvariant = (message: string): Error => new Error(`Invalid operation registry: ${message}`);

const hasHandler = (handler: unknown): boolean => handler !== undefined;

type DeniedOperationPattern =
  | { kind: 'exact'; value: string }
  | { kind: 'prefix'; value: string }
  | { kind: 'suffix'; value: string };

const DENIED_OPERATION_PATTERNS: readonly DeniedOperationPattern[] = [
  { kind: 'suffix', value: '.messages.delete' },
  { kind: 'suffix', value: '.threads.delete' },
  { kind: 'suffix', value: '.drafts.delete' },
  { kind: 'suffix', value: '.labels.delete' },
  { kind: 'suffix', value: '.files.delete' },
  { kind: 'suffix', value: '.files.emptyTrash' },
  { kind: 'exact', value: 'drive.revisions.delete' },
  { kind: 'prefix', value: 'drive.permissions.' },
  { kind: 'prefix', value: 'drive.accessproposals.' },
  { kind: 'prefix', value: 'drive.drives.' },
  { kind: 'prefix', value: 'drive.teamdrives.' },
  { kind: 'exact', value: 'drive.files.update' },
  { kind: 'exact', value: 'drive.revisions.update' },
  { kind: 'suffix', value: '.watch' },
  { kind: 'prefix', value: 'drive.changes.' },
  { kind: 'prefix', value: 'drive.channels.' },
  { kind: 'prefix', value: 'drive.comments.' },
  { kind: 'prefix', value: 'drive.replies.' },
] as const;

const operationMatchesDeniedPattern = (id: string, pattern: DeniedOperationPattern): boolean => {
  if (pattern.kind === 'exact') return id === pattern.value;
  return pattern.kind === 'prefix' ? id.startsWith(pattern.value) : id.endsWith(pattern.value);
};

const assertProviderKnown = (provider: string, knownProviders: ReadonlySet<string>): void => {
  if (!knownProviders.has(provider)) {
    throw registryInvariant(`unknown provider ${provider}`);
  }
};

const assertTopLevelConstrainablePath = (path: string): void => {
  if (path.includes('.') || path.includes('[') || path.includes(']')) {
    throw registryInvariant(`nested constrainable path ${path}`);
  }
};

const assertConstrainablePathExists = (descriptor: OperationDescriptorCandidate, path: string): void => {
  if (!Object.hasOwn(descriptor.meta.input.shape, path)) {
    throw registryInvariant(`constrainable path ${path} is absent from ${descriptor.meta.id} input schema`);
  }
};

const assertHandlerInvariants = (descriptor: OperationDescriptorCandidate): void => {
  const { meta, handlers } = descriptor;
  if (!hasHandler(handlers.execute) || !hasHandler(handlers.preview) || !hasHandler(handlers.resourceSelector)) {
    throw registryInvariant(`${meta.id} is missing required handlers`);
  }
  if (meta.readOnly) {
    if (hasHandler(handlers.captureState) || hasHandler(handlers.undo)) {
      throw registryInvariant(`${meta.id} is read-only and carries state handlers`);
    }
    if (meta.riskClass !== 'low' && meta.riskClass !== 'medium') {
      throw registryInvariant(`${meta.id} is read-only with invalid risk class ${meta.riskClass}`);
    }
    return;
  }

  if (meta.reversible === true) {
    if (meta.riskClass === 'irreversible') {
      throw registryInvariant(`${meta.id} is reversible with irreversible risk class`);
    }
    if (!hasHandler(handlers.captureState) || !hasHandler(handlers.undo)) {
      throw registryInvariant(`${meta.id} is reversible without capture and undo handlers`);
    }
    return;
  }

  if (meta.reversible === false) {
    if (meta.riskClass !== 'irreversible') {
      throw registryInvariant(`${meta.id} is irreversible without riskClass irreversible`);
    }
    if (hasHandler(handlers.undo)) {
      throw registryInvariant(`${meta.id} is irreversible and carries undo handler`);
    }
    return;
  }

  throw registryInvariant(`${meta.id} is a write operation without a reversible flag`);
};

const knownCustody = (custody: string | undefined): custody is OperationCustody =>
  OPERATION_CUSTODIES.some((known) => known === custody);

const assertSecretsCustodyInvariants = (descriptor: OperationDescriptorCandidate): void => {
  const { meta } = descriptor;
  if (meta.scopes.length > 0) throw registryInvariant(`${meta.id} has secrets custody and requests scopes`);
  if (meta.constrainable.some((item) => item.containment !== undefined)) {
    throw registryInvariant(`${meta.id} has secrets custody and declares containment`);
  }
};

const assertCustodyInvariants = (descriptor: OperationDescriptorCandidate, custodyByProvider: Map<string, string>): void => {
  const { meta } = descriptor;
  if (!knownCustody(meta.custody)) throw registryInvariant(`${meta.id} has no known custody`);
  const providerCustody = custodyByProvider.get(meta.provider) ?? meta.custody;
  if (providerCustody !== meta.custody) throw registryInvariant(`provider ${meta.provider} mixes custody`);
  custodyByProvider.set(meta.provider, meta.custody);
  const secrets = meta.custody === 'secrets';
  if (secrets !== hasSecretsCustodyHandlers(descriptor)) {
    throw registryInvariant(`${meta.id} handlers do not match its ${meta.custody} custody`);
  }
  if (secrets) assertSecretsCustodyInvariants(descriptor);
};

const assertResourceAutoPolicyInvariants = (descriptor: OperationDescriptorCandidate): void => {
  const { meta, handlers } = descriptor;
  if (meta.resourceAutoPolicy === undefined) {
    if (hasHandler(handlers.autoAllowed)) throw registryInvariant(`${meta.id} carries autoAllowed without resourceAutoPolicy`);
    return;
  }
  if (!meta.resourceAutoPolicy) throw registryInvariant(`${meta.id} sets resourceAutoPolicy to a value other than true`);
  if (meta.readOnly || meta.reversible !== false || meta.riskClass !== 'irreversible') {
    throw registryInvariant(`${meta.id} declares resourceAutoPolicy without being irreversible`);
  }
  if (meta.custody !== 'secrets') throw registryInvariant(`${meta.id} declares resourceAutoPolicy without secrets custody`);
  if (!hasHandler(handlers.autoAllowed)) throw registryInvariant(`${meta.id} declares resourceAutoPolicy without an autoAllowed handler`);
};

export const validateRegistry = (
  descriptors: readonly OperationDescriptorCandidate[],
  knownProviders: ReadonlySet<string>,
): void => {
  const ids = new Set<string>();
  const custodyByProvider = new Map<string, string>();

  for (const descriptor of descriptors) {
    const { meta } = descriptor;
    if (ids.has(meta.id)) throw registryInvariant(`duplicate operation id ${meta.id}`);
    ids.add(meta.id);
    assertProviderKnown(meta.provider, knownProviders);
    assertCustodyInvariants(descriptor, custodyByProvider);
    assertResourceAutoPolicyInvariants(descriptor);
    if (meta.scopes.some((scope) => DENIED_SCOPES.has(scope))) {
      throw registryInvariant(`${meta.id} requests a forbidden scope`);
    }
    if (DENIED_OPERATION_PATTERNS.some((pattern) => operationMatchesDeniedPattern(meta.id, pattern))) {
      throw registryInvariant(`${meta.id} uses a forbidden operation id`);
    }
    assertHandlerInvariants(descriptor);

    const paths = new Set<string>();
    for (const item of meta.constrainable) {
      if (paths.has(item.path)) {
        throw registryInvariant(`${meta.id} repeats constrainable path ${item.path}`);
      }
      paths.add(item.path);
      assertTopLevelConstrainablePath(item.path);
      assertConstrainablePathExists(descriptor, item.path);
    }
  }
};

const catalogItem = (meta: OperationMeta): OperationsCatalogOutput[number] => {
  const kind: 'read' | 'write' = meta.readOnly ? 'read' : 'write';
  const base = {
    id: meta.id,
    provider: meta.provider,
    version: meta.version,
    title: meta.title,
    scopes: [...meta.scopes],
    kind,
    readOnly: meta.readOnly,
    riskClass: meta.riskClass,
    idempotent: meta.idempotent,
    custody: meta.custody,
    constrainable: meta.constrainable.map((item) => ({
      path: item.path,
      ...(item.mustConstrain === true ? { mustConstrain: true as const } : {}),
      ...(item.namedValues === undefined ? {} : { namedValues: [...item.namedValues] }),
      ...(item.absenceWidens === undefined ? {} : { absenceWidens: item.absenceWidens }),
      ...(item.absenceWidening === undefined ? {} : { absenceWidening: item.absenceWidening }),
      ...(item.advisory === undefined ? {} : { advisory: item.advisory }),
      ...(item.containment === undefined ? {} : { containment: item.containment }),
    })),
  };

  if (meta.readOnly) return base;
  if (meta.reversible) return { ...base, reversible: true, undoReversible: meta.undoReversible };
  return meta.resourceAutoPolicy === true ? { ...base, reversible: false, resourceAutoPolicy: true } : { ...base, reversible: false };
};

export const createOperationRegistry = (
  descriptors: readonly OperationDescriptor[],
): OperationRegistryPort => {
  const byId = new Map(descriptors.map((descriptor) => [descriptor.meta.id, descriptor]));
  const metadata = descriptors.map((descriptor) => descriptor.meta);
  const catalog = metadata.map(catalogItem);

  return {
    get: (id) => byId.get(id) ?? null,
    list: () => descriptors,
    listMeta: () => metadata,
    listOperations: () => catalog,
  };
};
