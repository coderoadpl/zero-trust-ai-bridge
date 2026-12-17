import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

import { parseAllDocuments, stringify } from 'yaml';
import { z } from 'zod';

import { v7Base64url, v7CanonicalBytes, v7DigestSchema, v7MaxWireBytes } from '#core/contract/v7-wire.ts';
import { jsonObjectSchema } from '#core/domain/canonical-json.ts';
import { uuidSchema } from '#core/domain/primitives.ts';

export const prodKitSha256 = z.string().regex(/^[\da-f]{64}$/u);
export const prodKitImageId = z.string().regex(/^sha256:[\da-f]{64}$/u);
const fixtureHost = z.string().max(120).regex(/^[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?\.example\.invalid$/u);
const fixtureNamespace = z.string().regex(/^ztab-v7-rehearsal-[a-z0-9]{1,24}$/u);
export const prodKitTarget = z.strictObject({
  host: fixtureHost, namespace: fixtureNamespace, tenantId: uuidSchema, storeId: uuidSchema,
  hostKeySha256: prodKitSha256, caSha256: prodKitSha256, principal: z.literal('ztab-v7-rehearsal-owner'),
});
const fixtureImage = (kind: string) => z.templateLiteral([`registry.example.invalid/ztab/${kind}@`, prodKitImageId]);
const transport = z.strictObject({
  READER_SHA256: v7DigestSchema, WRITER_SHA256: v7DigestSchema, MAIL_AGENT_SHA256: v7DigestSchema,
  MAIL_OWNER_SHA256: v7DigestSchema, MAIL_EXECUTOR_SHA256: v7DigestSchema,
}).refine((value) => new Set(Object.values(value)).size === 5);
export const prodKitRenderInput = z.strictObject({
  target: prodKitTarget, plane: fixtureImage('plane'), backup: fixtureImage('backup'),
  signerSpki: v7Base64url(91), transport,
});

export const prodKitHash = (bytes: string | Uint8Array) => createHash('sha256').update(bytes).digest('hex');
export const prodKitRecordHash = (value: unknown) => prodKitHash(v7CanonicalBytes(value));
const base = 'bases/control-plane-v7';
const overlay = 'overlays/prod-1/v7';
const templatePins = {
  [`${base}/deployment.yaml`]: '9a5a257d49e227ed55fb738076a81b5c72cd3f0763c8d7626cbc99da52a18bbf',
  [`${base}/kustomization.yaml`]: 'b074f5274b540eb3d4dc5fb5c5bb42a0f6901e5bec690a276ec29909cbcfda2e',
  [`${base}/service.yaml`]: 'a1c322ada694d273d864847e161c12f905e13bc73960ec1bc69daba4aeccecd7',
  [`${overlay}/bootstrap.yaml.template`]: '71b8a90c63122094b2b163ecf59374302666bd1bb8b4616599739377a3f51125',
  [`${overlay}/deployment-patch.yaml`]: '68862bd37b82af5a46e7cda79b693303c4bb497b6b979e513d81187fd8f75e19',
  [`${overlay}/ingress.yaml`]: 'cb8e2adff63dc38d3784c0d6f04948d5d6fce68bd7ac8684d05e1e7a3256f057',
  [`${overlay}/kustomization.yaml`]: 'f79d70a5d895d24873cd8cea40d0837f565fb9d1309c3d666552a57e07239fd3',
  [`${overlay}/network-policy.yaml`]: '90db215c542aceb15206ae81be908fff012d1e22bea30739515acf62a4162015',
  [`${overlay}/pvc.yaml`]: '74d8f220c4cb4195b4865b490f4bdb402e214e6c0eaac1d41e039f8b6268fa3c',
};
const single = z.tuple([jsonObjectSchema]);
const resourceIdentity = z.object({ apiVersion: z.string(), kind: z.string(), metadata: z.object({ name: z.string(), namespace: z.string() }) });
const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const parse = (yaml: string) => parseAllDocuments(yaml, { uniqueKeys: true }).map(doc => {
  if (doc.errors.length || doc.warnings.length) throw new Error('Invalid owner kit YAML');
  return jsonObjectSchema.parse(doc.toJS({ maxAliasCount: 0 }));
});
const yaml = (resources: z.infer<typeof jsonObjectSchema>[]) => resources.map(resource =>
  stringify(resource, { aliasDuplicateObjects: false, sortMapEntries: true, lineWidth: 0 })).join('---\n');
const record = (value: unknown) => jsonObjectSchema.parse(value);
const from = (sources: Map<string, string>, file: string) => {
  const value = sources.get(file);
  if (value === undefined) throw new Error('Missing reviewed owner kit template');
  return value;
};
const templates = () => new Map(Object.entries(templatePins).map(([file, expected]) => {
  const bytes = readFileSync(new URL(`../../ops/k8s/${file}`, import.meta.url));
  if (prodKitHash(bytes) !== expected) throw new Error('Unreviewed owner kit template');
  return [file, text.decode(bytes)];
}));
const merge = (oldValue: unknown, newValue: z.infer<typeof jsonObjectSchema>): z.infer<typeof jsonObjectSchema> => {
  const previous = record(oldValue);
  return { ...previous, ...Object.fromEntries(Object.entries(newValue).map(([key, next]) => {
    const child = jsonObjectSchema.safeParse(next);
    return [key, child.success && Object.hasOwn(previous, key) ? merge(previous[key], child.data) : next];
  })) };
};
const mergeDeployment = (baseResource: z.infer<typeof jsonObjectSchema>, patch: z.infer<typeof jsonObjectSchema>): z.infer<typeof jsonObjectSchema> => {
  const spec = record(baseResource.spec);
  const template = record(spec.template);
  const pod = record(template.spec);
  const patchPod = record(record(record(patch.spec).template).spec);
  const containers = [merge(single.parse(pod.containers)[0], single.parse(patchPod.containers)[0])];
  return { ...baseResource, spec: { ...spec, template: { ...template, spec: { ...merge(pod, patchPod), containers } } } };
};
const inventoryFor = (resources: z.infer<typeof jsonObjectSchema>[]) => resources.map(resource => {
  const { apiVersion, kind, metadata: { name, namespace } } = resourceIdentity.parse(resource);
  return { apiVersion, kind, name, namespace, objectSha256: prodKitRecordHash(resource) };
});
const placeholderPlane = `registry.example.invalid/ztab/plane@sha256:${'1'.repeat(64)}`;
const placeholderBackup = `registry.example.invalid/ztab/backup@sha256:${'2'.repeat(64)}`;

export const renderV7ProdKit = (raw: unknown) => {
  const input = prodKitRenderInput.parse(raw);
  const { target, plane, backup, signerSpki, transport: transportPins } = input;
  const sources = templates();
  const substitutions = new Map([
    [placeholderPlane, plane], [placeholderBackup, backup], ['kit.example.invalid', target.host],
    ['https://kit.example.invalid', `https://${target.host}`], ['ztab-v7-kit', target.namespace],
    ['ztab-v7-kit-ztab-v7-tls13@kubernetescrd', `${target.namespace}-ztab-v7-tls13@kubernetescrd`],
    ['__TENANT__', target.tenantId], ['__SIGNER_SPKI__', signerSpki],
    ...Object.entries(transportPins).map(([name, value]): [string, string] => [`__${name}__`, value]),
  ]);
  const fill = (value: z.infer<typeof jsonObjectSchema>[string]): z.infer<typeof jsonObjectSchema>[string] => {
    if (typeof value === 'string') return substitutions.get(value) ?? value;
    if (Array.isArray(value)) return value.map(fill);
    if (value !== null && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, fill(child)]));
    return value;
  };
  const load = (file: string) => parse(from(sources, file));
  const [unpatched] = single.parse(load(`${base}/deployment.yaml`));
  const [patch] = single.parse(load(`${overlay}/deployment-patch.yaml`));
  const literalResources = [
    ...load(`${base}/service.yaml`), ...load(`${overlay}/pvc.yaml`), mergeDeployment(unpatched, patch),
    ...load(`${overlay}/ingress.yaml`), ...load(`${overlay}/network-policy.yaml`),
  ];
  const withNamespace = literalResources.map(resource => ({ ...resource, metadata: { ...record(resource.metadata), namespace: 'ztab-v7-kit' } }));
  const resources = withNamespace.map(resource => record(fill(resource)));
  const bootstrap = load(`${overlay}/bootstrap.yaml.template`).map(resource => record(fill(resource)));
  const inventory = inventoryFor(resources);
  const rendered = yaml(resources);
  const bootstrapYaml = yaml(bootstrap);
  return {
    yaml: rendered, offlineTemplateYaml: yaml(withNamespace), bootstrapYaml, inventory,
    renderSha256: prodKitHash(rendered), inventorySha256: prodKitRecordHash(inventory),
    bootstrapSha256: prodKitHash(bootstrapYaml), templateSha256: prodKitRecordHash(templatePins),
    rendererSha256: prodKitHash(readFileSync(new URL(import.meta.url))),
    imageIds: { plane: plane.split('@')[1], 'prepare-data': plane.split('@')[1], backup: backup.split('@')[1] },
    requestsMiB: 384 + 96,
  };
};

export const verifyV7ProdKitRender = (input: unknown, bytes: Uint8Array, pins: {
  renderSha256: string; inventorySha256: string; bootstrapSha256: string; templateSha256: string; rendererSha256: string;
}) => {
  if (bytes.byteLength > v7MaxWireBytes || prodKitHash(bytes) !== pins.renderSha256) throw new Error('Unpinned owner kit render');
  const expected = renderV7ProdKit(input);
  const source = text.decode(bytes);
  const parsed = parse(source);
  if (Object.entries(pins).some(([field, value]) => !Object.hasOwn(expected, field)
    || Object.entries(expected).find(([key]) => key === field)?.[1] !== value)
    || source !== expected.yaml || !isDeepStrictEqual(inventoryFor(parsed), expected.inventory)) {
    throw new Error('Owner kit inventory mismatch');
  }
  return expected;
};
