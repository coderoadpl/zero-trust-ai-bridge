import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { parseAllDocuments } from 'yaml';
import { z } from 'zod';

import { v7Base64url, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';

import { trialNamespace, v7PlaneMemory, v7RegistryRepository } from './v7-test-cluster.ts';

const hostLabel = '[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?';
export const v7TrialHost = z.string().regex(/^[A-Za-z0-9.-]+$/u).toLowerCase().max(253).regex(new RegExp(`^(?:${hostLabel}\\.)+${hostLabel}$`, 'u'))
  .refine((host) => !host.endsWith('.localhost'));
export const v7TrialHostExcluding = (legacyHost: unknown) => {
  const legacy = v7TrialHost.parse(legacyHost);
  return v7TrialHost.refine((host) => host !== legacy, 'Trial host must differ from the legacy host');
};
const hashes = z.object({
  ZTAB_V7_READER_SHA256: v7DigestSchema,
  ZTAB_V7_WRITER_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_AGENT_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_OWNER_SHA256: v7DigestSchema,
  ZTAB_V7_MAIL_EXECUTOR_SHA256: v7DigestSchema,
});
const planeValues = hashes.extend({ ZTAB_V7_TENANT: uuidSchema, ZTAB_V7_SIGNER_SPKI: v7Base64url(91) });
export const v7TrialConfig = z.strictObject({ ...planeValues.shape, format: z.literal(7), host: v7TrialHost })
  .refine((value) => new Set(Object.values(hashes.parse(value))).size === 5);
const imageDigest = z.string().regex(/^sha256:[0-9a-f]{64}$/u);
const trialObject = z.looseObject({ kind: z.string(), metadata: z.looseObject({ namespace: z.literal(trialNamespace) }) });

export const renderV7Trial = (input: unknown, digest: string, legacyHost: string, installation = randomUUID()) => {
  const parsed = v7TrialConfig.parse(input);
  const host = v7TrialHostExcluding(legacyHost).parse(parsed.host);
  const suffix = uuidSchema.parse(installation);
  const pvc = `v7-trial-data-${suffix}`;
  const config = `v7-trial-settings-${suffix}`;
  const publicValues = planeValues.parse(parsed);
  const source = readFileSync(new URL('../ops/k8s/ztab-zk/trial.yaml', import.meta.url), 'utf8');
  const yaml = source.replaceAll('HOST_PLACEHOLDER', host).replaceAll('MEMORY_PLACEHOLDER', v7PlaneMemory)
    .replaceAll('PRIORITY_PLACEHOLDER', String(planePriority))
    .replaceAll('PVC_PLACEHOLDER', pvc).replaceAll('CONFIG_PLACEHOLDER', config)
    .replaceAll('IMAGE_PLACEHOLDER', `${v7RegistryRepository}@${imageDigest.parse(digest)}`);
  const resources = parseAllDocuments(yaml).map((document) => trialObject.parse(document.toJSON()));
  return { apiVersion: 'v1', kind: 'List', items: [{ apiVersion: 'v1', kind: 'ConfigMap',
    metadata: { namespace: trialNamespace, name: config },
    data: { ZTAB_V7_ORIGIN: `https://${host}`, ...publicValues },
  }, ...resources] };
};

const annotation = 'traefik.ingress.kubernetes.io/router.';
const backend = z.object({ service: z.object({ name: z.string(), port: z.union([z.object({ name: z.string() }), z.object({ number: z.number().int() })]) }) });
const ingressPath = z.object({ path: z.string().default('/'), pathType: z.enum(['Exact', 'Prefix', 'ImplementationSpecific']), backend });
const metadata = z.object({ namespace: z.string(), name: z.string(), annotations: z.record(z.string(), z.string()).default({}) });
const ingressList = z.object({ items: z.array(z.object({ metadata, spec: z.object({
  ingressClassName: z.string().optional(), defaultBackend: backend.optional(), rules: z.array(z.object({ host: z.string().optional(),
    http: z.object({ paths: z.array(ingressPath) }).optional() })).default([]),
  tls: z.array(z.object({ hosts: z.array(z.string()).default([]), secretName: z.string().optional() })).default([]),
}) })) });
const middlewareList = z.object({ items: z.array(z.object({ metadata, spec: z.unknown() })) });
const stripPrefix = z.strictObject({ stripPrefix: z.strictObject({ prefixes: z.array(z.string()), forceSlash: z.boolean().optional() }) });
const routePriority = z.string().regex(/^[1-9][0-9]{0,8}$/u).transform(Number);
const planePriority = 2000;
const a1Middleware = 'ztab-ztab-strip-prefix@kubernetescrd';
const websecure = 'websecure';
const defaultTraefikPath = /^\/[a-zA-Z0-9/_-]*$/u;
const covers = (declared: string, candidate: string) => declared === candidate || (declared.startsWith('*.') &&
  candidate.split('.').slice(1).join('.') === declared.slice(2));
const sorted = <T>(records: T[]) => records.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));

export const inventoryV7Origins = (input: unknown, middlewareInput: unknown, proposedHost: string, expectedLegacyHost: string) => {
  const legacyHost = v7TrialHost.parse(expectedLegacyHost);
  const proposed = v7TrialHostExcluding(legacyHost).parse(proposedHost);
  const middlewares = middlewareList.parse(middlewareInput).items;
  const source = ingressList.parse(input).items.map(({ metadata: { namespace, name, annotations }, spec }) => {
    const ingressClass = spec.ingressClassName ?? null;
    const legacyClass = annotations['kubernetes.io/ingress.class'] ?? null;
    const entrypoints = (annotations[`${annotation}entrypoints`] ?? '').split(',').map((part) => part.trim()).filter(Boolean).sort();
    const configuredPriority = annotations[`${annotation}priority`];
    const priority = routePriority.safeParse(configuredPriority).data ?? null;
    const matcher = annotations[`${annotation}pathmatcher`] ?? null;
    const tlsMode = annotations[`${annotation}tls`] ?? null;
    const middleware = (annotations[`${annotation}middlewares`] ?? '').split(',').map((part) => part.trim()).filter(Boolean)
      .map((reference) => ({ reference, configuration: reference === a1Middleware ?
        stripPrefix.safeParse(middlewares.find((item) => item.metadata.namespace === 'ztab' && item.metadata.name === 'ztab-strip-prefix')?.spec).data ?? null : null }));
    const routes = spec.rules.flatMap(({ host, http }) => http?.paths.map((path) => ({ host: host ?? null, ...path })) ?? []);
    if (spec.defaultBackend) routes.push({ host: null, path: '/', pathType: 'ImplementationSpecific', backend: spec.defaultBackend });
    const standardHostless = routes.filter(({ host }) => host === null);
    // why: Traefik's implicit priority is the rule length; strict Prefix can expand to both Path and PathPrefix.
    const defaultPriorityBound = configuredPriority === undefined && matcher === null && ingressClass === 'traefik' && legacyClass === null &&
      standardHostless.length > 0 && standardHostless.every(({ path, pathType }) => pathType !== 'ImplementationSpecific' && defaultTraefikPath.test(path)) ?
      Math.max(...standardHostless.map(({ path }) => Buffer.byteLength(`(Path("${path}") || PathPrefix("${path}/"))`))) : null;
    return { namespace, name, ingressClass, legacyClass, entrypoints, priority, defaultPriorityBound, matcher, tlsMode, middleware,
      routes: sorted(routes), tls: sorted(spec.tls.map(({ hosts, secretName }) => ({ hosts: [...hosts].sort(), secretName: secretName ?? null }))) };
  });
  const fallback = source.find(({ namespace, name }) => namespace === 'ztab' && name === 'ztab');
  const expectedPaths = [['/ztab', 'Exact'], ['/ztab/', 'Prefix']] as const;
  const prefix = fallback?.middleware[0]?.configuration?.stripPrefix;
  const recognizesFallback = fallback && fallback.ingressClass === 'traefik' && fallback.legacyClass === null &&
    fallback.entrypoints.length === 0 && fallback.priority !== null && fallback.priority < planePriority && fallback.priority === 1000 &&
    fallback.matcher === null && fallback.tlsMode === null && fallback.tls.length === 0 && fallback.middleware.length === 1 &&
    prefix?.prefixes.length === 1 && prefix.prefixes[0] === '/ztab' && prefix.forceSlash === undefined &&
    fallback.routes.length === expectedPaths.length && expectedPaths.every(([path, pathType]) => fallback.routes.some((route) =>
      route.host === null && route.path === path && route.pathType === pathType && route.backend.service.name === 'ztab-server' &&
      'name' in route.backend.service.port && route.backend.service.port.name === 'http'));
  const legacy = { host: legacyHost, fallback: fallback ?? null, routes: sorted(source.filter(({ routes, tls }) =>
    routes.some(({ host }) => host === null || covers(host, legacyHost)) || tls.some(({ hosts }) => hosts.some((host) => covers(host, legacyHost)))) ) };
  const routes = sorted(source.filter((ingress) => {
    if (ingress.routes.some(({ host }) => host !== null && covers(host, proposed)) ||
      ingress.tls.some(({ hosts }) => hosts.some((host) => covers(host, proposed)))) return true;
    if (ingress.entrypoints.length && !ingress.entrypoints.includes(websecure)) return false;
    if (ingress.ingressClass !== null && ingress.ingressClass !== 'traefik' &&
      (ingress.legacyClass === null || ingress.legacyClass === ingress.ingressClass)) return false;
    if (!ingress.routes.some(({ host }) => host === null)) return false;
    if (ingress === fallback) return !recognizesFallback;
    const precedence = ingress.priority ?? ingress.defaultPriorityBound;
    return precedence === null || precedence >= planePriority;
  }));
  return { legacy, expectedA1Fallback: Boolean(recognizesFallback), proposed: { host: proposed, routes } };
};
