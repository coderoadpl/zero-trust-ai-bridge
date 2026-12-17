import { createHash } from 'node:crypto';

import { z } from 'zod';

import { v7HaAutoCurrentSchema } from '#core/contract/v7-auto-read.ts';
import { v7HaFleetSelectors, v7HaProviderSchemas, v7HaReadOutcomeMatches, v7HaReadOutcomeSchema,
  v7HaReportEffectSchema, v7HaRestReadEffectSchema, v7HaWriteOutcomeSchema } from '#core/contract/v7-ha-fleet-rest.ts';
import { v7HaWriteCurrentSchema } from '#core/contract/v7-live-write.ts';
import { v7EffectDeadline, v7HaFixturePeerIdentitySchema, type V7EffectDeadline } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes, v7DigestSchema, v7Protocol } from '#core/contract/v7-wire.ts';
import { uncertainOutcome } from '#core/domain/errors.ts';
import { uuidSchema } from '#core/domain/primitives.ts';
import { err, ok } from '#core/domain/result.ts';

const schema = v7HaProviderSchemas;
const selectors = v7HaFleetSelectors;
const kib = 1024;
const providerMs = 10_000;
const connectMs = 3_000;
const sortedUnique = (values: string[]) => new Set(values).size === values.length;
const boundedList = <T extends z.ZodType>(item: T, max: number) => z.array(item).max(max);
const webhook = z.string().regex(/^[A-Za-z0-9_-]{16,128}$/u);
const route = z.strictObject({ host: schema.host, agent: uuidSchema, webhook,
  fixedOwned: boundedList(schema.entityId, 25).refine(sortedUnique), inventory: boundedList(schema.componentKey, 64).refine(sortedUnique),
  inventoryOwned: boundedList(schema.componentKey, 64).refine(sortedUnique) }).refine((value) =>
  value.fixedOwned.every((id) => selectors.fixedIds(value.host).includes(id)) &&
  value.inventoryOwned.every((key) => value.inventory.includes(key)));
const policy = z.strictObject({ peer: v7HaFixturePeerIdentitySchema, policy: v7DigestSchema,
  routes: boundedList(route, selectors.hosts.length).refine((values) => sortedUnique(values.map((value) => value.host))),
  targetAllowed: z.boolean(), bearer: z.string().regex(/^[A-Za-z0-9._~-]{16,4096}$/u) });
const coordinates = z.strictObject({ grant: v7DigestSchema, job: v7DigestSchema, nonce: v7DigestSchema });
const readBinding = v7HaAutoCurrentSchema.shape.binding;
const writeBinding = v7HaWriteCurrentSchema.shape.binding;
type ReadBinding = z.infer<typeof readBinding>;
type WriteBinding = z.infer<typeof writeBinding>;
type Coordinates = Readonly<z.infer<typeof coordinates>>;
type Peer = Readonly<z.infer<typeof v7HaFixturePeerIdentitySchema>>;
type ReadEffect = z.infer<typeof v7HaRestReadEffectSchema>;
type ReadOutcome = z.infer<typeof v7HaReadOutcomeSchema>;
type WriteOutcome = z.infer<typeof v7HaWriteOutcomeSchema>;
type Response = z.infer<typeof reply>;
type Get = Readonly<{ method: 'GET'; path: string; accept: 'application/json'; encoding: 'identity'; authorization: string; responseLimit: number }>;
type Post = Readonly<{ method: 'POST'; path: string; accept: 'application/json'; encoding: 'identity'; contentType: 'application/json'; body: Uint8Array; responseLimit: number }>;
type Connection = {
  peer: unknown;
  read: (request: Get, signal: AbortSignal) => Promise<unknown>;
  compareAndPost: (request: Post, precondition: Readonly<{ host: z.infer<typeof schema.host>; mapping: string; stateDigest: string }>, signal: AbortSignal) => Promise<unknown>;
  close: () => void;
};
type Ports = {
  now: () => number;
  current: (binding: ReadBinding | WriteBinding, request: Coordinates, signal: AbortSignal) => Promise<'current' | 'revoked' | 'expired'>;
  connectPinned: (peer: Peer, signal: AbortSignal) => Promise<Connection | 'wrong-peer'>;
};

const reply = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('http'), status: z.int().min(100).max(599), body: z.instanceof(Uint8Array), encoding: z.enum(['identity', 'other']) }),
  z.strictObject({ kind: z.literal('too-large') }),
  z.strictObject({ kind: z.literal('state-mismatch') }),
]);
const digest = (value: unknown) => createHash('sha256').update(v7CanonicalBytes(value)).digest('base64url');
const same = (left: unknown, right: unknown) => digest(left) === digest(right);
const failure = <T extends Extract<ReadOutcome, { status: 'failed' }>['code']>(code: T) => ({ status: 'failed', code } as const);
const invalid = () => failure('upstream_invalid');
const denied = () => failure('permission_denied');
const pass = <T>(projection: T) => ({ status: 'ok', projection } as const);
const caps = {
  'ha.rest.preflight-config.v1': { response: 256 * kib, output: 256 },
  'ha.rest.preflight-services.v1': { response: 512 * kib, output: 256 },
  'ha.rest.ingest-status.v1': { response: 128 * kib, output: 256 },
  'ha.rest.state-get.v1': { response: 16 * kib, output: kib },
};
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const structural = (text: string) => {
  const tokens = /"(?:[^"\\]|\\.)*"|[{}[\]:,]|[^\s{}[\]:,"]+/gu;
  const levels: (Set<string> | null)[] = [];
  let previous = '';
  for (const [token] of text.matchAll(tokens)) {
    if (token === '{' || token === '[') {
      levels.push(token === '{' ? new Set() : null);
      if (levels.length > 16) return false;
    } else if (token === '}' || token === ']') levels.pop();
    else if (token === ':') {
      const level = levels.at(-1);
      const key = z.string().parse(JSON.parse(previous));
      if (!level || level.has(key)) return false;
      level.add(key);
    }
    previous = token;
  }
  return true;
};
const document = (bytes: Uint8Array): { data: unknown } | undefined => {
  if (bytes.byteLength === 0) return undefined;
  try {
    const text = decoder.decode(bytes);
    const data: unknown = JSON.parse(text);
    return structural(text) ? { data } : undefined;
  } catch {
    return undefined;
  }
};
const httpFailure = (status: number): ReadOutcome => status === 401 || status === 403
  ? { status: 'failed', code: 'upstream_auth', upstreamStatus: status }
  : status === 503 ? failure('upstream_unavailable') : { status: 'failed', code: 'upstream_http', upstreamStatus: status };
const responseFailure = (value: Response, cap: number) => {
  if (value.kind === 'state-mismatch') return denied();
  if (value.kind === 'too-large' || value.body.byteLength > cap) return failure('upstream_too_large');
  return value.encoding === 'identity' ? undefined : invalid();
};
const projectConfig = (data: unknown): ReadOutcome => {
  const raw = z.object({ version: schema.haVersion, components: z.array(z.unknown()) }).safeParse(data);
  if (!raw.success) return invalid();
  if (raw.data.components.length > 2048) return failure('upstream_too_large');
  const components = schema.components.safeParse(raw.data.components);
  if (!components.success) return invalid();
  const [major = 0, minor = 0] = raw.data.version.split('.').map(Number);
  if (major < 2025 || (major === 2025 && minor < 10)) return failure('unsupported_ha_version');
  if (!components.data.includes('mqtt')) return failure('mqtt_unavailable');
  return pass({ version: raw.data.version, mqttLoaded: true });
};
const entries = z.array(z.object({ domain: z.string(), services: z.record(z.string(), z.record(z.string(), z.unknown())) }));
const projectServices = (data: unknown): ReadOutcome => {
  const parsed = entries.safeParse(data);
  if (!parsed.success) return invalid();
  if (parsed.data.length > 256 || parsed.data.reduce((total, row) => total + Object.keys(row.services).length, 0) > 4096)
    return failure('upstream_too_large');
  if (!sortedUnique(parsed.data.map((row) => row.domain))) return invalid();
  if (!parsed.data.some((row) => row.domain === 'mqtt' && Object.hasOwn(row.services, 'publish'))) return failure('mqtt_publish_missing');
  return pass({ mqttPublish: true, notifyPresent: parsed.data.some((row) => row.domain === 'notify' &&
    Object.hasOwn(row.services, 'mobile_app_fixture_phone')) });
};
const rawIngest = z.object({ triggers: z.array(z.record(z.string(), z.unknown())).optional(),
  trigger: z.array(z.record(z.string(), z.unknown())).optional() });
const countedTrigger = z.object({ webhook_id: z.string(), local_only: z.boolean().optional() });
const projectIngest = (data: unknown): ReadOutcome => {
  const parsed = rawIngest.safeParse(data);
  if (!parsed.success || (parsed.data.triggers !== undefined && parsed.data.trigger !== undefined)) return invalid();
  const triggers = parsed.data.triggers ?? parsed.data.trigger ?? [];
  if (triggers.length > 16) return failure('upstream_too_large');
  const counted = z.array(countedTrigger).safeParse(triggers.filter((row) => typeof row.webhook_id === 'string'));
  if (!counted.success) return invalid();
  return pass({ upstreamStatus: 200, triggerCount: counted.data.length,
    localOnly: counted.data.length === 0 ? null : counted.data.every((row) => row.local_only !== false) });
};
const normalize = (value: unknown) => {
  const time = schema.timestamp.safeParse(value);
  if (!time.success) return undefined;
  const date = new Date(time.data);
  return Number.isFinite(date.getTime()) ? date.toISOString() : undefined;
};
const optional = (name: string, value: string | undefined) => value === undefined ? {} : { [name]: value };
const pick = <T>(shape: z.ZodType<T>, value: unknown) => {
  const parsed = shape.safeParse(value);
  return parsed.success ? parsed.data : undefined;
};
const rawState = z.object({ entity_id: schema.entityId, state: schema.plainState,
  last_updated: schema.timestamp, attributes: z.record(z.string(), z.unknown()) });
const stateAttrs = (host: z.infer<typeof schema.host>, id: string, attrs: Record<string, unknown>) => {
  if (id === selectors.aliveId(host)) return { ...optional('received_at', normalize(attrs.received_at)), ...optional('mode', pick(schema.mode, attrs.mode)) };
  if (id !== selectors.fleetTarget) return {};
  return { host: attrs.host, ...optional('received_at', normalize(attrs.received_at)), ...optional('read_at', normalize(attrs.read_at)),
    ...optional('published_at', normalize(attrs.published_at)), ...optional('source', pick(schema.releaseSource, attrs.source)) };
};
const project = (effect: ReadEffect, value: Extract<Response, { kind: 'http' }>): unknown => {
  if (value.status === 404) {
    if (effect.profile === 'ha.rest.state-get.v1') return pass({ upstreamStatus: 404, entityId: effect.args.entityId, missing: true });
    if (effect.profile === 'ha.rest.ingest-status.v1') return pass({ upstreamStatus: 404, triggerCount: 0, localOnly: null });
  }
  if (value.status !== 200) return httpFailure(value.status);
  const decoded = document(value.body);
  if (!decoded) return invalid();
  switch (effect.profile) {
    case 'ha.rest.preflight-config.v1': return projectConfig(decoded.data);
    case 'ha.rest.preflight-services.v1': return projectServices(decoded.data);
    case 'ha.rest.ingest-status.v1': return projectIngest(decoded.data);
    case 'ha.rest.state-get.v1': {
      const row = rawState.safeParse(decoded.data);
      if (!row.success || row.data.entity_id !== effect.args.entityId) return invalid();
      const { entity_id: id, state, last_updated, attributes } = row.data;
      return pass({ upstreamStatus: 200, entityId: id, state, lastUpdated: normalize(last_updated), attrs: stateAttrs(effect.args.host, id, attributes) });
    }
  }
};
const bounded = async <T>(signal: AbortSignal, start: () => Promise<T>) => {
  signal.throwIfAborted();
  let rejectDeadline: (reason: Error) => void;
  const expired = new Promise<never>((_resolve, reject) => { rejectDeadline = reject; });
  const abort = () => { rejectDeadline(new Error('HA transport deadline')); };
  signal.addEventListener('abort', abort, { once: true });
  try { return await Promise.race([expired, start()]); }
  finally { signal.removeEventListener('abort', abort); }
};
const spellings = (secret: string) => {
  const bytes = Buffer.from(secret);
  return [secret, bytes.toString('base64'), bytes.toString('base64url')];
};
const decodePercent = (text: string) => text.replace(/%([a-f0-9]{2})/giu, (_literal, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));

export const createV7HaFleetRest = (input: unknown, dependencies: Ports) => {
  const checked = policy.safeParse(input);
  if (!checked.success) return err(denied());
  const local = checked.data;
  const ports = { ...dependencies };
  const peer = Object.freeze(local.peer);
  const mappings = new Map(local.routes.map((entry) => [entry.host, { ...entry, pin: digest({ host: entry.host, agent: entry.agent, webhook: entry.webhook }) }]));
  const manifest = digest({ policy: local.policy, peer, targetAllowed: local.targetAllowed,
    routes: local.routes.map(({ host, agent, fixedOwned, inventory, inventoryOwned }) => ({ host, agent, fixedOwned, inventory, inventoryOwned, pin: mappings.get(host)?.pin })) });
  const secrets = [local.bearer, ...local.routes.map((entry) => entry.webhook)].flatMap(spellings);
  const stateAllowed = ({ args: { host, entityId } }: Extract<ReadEffect, { profile: 'ha.rest.state-get.v1' }>) => {
    const entry = mappings.get(host);
    if (!entry) return false;
    if (entityId === selectors.fleetTarget) return local.targetAllowed && host === 'node-hub';
    return entry.fixedOwned.includes(entityId) || entry.inventoryOwned.some((key) => selectors.inventoryId(host, key) === entityId);
  };
  const allowedRead = (binding: ReadBinding, effect: ReadEffect) => {
    if (effect.profile === 'ha.rest.state-get.v1' && !stateAllowed(effect)) return false;
    if (binding.purpose === 'verify') return !('host' in effect.args) || mappings.has(effect.args.host);
    if (effect.profile !== 'ha.rest.state-get.v1' || mappings.get(effect.args.host)?.agent !== binding.agent) return false;
    return [selectors.aliveId(effect.args.host), selectors.updateId(effect.args.host), selectors.fleetTarget].includes(effect.args.entityId);
  };
  const send = async (binding: ReadBinding | WriteBinding, request: Coordinates, deadline: V7EffectDeadline,
    exchange: (connection: Connection, signal: AbortSignal) => Promise<unknown>) => {
    const remaining = deadline.at - ports.now();
    if (!Number.isSafeInteger(remaining) || remaining <= 0) return { failure: failure('deadline_exceeded') };
    const signal = AbortSignal.timeout(Math.min(providerMs, remaining));
    const current = async () => {
      const status = await bounded(signal, () => ports.current(binding, request, signal));
      if (signal.aborted || ports.now() >= deadline.at) return failure('deadline_exceeded');
      if (status === 'current') return undefined;
      return failure(status === 'expired' ? 'authority_expired' : 'authority_revoked');
    };
    let connection: Connection | undefined;
    const exchangeState = { issuing: false };
    let connectSignal = signal;
    try {
      const admitted = await current();
      if (admitted) return { failure: admitted };
      connectSignal = AbortSignal.any([signal, AbortSignal.timeout(connectMs)]);
      const connected = await bounded(connectSignal, async () => {
        const candidate = await ports.connectPinned(peer, connectSignal);
        if (connectSignal.aborted && candidate !== 'wrong-peer') candidate.close();
        connectSignal.throwIfAborted();
        return candidate;
      });
      if (connected === 'wrong-peer') return { failure: denied() };
      connection = connected;
      const actual = v7HaFixturePeerIdentitySchema.safeParse(connection.peer);
      if (!actual.success || !same(actual.data, peer)) return { failure: denied() };
      const dispatch = await current();
      if (dispatch) return { failure: dispatch };
      const verified = connection;
      const raw = await bounded(signal, () => { exchangeState.issuing = true; return exchange(verified, signal); });
      const release = await current();
      const response = reply.safeParse(raw);
      if (release || !response.success) {
        return binding.mode === 'live-write' ? { uncertain: true } : { failure: release ?? invalid() };
      }
      return { response: response.data };
    } catch {
      if (exchangeState.issuing && binding.mode === 'live-write') return { uncertain: true };
      return { failure: failure(connectSignal.aborted || signal.aborted ? 'deadline_exceeded' : 'upstream_unavailable') };
    } finally {
      connection?.close();
    }
  };
  const pinned = (binding: ReadBinding | WriteBinding) => binding.policy === local.policy && binding.effect.manifest === manifest && same(binding.effect.peer, peer);
  const read = async (binding: ReadBinding, deadline: V7EffectDeadline, request: Coordinates) => {
    const verified = readBinding.safeParse(binding);
    const reservation = coordinates.safeParse(request);
    if (!verified.success || !reservation.success) return ok<ReadOutcome>(failure('invalid_input'));
    const parsed = v7HaRestReadEffectSchema.safeParse(verified.data.effect);
    if (!parsed.success) return ok<ReadOutcome>(failure('unsupported_operation'));
    const effect = parsed.data;
    if (!pinned(verified.data) || !allowedRead(verified.data, effect)) return ok<ReadOutcome>(denied());
    const cap = caps[effect.profile];
    const received = await send(verified.data, reservation.data, deadline, (connection, signal) => connection.read({
      method: 'GET', path: effect.path, accept: 'application/json', encoding: 'identity', authorization: `Bearer ${local.bearer}`, responseLimit: cap.response,
    }, signal));
    if (!received.response) return ok<ReadOutcome>(received.failure ?? invalid());
    const problem = responseFailure(received.response, cap.response);
    if (problem) return ok<ReadOutcome>(problem);
    if (received.response.kind !== 'http') return ok<ReadOutcome>(invalid());
    const outcome = v7HaReadOutcomeSchema.safeParse(project(effect, received.response));
    if (!outcome.success || !v7HaReadOutcomeMatches(effect, outcome.data)) return ok<ReadOutcome>(invalid());
    if (outcome.data.status === 'failed') return ok(outcome.data);
    const projected = v7CanonicalBytes(outcome.data.projection);
    if (projected.byteLength > cap.output) return ok<ReadOutcome>(failure('upstream_too_large'));
    const text = decoder.decode(projected);
    const decoded = decodePercent(text);
    const candidates = [text, decoded, decodePercent(decoded)];
    return ok<ReadOutcome>(candidates.some((candidate) => secrets.some((value) => candidate.includes(value))) ? invalid() : outcome.data);
  };
  const write = async (binding: WriteBinding, deadline: V7EffectDeadline, request: Coordinates) => {
    const verified = writeBinding.safeParse(binding);
    const reservation = coordinates.safeParse(request);
    if (!verified.success || !reservation.success || reservation.data.grant !== verified.data.grant) return ok<WriteOutcome>(failure('invalid_input'));
    const parsed = v7HaReportEffectSchema.safeParse(verified.data.effect);
    if (!parsed.success) return ok<WriteOutcome>(failure('unsupported_operation'));
    const effect = parsed.data;
    const host = effect.body.host;
    const target = mappings.get(host);
    if (!pinned(verified.data) || !target || target.agent !== verified.data.agent || target.pin !== effect.mapping) return ok<WriteOutcome>(denied());
    const bytes = v7CanonicalBytes(effect.body);
    if (bytes.byteLength > 64 * kib || effect.bodyDigest !== digest([v7Protocol, 'live-write-body', effect.body])) return ok<WriteOutcome>(failure('invalid_input'));
    const precondition = Object.freeze({ host, mapping: target.pin, stateDigest: effect.stateDigest });
    const received = await send(verified.data, reservation.data, deadline, (connection, signal) => connection.compareAndPost({
      method: 'POST', path: `/api/webhook/${target.webhook}`, accept: 'application/json', encoding: 'identity', contentType: 'application/json',
      body: bytes, responseLimit: kib,
    }, precondition, signal));
    const uncertain = () => err(uncertainOutcome('HA fixture report outcome cannot be confirmed'));
    if (!received.response) return received.uncertain ? uncertain() : ok<WriteOutcome>(received.failure ?? invalid());
    if (received.response.kind === 'state-mismatch') return ok<WriteOutcome>(denied());
    if (received.response.kind !== 'http' || responseFailure(received.response, kib)) return uncertain();
    if (received.response.status >= 500) return uncertain();
    if (received.response.status !== 200) return ok<WriteOutcome>(v7HaWriteOutcomeSchema.parse(httpFailure(received.response.status)));
    return ok<WriteOutcome>(pass({ upstreamStatus: 200, accepted: true }));
  };
  const createPass = (plan: unknown, dispatch: ReservedRead) => createV7HaRestPass(plan, ports.now, dispatch, (selected) => {
    if (!selected.reads.every((effect) => effect.manifest === manifest && same(effect.peer, peer) &&
      (effect.profile !== 'ha.rest.state-get.v1' || stateAllowed(effect)))) return false;
    if (selected.purpose === 'rest-exact-snapshot') return true;
    const expected = new Set(['/api/config', '/api/services']);
    for (const host of selected.hosts) {
      const entry = mappings.get(host);
      if (!entry) return false;
      expected.add(selectors.ingestPath(host));
      for (const id of selectors.fixedIds(host)) expected.add(selectors.statePath(id));
      for (const key of entry.inventory) expected.add(selectors.statePath(selectors.inventoryId(host, key)));
    }
    if (selected.includeTarget) {
      if (!local.targetAllowed || !selected.hosts.includes('node-hub')) return false;
      expected.add(selectors.statePath(selectors.fleetTarget));
    }
    return selected.reads.length === expected.size && selected.reads.every((effect) => expected.has(effect.path));
  });
  return ok({ manifest, mapping: (host: z.infer<typeof schema.host>) => mappings.get(host)?.pin, read, write, createPass });
};

const passPlan = z.discriminatedUnion('purpose', [
  z.strictObject({ purpose: z.literal('verify'), reads: z.array(v7HaRestReadEffectSchema).min(1).max(452),
    hosts: z.array(schema.host).min(1).max(5).refine(sortedUnique), includeTarget: z.boolean() }),
  z.strictObject({ purpose: z.literal('rest-exact-snapshot'), reads: z.array(v7HaRestReadEffectSchema).min(2).max(3),
    host: schema.host, closesBecause: z.enum(['missing_snapshot_deadline', 'lost_read_stream', 'resubscribe_required', 'read_over_limit']),
    previousReceivedAt: schema.timestamp }),
]);
type PassPlan = z.infer<typeof passPlan>;
type ReadProjection = Extract<ReadOutcome, { status: 'ok' }>['projection'];
const checkin = (value: ReadProjection, host: z.infer<typeof schema.host>, baseline: string) => 'entityId' in value &&
  value.entityId === selectors.aliveId(host) && value.upstreamStatus === 200 && value.state === 'on' &&
  'received_at' in value.attrs && value.attrs.received_at !== undefined && Date.parse(value.attrs.received_at) > Date.parse(baseline);
const healthy = (effect: ReadEffect, value: ReadProjection) => {
  if ('entityId' in value) return value.upstreamStatus === 200 && value.state !== 'unavailable';
  if ('triggerCount' in value) return effect.profile === 'ha.rest.ingest-status.v1' && value.upstreamStatus === 200 &&
    value.triggerCount === 1 && value.localOnly === (effect.args.host !== 'node-portable');
  return true;
};
const withinPassScope = (plan: PassPlan) => {
  const { reads } = plan;
  if (!sortedUnique(reads.map((effect) => effect.path))) return false;
  if (plan.purpose === 'verify') return reads.filter((effect) => effect.profile === 'ha.rest.state-get.v1').length <= 445;
  const { host } = plan;
  const ids = reads.flatMap((effect) => effect.profile === 'ha.rest.state-get.v1' && effect.args.host === host ? [effect.args.entityId] : []);
  return ids.length === reads.length && ids.includes(selectors.aliveId(host)) && ids.includes(selectors.updateId(host)) &&
    (ids.length === 2 || (host === 'node-hub' && ids.includes(selectors.fleetTarget)));
};

type ReservedRead = (effect: ReadEffect, purpose: PassPlan['purpose'], deadline: V7EffectDeadline, signal: AbortSignal) => Promise<ReadOutcome>;
const createV7HaRestPass = (input: unknown, now: () => number, dispatchReserved: ReservedRead, pinned: (plan: PassPlan) => boolean) => {
  const checked = passPlan.safeParse(input);
  if (!checked.success || !withinPassScope(checked.data) || !pinned(checked.data)) return err(failure('invalid_input'));
  const plan = checked.data;
  let started = false;
  return ok(async (deadline: V7EffectDeadline) => {
    if (started) return err(failure('replay_conflict'));
    started = true;
    const fallback = plan.purpose === 'rest-exact-snapshot';
    const begin = now();
    const budget = v7EffectDeadline(begin + (fallback ? 10_000 : 90_000), deadline.at);
    if (!Number.isSafeInteger(begin) || begin >= budget.at) return err(failure('deadline_exceeded'));
    const signal = AbortSignal.timeout(budget.at - begin);
    const width = fallback ? 3 : 8;
    const projections: ReadProjection[] = [];
    try {
      for (let index = 0; index < plan.reads.length; index += width) {
        if (now() >= budget.at) return err(failure('deadline_exceeded'));
        const batch = await bounded(signal, () => Promise.all(plan.reads.slice(index, index + width).map(async (effect) => {
          const parsed = v7HaReadOutcomeSchema.safeParse(await dispatchReserved(effect, plan.purpose, budget, signal));
          if (!parsed.success || !v7HaReadOutcomeMatches(effect, parsed.data)) return err(invalid());
          if (parsed.data.status === 'failed') return err(parsed.data);
          return healthy(effect, parsed.data.projection) ? ok(parsed.data.projection) : err(invalid());
        })));
        for (const result of batch) {
          if (!result.ok) return result;
          projections.push(result.value);
        }
      }
      if (now() >= budget.at) return err(failure('deadline_exceeded'));
      if (plan.purpose === 'rest-exact-snapshot' && !projections.some((value) => checkin(value, plan.host, plan.previousReceivedAt))) return err(invalid());
      return ok({ evidence: fallback ? 'rest_exact_snapshot' : 'verify', projections });
    } catch { return err(failure(signal.aborted ? 'deadline_exceeded' : 'upstream_unavailable')); }
  });
};
