import { z } from 'zod';

import type { haFrameCodec} from '../../core/contract/v7-ha-wss.ts';
import {
  haCheckinIds, haFailureSchema, haFrameLane, haHostSchema, haInventoryKeySchema, haOps,
  haProjectionSchema, haStateSchema, haTimestampSchema, haVersionSchema, type HaFailure, type HaReply, type HaRequest, type HaState,
} from '../../core/contract/v7-ha-wss.ts';
import { v7SessionBindingSchema, v7SessionLimits, type V7SessionBinding } from '../../core/contract/v7-session.ts';
import { v7CanonicalBytes, v7DigestSchema } from '../../core/contract/v7-wire.ts';

const kib = 1024;
const providerId = z.int().min(1).max(2 ** 31 - 1);
const map = z.record(z.string(), z.unknown());
const peerSchema = z.strictObject({ name: z.hostname(), address: z.union([z.ipv4(), z.ipv6()]), port: z.int().min(1).max(65_535),
  ca: v7DigestSchema, spki: v7DigestSchema, profile: z.enum(['fixture', 'ha']) });
const configSchema = z.strictObject({ binding: v7SessionBindingSchema, peer: peerSchema, host: haHostSchema, watchTarget: z.boolean(),
  releaseOrigin: z.url({ protocol: /^https$/u }).refine((value) => new URL(value).origin === value),
  releasePrefix: z.string().regex(/^\/(?:[A-Za-z0-9._-]+\/)+$/u), inventory: z.array(haInventoryKeySchema).max(64),
}).refine(({ host, watchTarget, inventory }) => (!watchTarget || host === 'node-hub') && new Set(inventory).size === inventory.length);
const authorityLoss = z.enum(['authority_expired', 'authority_revoked', 'permission_denied']);
const currentSchema = z.union([z.literal('current'), authorityLoss]);
const reserveSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('reserved'), permit: v7DigestSchema, expiresAt: z.int().positive() }),
  z.strictObject({ status: z.literal('rejected'), code: haFailureSchema }),
]);
const rejected = (code: HaFailure) => ({ ok: false, code } as const);
const fault = (code: HaFailure) => { throw new HaFault(code); };
class HaFault extends Error {
  constructor(readonly code: HaFailure) { super(code); }
}
const failure = (cause: unknown, fallback: HaFailure): HaFailure => cause instanceof HaFault ? cause.code : fallback;
const parsed = <T>(schema: z.ZodType<T>, value: unknown): T => {
  const checked = schema.safeParse(value);
  return checked.success ? checked.data : fault('upstream_invalid');
};
const bytes = (value: string) => new TextEncoder().encode(value).byteLength;
const canonical = (value: unknown) => new TextDecoder().decode(v7CanonicalBytes(value));
const boundedText = (limit: number) => z.string().max(limit).refine((value) => bytes(value) <= limit);
const providerMap = (capacity: number) => map.refine((value) => Object.keys(value).length <= capacity);
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const inspectJson = (text: string) => {
  const stack: Set<string>[] = [];
  let previous = '';
  for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\]:,]|[^{}[\]:,"\s]+/gu)) {
    if (token === '{' || token === '[') {
      stack.push(new Set());
      if (stack.length > 16) fault('upstream_invalid');
    } else if (token === '}' || token === ']') stack.pop();
    else if (token === ':') {
      const key = parsed(z.string(), JSON.parse(previous));
      const keys = stack.at(-1);
      if (!keys || keys.has(key) || key === '__proto__') fault('upstream_invalid');
      keys?.add(key);
    } else if (/^-?\d/u.test(token) && !Number.isFinite(Number(token))) fault('upstream_invalid');
    previous = token;
  }
};
const wireSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('text'), bytes: z.instanceof(Uint8Array) }),
  z.strictObject({ kind: z.enum(['closed', 'timeout', 'overflow', 'binary']) }),
]);
const transportFailure = { closed: 'upstream_unavailable', timeout: 'deadline_exceeded', overflow: 'upstream_too_large', binary: 'upstream_invalid' } as const;
const packetSchema = z.looseObject({ id: providerId, type: z.enum(['result', 'event']) });
const resultSchema = z.discriminatedUnion('success', [
  z.object({ success: z.literal(true), result: z.unknown() }), z.object({ success: z.literal(false) }),
]);
const eventSchema = z.object({ event: z.unknown() });
const json = (data: Uint8Array, limit: number): unknown => {
  if (data.byteLength > limit) return fault('upstream_too_large');
  try {
    const text = decoder.decode(data);
    const value: unknown = JSON.parse(text);
    inspectJson(text);
    return value;
  } catch { return fault('upstream_invalid'); }
};

const configResult = z.object({ version: haVersionSchema, components: z.array(boundedText(128)).max(2048) });
const servicesResult = z.record(boundedText(128), z.record(boundedText(128), map)).refine((domains) => {
  const all = Object.values(domains);
  return all.length <= 256 && all.reduce((count, entry) => count + Object.keys(entry).length, 0) <= 4096;
});
const devicesResult = z.array(z.object({ id: boundedText(128).min(1), identifiers: z.array(z.tuple([boundedText(128), boundedText(256)])).max(32) })).max(4096);
const entitiesResult = z.array(z.object({ entity_id: boundedText(128), platform: boundedText(128), unique_id: boundedText(256),
  device_id: boundedText(128).nullable() })).max(8192);
const binarySuffix = ['alive', 't3_behind_target', 'fleet_sync_problem', 'on_ac', 'last_boot_unclean', 'watchdog_active', 'overloaded'];
const sensorSuffix = ['inventory_read_at', 't3_update', 'load_1m', 'memory_used_percent', 'cpu_busy_percent', 'swap_used_mb', 'battery_percent',
  'adapter_watts', 'uptime_hours', 'agent_processes', 'last_boot_at', 'pstore_files', 'overloaded_minutes_24h', 'disk_free_gb', 'disk_used_percent',
  'disk_fill_gb_per_day', 'disk_full_in_days'];
const fixedEntities = (host: string) => {
  const slug = host.replaceAll('-', '_');
  const sensors = host === 'node-portable' ? sensorSuffix : [...sensorSuffix, 'unclean_boot_notified'];
  return new Map<string, string>([...binarySuffix.map((key) => [`binary_sensor.${slug}_${key}`, `fleet_${slug}_${key}`] as const),
    ...sensors.map((key) => [`sensor.${slug}_${key}`, `fleet_${slug}_${key}`] as const)]);
};
const indexEntities = (value: unknown, config: z.infer<typeof configSchema>, device: string | null) => {
  const { host, inventory } = config;
  const slug = host.replaceAll('-', '_');
  const fixed = fixedEntities(host);
  const expected = new Map<string, string>(inventory.map((key) => [`sensor.${slug}_${key}_version`, key] as const));
  const rows = new Map<string, z.infer<typeof entitiesResult>[number]>();
  const keys: string[] = [];
  let nonFixedCount = 0;
  for (const row of parsed(entitiesResult, value)) {
    if (rows.has(row.entity_id)) fault('upstream_invalid');
    rows.set(row.entity_id, row);
    const ownDevice = device !== null && row.device_id === device;
    if (fixed.has(row.entity_id)) continue;
    if (ownDevice) nonFixedCount++;
    const key = expected.get(row.entity_id);
    if (key !== undefined) {
      if (!ownDevice || row.platform !== 'mqtt' || row.unique_id !== `fleet_${slug}_inv_${key}`) fault('upstream_invalid');
      keys.push(key);
    } else if (ownDevice && (row.unique_id.startsWith(`fleet_${slug}_inv_`) || (row.entity_id.startsWith(`sensor.${slug}_`) && row.entity_id.endsWith('_version')))) {
      fault('upstream_invalid');
    }
  }
  return { host, inventoryKeys: keys.sort(), nonFixedCount, fixed: Object.fromEntries([...fixed].map(([id, unique]) => {
    const row = rows.get(id);
    return [id, !row ? 'absent' : device !== null && row.device_id === device && row.platform === 'mqtt' && row.unique_id === unique ? 'owned' : 'mismatch'];
  })) };
};

const time = z.number().min(0).max(253_402_300_799);
const attrs = providerMap(256);
const stateDelta = z.strictObject({ s: boundedText(255).optional(), a: attrs.optional(), c: z.unknown().optional(), lc: time.optional(), lu: time.optional() });
const compressed = stateDelta.required({ s: true, a: true, lc: true });
const patch = z.strictObject({ '+': stateDelta.optional(), '-': z.strictObject({ a: z.array(boundedText(128)).max(256) }).optional() })
  .refine((value) => value['+'] !== undefined || value['-'] !== undefined);
const entityDelta = z.strictObject({ a: providerMap(3).optional(), c: providerMap(3).optional(), r: z.array(z.string()).max(3).optional() });
const checkin = z.enum(['Up to date', 'Installing', 'Problem', 'Waiting', 'unknown', 'unavailable']);
const alive = z.enum(['on', 'off', 'unknown', 'unavailable']);
const optionalTime = (value: unknown) => {
  const checked = haTimestampSchema.safeParse(value);
  return checked.success ? new Date(checked.data).toISOString() : undefined;
};
const checkinAttrs = (entityId: string, value: Record<string, unknown>, config: z.infer<typeof configSchema>): HaState['attrs'] => {
  const received = optionalTime(value['received_at']);
  const fresh = received === undefined ? {} : { received_at: received };
  if (entityId.startsWith('binary_sensor.')) {
    const mode = value['mode'];
    return mode === 'full' || mode === 'inventory' ? { ...fresh, mode } : fresh;
  }
  if (entityId !== 'sensor.fleet_t3_code_target_version') return {};
  const source = parsed(boundedText(200).pipe(z.url()), value['source']);
  const url = new URL(source);
  const read = optionalTime(value['read_at']);
  const published = optionalTime(value['published_at']);
  if (url.origin !== config.releaseOrigin || !url.pathname.startsWith(config.releasePrefix) || !/^[A-Za-z0-9._-]+$/u.test(url.pathname.slice(config.releasePrefix.length)) ||
    source !== `${url.origin}${url.pathname}` || value['host'] !== 'node-hub') fault('upstream_invalid');
  return { ...fresh, source, host: 'node-hub', ...(read ? { read_at: read } : {}), ...(published ? { published_at: published } : {}) };
};
const projectState = (entityId: string, state: unknown, lastUpdated: string, attributes: Record<string, unknown>, config: z.infer<typeof configSchema>) => {
  const stateType = entityId.startsWith('binary_sensor.') ? alive : entityId.endsWith('_t3_update') ? checkin : boundedText(255).regex(/^[A-Za-z0-9][A-Za-z0-9._+-]*$/u);
  const safeState = parsed(stateType, state);
  if (entityId === 'sensor.fleet_t3_code_target_version' && (safeState === 'unknown' || safeState === 'unavailable')) fault('upstream_invalid');
  return { entityId, state: safeState, lastUpdated, attrs: checkinAttrs(entityId, attributes, config) };
};
const utc = (seconds: number) => new Date(seconds * 1000).toISOString();
const eventChanges = (value: unknown, states: Map<string, HaState>, ids: readonly string[], initial: boolean, config: z.infer<typeof configSchema>) => {
  const { a, c, r } = parsed(entityDelta, value);
  const added = Object.entries(a ?? {});
  const changed = Object.entries(c ?? {});
  const removed = r ?? [];
  const touched = [...added.map(([id]) => id), ...changed.map(([id]) => id), ...removed];
  if (touched.some((id) => !ids.includes(id)) || new Set(touched).size !== touched.length ||
    (initial ? a === undefined || c !== undefined || r !== undefined : touched.length === 0)) fault('upstream_invalid');
  const changes = [];
  for (const [id, raw] of added) {
    if (states.has(id)) fault('upstream_invalid');
    const next = parsed(compressed, raw);
    const state = projectState(id, next.s, utc(next.lu ?? next.lc), next.a, config);
    states.set(id, state);
    changes.push({ kind: 'upsert', value: state } as const);
  }
  for (const [id, raw] of changed) {
    const prior = states.get(id) ?? fault('upstream_invalid');
    const { '+': plus, '-': minus } = parsed(patch, raw);
    const removedAttributes = new Set(minus?.a);
    const attributes = Object.fromEntries(Object.entries({ ...prior.attrs, ...plus?.a }).filter(([key]) => !removedAttributes.has(key)));
    if (Object.keys(plus?.a ?? {}).some((key) => removedAttributes.has(key))) fault('upstream_invalid');
    const updated = plus?.lu ?? plus?.lc;
    const state = projectState(id, plus?.s ?? prior.state, updated === undefined ? prior.lastUpdated : utc(updated), attributes, config);
    states.set(id, state);
    changes.push({ kind: 'upsert', value: state } as const);
  }
  for (const id of removed) {
    if (!states.delete(id)) fault('upstream_invalid');
    changes.push({ kind: 'remove', entityId: id } as const);
  }
  return changes;
};

const profiles = {
  [haOps.config]: { command: { type: 'get_config' }, reply: 256 * kib, ms: 10_000 },
  [haOps.services]: { command: { type: 'get_services' }, reply: 512 * kib, ms: 10_000 },
  [haOps.devices]: { command: { type: 'config/device_registry/list' }, reply: kib * kib, ms: 15_000 },
  [haOps.entities]: { command: { type: 'config/entity_registry/list' }, reply: 2 * kib * kib, ms: 15_000 },
  [haOps.watch]: { command: { type: 'subscribe_entities' }, reply: 32 * kib, ms: 5_000 },
  [haOps.unwatch]: { command: { type: 'unsubscribe_events' }, reply: kib, ms: 5_000 },
  [haOps.on]: { command: { type: 'call_service', domain: 'input_boolean', service: 'turn_on', target: { entity_id: 'input_boolean.ztab_z8m_canary' },
    service_data: {} }, reply: 4 * kib, ms: 10_000 },
  [haOps.off]: { command: { type: 'call_service', domain: 'input_boolean', service: 'turn_off', target: { entity_id: 'input_boolean.ztab_z8m_canary' },
    service_data: {} }, reply: 4 * kib, ms: 10_000 },
} as const;
const isWrite = (request: HaRequest) => request.op === haOps.on || request.op === haOps.off;

type Budget = { deadline: number; signal: AbortSignal };
type BoundedSocket = {
  receive: (bound: Budget & { maxBytes: number }) => Promise<unknown>;
  send: (bytes: Uint8Array, bound: Budget) => Promise<void>;
  close: () => void;
};
type Effect = { binding: V7SessionBinding; peer: z.infer<typeof peerSchema>; host: z.infer<typeof haHostSchema>; command: string; subscription: string | null;
  request: HaRequest; provider: object; deadline: number };
type CommandOutcome = { reply: HaReply; effect?: Effect; permit?: string; fatal?: HaFailure | undefined };
type Snapshot = { kind: 'rest_exact_snapshot'; states: (HaState | { entityId: string; missing: true })[] };
const fallbackSchema = z.array(z.union([haStateSchema, z.strictObject({ entityId: z.string(), missing: z.literal(true) })])).min(2).max(3);
type Ports = {
  clock: () => number;
  relay: Parameters<typeof haFrameLane>[2];
  codec: ReturnType<typeof haFrameCodec>;
  wss: { connect: (peer: Readonly<z.infer<typeof peerSchema>>, path: '/api/websocket', bound: Budget) => Promise<{ socket: BoundedSocket; peer: unknown }>;
    credential: () => string };
  authorization: {
    current: (binding: V7SessionBinding) => unknown;
    revoked: (binding: V7SessionBinding) => AbortSignal;
    reserve: (effect: Effect, signal: AbortSignal) => Promise<unknown>;
    valid: (effect: Effect, permit: string) => boolean;
    complete: (effect: Effect, permit: string, reply: HaReply, signal: AbortSignal) => Promise<void>;
    discardDelivery: (binding: V7SessionBinding) => void;
  };
  exactSnapshot: (request: { binding: V7SessionBinding; host: z.infer<typeof haHostSchema>; ids: readonly string[] }, bound: Budget) => Promise<unknown>;
};
type Watch = { command: string; subscription: string; id: number; initialBy: number; until: number; sequence: number; states: Map<string, HaState>;
  effect: Effect; permit: string };
const fallbackEligible = new Set<HaFailure>(['deadline_exceeded', 'upstream_unavailable', 'upstream_too_large', 'resubscribe_required']);

export const createHaWssSession = (input: unknown, ports: Ports) => {
  const config = configSchema.parse(input);
  const { binding, peer, host } = config;
  const { authorization } = ports;
  let floor = ports.clock();
  const ends = Math.min(binding.expiresAt, floor + 50_000);
  const lane = haFrameLane(binding, 'executor', ports.relay, ports.codec);
  const ids = haCheckinIds(host, config.watchTarget);
  const abort = new AbortController();
  let socket: BoundedSocket | undefined;
  let secret: string | undefined;
  let closed: HaFailure | undefined;
  let active = false;
  let nextId = 1;
  let dispatchedWrite = false;
  let watch: Watch | undefined;
  let watchTimer: ReturnType<typeof setTimeout> | undefined;
  const retiredIds = new Set<number>();
  const retiredSubscriptions = new Set<string>();
  let device: { id: string | null; until: number; effect: Effect; permit: string } | undefined;
  const commands = new Map<string, { key: string; reply: HaReply; effect?: Effect; permit?: string }>();
  const revocation = authorization.revoked(binding);
  const revoke = () => { close('authority_revoked'); };
  const clearWatch = () => { clearTimeout(watchTimer); watch = undefined; };
  const close = (code: HaFailure) => {
    if (closed) return;
    closed = code;
    clearTimeout(timer);
    revocation.removeEventListener('abort', revoke);
    commands.clear();
    clearWatch();
    device = undefined;
    secret = undefined;
    abort.abort();
    socket?.close();
    authorization.discardDelivery(binding);
  };
  const timer = setTimeout(() => { close('authority_expired'); }, Math.max(0, ends - floor));
  revocation.addEventListener('abort', revoke, { once: true });
  if (revocation.aborted) revoke();
  const now = () => {
    const value = ports.clock();
    if (!Number.isSafeInteger(value) || value < floor) return fault('authority_expired');
    floor = value;
    return value;
  };
  const authority = () => {
    if (now() >= ends) return fault('authority_expired');
    const checked = currentSchema.safeParse(authorization.current(binding));
    if (!checked.success) return fault('permission_denied');
    if (checked.data !== 'current') return fault(checked.data);
  };
  const guard = (effect?: Effect, permit?: string) => {
    if (closed) return fault(closed);
    authority();
    if (effect && permit && !authorization.valid(effect, permit)) return fault('authority_revoked');
  };
  const current = (effect?: Effect, permit?: string) => {
    guard(effect, permit);
    return true;
  };
  const budget = (deadline: number, signal = abort.signal): Budget => {
    const remaining = deadline - now();
    if (remaining <= 0) return fault('deadline_exceeded');
    return { deadline, signal: AbortSignal.any([signal, AbortSignal.timeout(remaining)]) };
  };
  const receive = async (target: BoundedSocket, maximum: number, deadline: number) => {
    const frame = parsed(wireSchema, await target.receive({ ...budget(deadline), maxBytes: maximum }));
    guard();
    if (frame.kind !== 'text') return fault(transportFailure[frame.kind]);
    if (now() >= deadline) return fault('deadline_exceeded');
    return { length: frame.bytes.byteLength, value: json(frame.bytes, maximum) };
  };
  const connect = async (deadline: number, effect: Effect, permit: string) => {
    if (socket) return socket;
    const readyBy = Math.min(deadline, now() + 3_000);
    const connection = await ports.wss.connect(Object.freeze({ ...peer }), '/api/websocket', budget(readyBy));
    if (closed) { connection.socket.close(); return fault(closed); }
    socket = connection.socket;
    const actual = peerSchema.safeParse(connection.peer);
    if (!actual.success || canonical(actual.data) !== canonical(peer)) return fault('permission_denied');
    parsed(z.object({ type: z.literal('auth_required') }), (await receive(socket, kib, deadline)).value);
    secret = z.string().min(1).max(2048).regex(/^[A-Za-z0-9._~-]+$/u).parse(ports.wss.credential());
    guard(effect, permit);
    await socket.send(v7CanonicalBytes({ type: 'auth', access_token: secret }), budget(deadline));
    const auth = parsed(z.object({ type: z.enum(['auth_ok', 'auth_invalid']) }), (await receive(socket, kib, deadline)).value);
    if (auth.type !== 'auth_ok') return fault('upstream_auth');
    guard(effect, permit);
    return socket;
  };
  const clean = (body: unknown, maximum: number) => {
    const text = canonical(body);
    if (bytes(text) > maximum) fault('upstream_too_large');
    if (secret && text.includes(secret)) fault('upstream_invalid');
  };
  const forwardEvent = async (id: number, value: unknown, size: number) => {
    if (retiredIds.has(id)) return;
    const observing = watch ?? fault('upstream_invalid');
    guard(observing.effect, observing.permit);
    if (id !== observing.id) fault('upstream_invalid');
    if (size > 32 * kib) fault('upstream_too_large');
    if (now() >= (observing.sequence === 0 ? observing.initialBy : observing.until)) fault('deadline_exceeded');
    const body = { kind: 'event', sequence: observing.sequence + 1, snapshot: observing.sequence === 0,
      changes: eventChanges(parsed(eventSchema, value).event, observing.states, ids, observing.sequence === 0, config) } as const;
    clean(body, 4 * kib);
    const sent = await lane.send(observing.command, observing.subscription, body, () => current(observing.effect, observing.permit));
    if (sent !== 'sent') fault(sent === 'refused' ? 'permission_denied' : sent);
    observing.sequence++;
  };
  const result = async (target: BoundedSocket, id: number, limit: number, deadline: number) => {
    for (let frames = 0; frames < v7SessionLimits.frames; frames++) {
      const { value, length } = await receive(target, watch ? Math.max(limit, 32 * kib) : limit, deadline);
      const packet = parsed(packetSchema, value);
      if (packet.type === 'event') { await forwardEvent(packet.id, packet, length); continue; }
      if (id !== packet.id) return fault('upstream_invalid');
      if (length > limit) return fault('upstream_too_large');
      const reply = parsed(resultSchema, packet);
      if (!reply.success) return fault('upstream_rejected');
      return reply.result;
    }
    return fault('resubscribe_required');
  };
  const projection = (effect: Effect, permit: string, value: unknown) => {
    const { request } = effect;
    switch (request.op) {
      case haOps.config: {
        const { version, components } = parsed(configResult, value);
        const [year = 0, month = 0] = version.split('.').map(Number);
        if (year < 2025 || (year === 2025 && month < 10)) return fault('unsupported_ha_version');
        if (!components.includes('mqtt')) return fault('mqtt_unavailable');
        return { version, mqttLoaded: true };
      }
      case haOps.services: {
        const services = parsed(servicesResult, value);
        if (!Object.hasOwn(services['mqtt'] ?? {}, 'publish')) return fault('mqtt_publish_missing');
        return { mqttPublish: true, notifyPresent: Object.hasOwn(services['notify'] ?? {}, 'mobile_app_fixture_phone') };
      }
      case haOps.devices: {
        const devices = parsed(devicesResult, value);
        const found = devices.flatMap(({ id, identifiers }) => identifiers.filter(([domain, name]) => domain === 'mqtt' && name === `fleet_${host}`).map(() => id));
        if (found.length > 1 || new Set(devices.map(({ id }) => id)).size !== devices.length) return fault('upstream_invalid');
        device = { id: found[0] ?? null, until: Math.min(now() + 15_000, ends), effect, permit };
        return { host, present: device.id !== null };
      }
      case haOps.entities: return indexEntities(value, config, device?.id ?? null);
      case haOps.watch: return { subscribed: true };
      case haOps.unwatch: return { closed: true };
      case haOps.on:
      case haOps.off: return { accepted: true };
    }
  };
  const compile = (request: HaRequest, subscription: string | null) => {
    if ('host' in request.input && request.input.host !== host) return fault('permission_denied');
    if (isWrite(request) && peer.profile !== 'fixture') return fault('permission_denied');
    const profile = profiles[request.op].command;
    if (request.op === haOps.watch) {
      if (watch) return fault('quota_exhausted');
      if (subscription !== null && retiredSubscriptions.has(subscription)) return fault('replay_conflict');
      return { ...profile, entity_ids: ids };
    }
    if (request.op === haOps.unwatch) {
      if (!watch || watch.subscription !== subscription) return fault('permission_denied');
      return { ...profile, subscription: watch.id };
    }
    if (request.op === haOps.entities && (!device || device.effect.request.mode !== request.mode || device.until <= now() ||
      !authorization.valid(device.effect, device.permit))) return fault('permission_denied');
    return profile;
  };
  const execute = async (command: string, subscription: string | null, request: HaRequest): Promise<CommandOutcome> => {
    const { ms, reply: maximum } = profiles[request.op];
    const deadline = Math.min(now() + ms, ends);
    const provider = compile(request, subscription);
    const effect = { binding, peer, host, command, subscription, request, provider, deadline };
    const reservation = reserveSchema.safeParse(await authorization.reserve(effect, budget(deadline).signal));
    if (!reservation.success) return { reply: rejected('permission_denied') };
    if (reservation.data.status === 'rejected') return { reply: rejected(reservation.data.code) };
    const { permit, expiresAt } = reservation.data;
    const by = Math.min(expiresAt, deadline);
    let dispatched = false;
    let reply: HaReply;
    let fatal: HaFailure | undefined;
    try {
      guard(effect, permit);
      const transport = await connect(by, effect, permit);
      guard(effect, permit);
      const id = nextId++;
      if (request.op === haOps.unwatch && watch) {
        retiredIds.add(watch.id);
        retiredSubscriptions.add(watch.subscription);
        clearWatch();
      }
      const bound = budget(by);
      const body = v7CanonicalBytes({ ...provider, id });
      dispatched = true;
      dispatchedWrite ||= isWrite(request);
      await transport.send(body, bound);
      const raw = await result(transport, id, maximum, by);
      if ((request.op === haOps.watch || request.op === haOps.unwatch) && raw !== null) fault('upstream_invalid');
      if (request.op === haOps.watch && subscription !== null) {
        const until = Math.min(now() + 30_000, ends, expiresAt);
        watch = { command, subscription, id, initialBy: by, until, sequence: 0, states: new Map(), effect, permit };
        watchTimer = setTimeout(() => { close('deadline_exceeded'); }, Math.max(0, until - now()));
      }
      const published = parsed(haProjectionSchema, { op: request.op, value: projection(effect, permit, raw) });
      if (request.op === haOps.entities) device = undefined;
      clean(published.value, request.op === haOps.entities ? 8 * kib : request.op === haOps.devices ? 512 : 256);
      reply = { ok: true, projection: published };
    } catch (cause) {
      const code = failure(cause, 'upstream_unavailable');
      const lost = authorityLoss.safeParse(code).success;
      const definite = code === 'upstream_rejected';
      reply = rejected(isWrite(request) && dispatched && !definite ? 'uncertain_outcome' : code);
      if (lost || !socket || request.op === haOps.unwatch || reply.code === 'uncertain_outcome' || code === 'upstream_auth' || code === 'upstream_invalid' ||
        fallbackEligible.has(code)) fatal = reply.code;
    }
    try { await authorization.complete(effect, permit, reply, AbortSignal.timeout(1_000)); }
    catch {
      const code = isWrite(request) && dispatched ? 'uncertain_outcome' : 'authority_revoked';
      return { reply: rejected(code), fatal: code };
    }
    return { reply, effect, permit, fatal };
  };
  const fallBack = async (observing: Watch, code: HaFailure): Promise<Snapshot | undefined> => {
    if (!fallbackEligible.has(code)) return undefined;
    const deadline = Math.min(now() + 10_000, ends);
    try {
      authority();
      if (!authorization.valid(observing.effect, observing.permit)) return undefined;
      const snapshot = parsed(fallbackSchema, await ports.exactSnapshot({ binding, host, ids: [...ids] }, budget(deadline, new AbortController().signal)));
      authority();
      if (!authorization.valid(observing.effect, observing.permit) || now() >= deadline || snapshot.length !== ids.length || new Set(snapshot.map(({ entityId }) => entityId)).size !== ids.length ||
        snapshot.some(({ entityId }) => !ids.includes(entityId))) return undefined;
      const states = snapshot.map((state) => 'missing' in state ? state : projectState(state.entityId, state.state, state.lastUpdated, state.attrs, config));
      return { kind: 'rest_exact_snapshot', states };
    } catch { return undefined; }
  };
  const terminate = async (code: HaFailure, readOnly: boolean) => {
    const observing = watch;
    const eligible = readOnly && !dispatchedWrite && observing && !(code === 'deadline_exceeded' && observing.sequence > 0);
    close(code);
    const snapshot = eligible ? await fallBack(observing, code) : undefined;
    return { status: 'closed', code, ...(snapshot ? { snapshot } : {}) } as const;
  };
  const run = async (events: boolean) => {
    if (closed) return { status: 'closed', code: closed } as const;
    if (active) return { status: 'busy' } as const;
    active = true;
    try {
      guard();
      if (events) {
        if (!watch || !socket) return { status: 'empty' } as const;
        const { value, length } = await receive(socket, 32 * kib, watch.sequence === 0 ? watch.initialBy : watch.until);
        const packet = parsed(packetSchema, value);
        if (packet.type !== 'event') return fault('upstream_invalid');
        await forwardEvent(packet.id, packet, length);
        return { status: 'processed' } as const;
      }
      const item = await lane.poll(current);
      if (item.status === 'terminal') return await terminate('resubscribe_required', false);
      if (item.status === 'resubscribe_required') return await terminate('resubscribe_required', true);
      if (item.status === 'empty') return item;
      const { command, subscription, payload } = item.message;
      if (payload.kind !== 'request') return fault('permission_denied');
      const request = payload.request;
      const key = canonical([subscription, request]);
      const prior = commands.get(command);
      let outcome: CommandOutcome;
      if (prior) outcome = prior.key === key ? prior : { reply: rejected('replay_conflict') };
      else if (commands.size >= 32) outcome = { reply: rejected('quota_exhausted') };
      else {
        outcome = await execute(command, subscription, request).catch((cause: unknown) => {
          const code = failure(cause, 'authority_revoked');
          return { reply: rejected(code), fatal: authorityLoss.safeParse(code).success && code !== 'permission_denied' ? code : undefined };
        });
        commands.set(command, { ...outcome, key });
      }
      const sent = await lane.send(command, subscription, { kind: 'reply', result: outcome.reply }, () => current(outcome.effect, outcome.permit));
      if (sent !== 'sent') return await terminate('resubscribe_required', sent === 'resubscribe_required' && !outcome.fatal);
      if ('fatal' in outcome && outcome.fatal) return await terminate(outcome.fatal, false);
      return { status: 'processed' } as const;
    } catch (cause) { return await terminate(failure(cause, 'upstream_unavailable'), events); }
    finally { active = false; }
  };
  return { step: () => run(false), nextEvent: () => run(true), close: () => { close('resubscribe_required'); } };
};
