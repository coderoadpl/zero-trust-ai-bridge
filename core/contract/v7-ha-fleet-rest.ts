import { z } from 'zod';

import { uuidSchema } from '../domain/primitives.ts';
import { v7HaFixturePeerIdentitySchema } from './v7-scoped-read.ts';
import { v7DigestSchema } from './v7-wire.ts';

const byteLength = (text: string) => new TextEncoder().encode(text).byteLength;
const text = (max: number, min = 0) => z.string().min(min).max(max).refine((value) => byteLength(value) <= max);
const timestamp = z.string().max(40).regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u)
  .pipe(z.iso.datetime({ offset: true }));
const utc = z.iso.datetime({ precision: 3 });
const host = z.enum(['node-hub', 'node-exec', 'node-research', 'node-build', 'node-portable']);
const sourceHost = z.literal('node-hub');
const componentKey = z.string().max(40).regex(/^[a-z0-9]+(?:_[a-z0-9]+)*$/u);
const entityId = z.string().max(128).regex(/^(?:sensor|binary_sensor)\.[a-z0-9]+(?:_[a-z0-9]+)*$/u);
const releasePrefix = 'https://github.com/fixture-org/fixture-repo/releases/tag/';
const releaseSource = text(200).refine((value) => value.startsWith(releasePrefix) &&
  /^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(value.slice(releasePrefix.length)));
const version = text(64, 1);
const haVersion = z.string().max(20).regex(/^\d{1,6}\.\d{1,6}\.\d{1,6}$/u);
const measurement = z.number().nonnegative().nullable();
const percent = z.number().min(0).max(100).nullable();
const count = z.int().min(0).max(2 ** 31 - 1).nullable();
const uniqueSorted = (values: string[]) => values.every((key, index) => index === 0 || key > (values[index - 1] ?? ''));
const details = z.record(componentKey, text(200)).refine((value) => Object.keys(value).length <= 12);
const inventory = z.strictObject({ read_at: timestamp, components: z.record(componentKey, z.strictObject({
  label: text(64, 1), version, kind: z.enum(['t3', 'harness', 'toolchain', 'system', 'service']), detail: text(200).optional(),
})).refine((value) => Object.keys(value).length <= 64), fleet_sync_status: z.strictObject({
  links_ok: z.boolean(), pull_ok: z.boolean(), pull_at: timestamp.nullable(),
  skills: z.string().regex(/^[0-9a-f]{12}$/u).nullable(), hooks: z.string().regex(/^[0-9a-f]{12}$/u).nullable(),
}).optional() });
const install = z.strictObject({ running: z.boolean(), interrupted: z.boolean(), last: z.strictObject({
  result: z.enum(['installed', 'locked', 'failed', 'rolled-back', 'refused', 'rejected', 'recovered', 'return-failed']),
  target: version.nullable(), after: version.nullable(), endedAt: timestamp.nullable(), reason: text(200).optional(),
}).nullable() }).refine(({ running, interrupted }) => !(running && interrupted));
const report = z.strictObject({
  host, mode: z.literal('full'), load_1m: measurement, memory_used_percent: percent, swap_used_mb: measurement,
  on_ac: z.boolean(), battery_percent: percent, adapter_watts: measurement, uptime_hours: measurement, agent_processes: count,
  last_boot_at: timestamp, last_boot_unclean: z.boolean().nullable(), pstore_files: count, watchdog_active: z.boolean(),
  details: z.strictObject({ last_boot_unclean: text(200), pstore_files: details, watchdog_active: details }),
  cpu_busy_percent: percent, overloaded: z.boolean().nullable(), overloaded_minutes_24h: z.int().min(0).max(1440),
  disk_free_gb: measurement, disk_used_percent: percent, disk_fill_gb_per_day: z.number().nullable(), disk_full_in_days: measurement,
  inventory, announce: z.boolean(), removed: z.array(componentKey).max(64).refine(uniqueSorted),
  t3_target: z.strictObject({ version, read_at: timestamp, published_at: timestamp, source: releaseSource }).optional(),
  t3_install: install.optional(),
}).refine((value) => (!value.t3_target || sourceHost.safeParse(value.host).success) &&
  (value.announce || value.removed.length === 0) && value.removed.every((key) => !Object.hasOwn(value.inventory.components, key)));

const slug = (value: z.infer<typeof host>) => value.replaceAll('-', '_');
const fleetTarget = 'sensor.fleet_t3_code_target_version';
const aliveId = (value: z.infer<typeof host>) => `binary_sensor.${slug(value)}_alive`;
const updateId = (value: z.infer<typeof host>) => `sensor.${slug(value)}_t3_update`;
const fixedIds = (value: z.infer<typeof host>) => [
  ...['alive', 't3_behind_target', 'fleet_sync_problem', 'on_ac', 'last_boot_unclean', 'watchdog_active', 'overloaded']
    .map((name) => `binary_sensor.${slug(value)}_${name}`),
  ...['inventory_read_at', 't3_update', 'load_1m', 'memory_used_percent', 'cpu_busy_percent', 'swap_used_mb', 'battery_percent',
    'adapter_watts', 'uptime_hours', 'agent_processes', 'last_boot_at', 'pstore_files', 'overloaded_minutes_24h', 'disk_free_gb',
    'disk_used_percent', 'disk_fill_gb_per_day', 'disk_full_in_days', ...(value === 'node-portable' ? [] : ['unclean_boot_notified'])]
    .map((name) => `sensor.${slug(value)}_${name}`),
];
const inventoryId = (value: z.infer<typeof host>, key: string) => `sensor.${slug(value)}_${key}_version`;
const ingestPath = (value: z.infer<typeof host>) => `/api/config/automation/config/fleet_stats_${slug(value)}_ingest`;
const statePath = (value: string) => `/api/states/${value}`;
const hosts = host.options;
export const v7HaFleetSelectors = Object.freeze({ hosts, fixedIds, aliveId, updateId, inventoryId, fleetTarget, ingestPath, statePath });

const peer = v7HaFixturePeerIdentitySchema.readonly();
const common = { version: z.literal(1), peer, manifest: v7DigestSchema };
const rest = { ...common, origin: z.literal('https://ha-z8m.test') };
const wss = { ...common, origin: z.literal('wss://ha-z8m.test'), path: z.literal('/api/websocket'), session: uuidSchema };
const get = { ...rest, method: z.literal('GET'), injection: z.literal('bearer') };
const empty = z.strictObject({}).readonly();
const selectHost = z.strictObject({ host }).readonly();
const selectState = z.strictObject({ host, entityId }).readonly();
const config = 'ha.rest.preflight-config.v1';
const services = 'ha.rest.preflight-services.v1';
const ingest = 'ha.rest.ingest-status.v1';
const state = 'ha.rest.state-get.v1';
const reportSubmit = 'ha.rest.report-submit.v1';
const wssConfig = 'ha.wss.preflight-config.v1';
const wssServices = 'ha.wss.preflight-services.v1';
const deviceIndex = 'ha.wss.device-index.v1';
const entityIndex = 'ha.wss.entity-index.v1';
const profile = <T extends string>(value: T) => ({ profile: z.literal(value) });
const configGet = z.strictObject({ ...profile(config), ...get, path: z.literal('/api/config'), args: empty });
const servicesGet = z.strictObject({ ...profile(services), ...get, path: z.literal('/api/services'), args: empty });
const ingestGet = z.strictObject({ ...profile(ingest), ...get, path: z.string().max(128), args: selectHost })
  .refine((value) => value.path === ingestPath(value.args.host));
const stateGet = z.strictObject({ ...profile(state), ...get, path: z.string().max(144), args: selectState })
  .refine((value) => value.path === statePath(value.args.entityId));
export const v7HaRestReadEffectSchema = z.discriminatedUnion('profile', [configGet, servicesGet, ingestGet, stateGet]).readonly();
const command = { ...wss, injection: z.literal('auth-frame') };
const wssReads = z.discriminatedUnion('profile', [
  z.strictObject({ ...profile(wssConfig), ...command, command: z.literal('get_config'), args: empty }),
  z.strictObject({ ...profile(wssServices), ...command, command: z.literal('get_services'), args: empty }),
  z.strictObject({ ...profile(deviceIndex), ...command, command: z.literal('config/device_registry/list'), args: selectHost }),
  z.strictObject({ ...profile(entityIndex), ...command, command: z.literal('config/entity_registry/list'), args: selectHost }),
]);
export const v7HaReadEffectSchema = z.union([v7HaRestReadEffectSchema, wssReads]).readonly();
const guard = { bodyDigest: v7DigestSchema, stateDigest: v7DigestSchema, precondition: z.literal('fixture-state-digest-v1') };
export const v7HaReportEffectSchema = z.strictObject({ ...profile(reportSubmit), ...rest, ...guard, method: z.literal('POST'),
  path: z.literal('/api/webhook/{enrolled-host}'), injection: z.literal('own-host-webhook'), mapping: v7DigestSchema, host, body: report,
}).refine((value) => value.host === value.body.host && byteLength(JSON.stringify(value.body)) <= 64 * 1024).readonly();
const canary = z.strictObject({ ...command, ...guard, command: z.literal('call_service'), body: z.strictObject({
  domain: z.literal('input_boolean'), service: z.enum(['turn_on', 'turn_off']), target: z.strictObject({
    entity_id: z.literal('input_boolean.ztab_z8m_canary'),
  }), service_data: empty,
}) });
export const v7HaWriteEffectSchema = z.union([v7HaReportEffectSchema, canary.extend(profile('ha.wss.canary-on.v1'))
  .refine(({ body }) => body.service === 'turn_on'), canary.extend(profile('ha.wss.canary-off.v1'))
  .refine(({ body }) => body.service === 'turn_off')]).readonly();

const aliveAttrs = z.strictObject({ received_at: utc.optional(), mode: z.enum(['full', 'inventory']).optional() });
const targetAttrs = z.strictObject({ received_at: utc.optional(), read_at: utc.optional(), published_at: utc.optional(),
  host: sourceHost, source: releaseSource.optional() });
const plainState = text(255).refine((value) => !/[\p{Cc}\p{Cf}]/u.test(value));
const t3State = z.enum(['Up to date', 'Installing', 'Problem', 'Waiting', 'unknown', 'unavailable']);
const present = z.strictObject({ upstreamStatus: z.literal(200), entityId, state: plainState, lastUpdated: utc,
  attrs: z.union([empty, aliveAttrs, targetAttrs]) });
const missing = z.strictObject({ upstreamStatus: z.literal(404), entityId, missing: z.literal(true) });
const stateResult = z.discriminatedUnion('upstreamStatus', [present, missing]);
const configResult = z.strictObject({ version: haVersion, mqttLoaded: z.literal(true) });
const servicesResult = z.strictObject({ mqttPublish: z.literal(true), notifyPresent: z.boolean() });
const ingestResult = z.strictObject({ upstreamStatus: z.literal([200, 404]), triggerCount: z.int().min(0).max(16), localOnly: z.boolean().nullable() })
  .refine(({ upstreamStatus, triggerCount, localOnly }) => triggerCount === 0 ? localOnly === null : upstreamStatus === 200 && localOnly !== null);
const deviceResult = z.strictObject({ host, present: z.boolean() });
const entityResult = z.strictObject({ host, fixed: z.record(entityId, z.enum(['owned', 'absent', 'mismatch'])),
  inventoryKeys: z.array(componentKey).max(64).refine(uniqueSorted), nonFixedCount: z.int().min(0).max(64) })
  .refine((value) => { const ids = fixedIds(value.host); return Object.keys(value.fixed).length === ids.length && ids.every((id) => Object.hasOwn(value.fixed, id)); });
const failed = { status: z.literal('failed') };
const v7HaFailureSchema = z.discriminatedUnion('code', [
  z.strictObject({ ...failed, code: z.literal('upstream_auth'), upstreamStatus: z.literal([401, 403]) }),
  z.strictObject({ ...failed, code: z.literal('upstream_http'), upstreamStatus: z.int().min(100).max(599)
    .refine((status) => ![200, 401, 403].includes(status)) }),
  z.strictObject({ ...failed, code: z.enum(['unsupported_operation', 'invalid_input', 'permission_denied', 'approval_required',
    'authority_expired', 'authority_revoked', 'quota_exhausted', 'replay_conflict', 'deadline_exceeded', 'upstream_unavailable',
    'upstream_rejected', 'upstream_invalid', 'upstream_too_large', 'unsupported_ha_version', 'mqtt_unavailable', 'mqtt_publish_missing',
    'resubscribe_required']) }),
]);
const success = <T extends z.ZodType>(projection: T) => z.strictObject({ status: z.literal('ok'), projection });
export const v7HaReadOutcomeSchema = z.union([v7HaFailureSchema, success(z.union([configResult, servicesResult, ingestResult, stateResult, deviceResult, entityResult]))]);
export const v7HaReportAcceptedSchema = success(z.strictObject({ upstreamStatus: z.literal(200), accepted: z.literal(true) }));
export const v7HaWriteOutcomeSchema = z.union([v7HaFailureSchema, v7HaReportAcceptedSchema, success(z.strictObject({ accepted: z.literal(true) }))]);

export const v7HaReadOutcomeMatches = (effect: z.infer<typeof v7HaReadEffectSchema>, outcome: z.infer<typeof v7HaReadOutcomeSchema>) => {
  if (outcome.status === 'failed') return true;
  const value = outcome.projection;
  switch (effect.profile) {
    case config: case wssConfig: return configResult.safeParse(value).success;
    case services: case wssServices: return servicesResult.safeParse(value).success;
    case ingest: return ingestResult.safeParse(value).success;
    case deviceIndex: return deviceResult.safeParse(value).success && 'host' in value && value.host === effect.args.host;
    case entityIndex: return entityResult.safeParse(value).success && 'host' in value && value.host === effect.args.host;
    case state: {
      const checked = stateResult.safeParse(value);
      if (!checked.success || checked.data.entityId !== effect.args.entityId) return false;
      if (checked.data.upstreamStatus === 404) return true;
      const row = checked.data;
      if (row.entityId === aliveId(effect.args.host)) return aliveAttrs.safeParse(row.attrs).success;
      if (row.entityId === fleetTarget) return targetAttrs.safeParse(row.attrs).success && !['', 'unknown', 'unavailable'].includes(row.state);
      return empty.safeParse(row.attrs).success && (row.entityId !== updateId(effect.args.host) || t3State.safeParse(row.state).success);
    }
  }
};

export const v7HaProviderSchemas = Object.freeze({ timestamp, releaseSource, plainState, t3State, haVersion, host, componentKey,
  components: z.array(text(128)).max(2048), mode: aliveAttrs.shape.mode, entityId });
