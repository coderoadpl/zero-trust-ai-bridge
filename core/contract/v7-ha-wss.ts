import { z } from 'zod';

import {
  otherV7SessionRole, sameV7SessionBinding, sameV7SessionDelivery, v7SessionAckReplySchema, v7SessionFrameSchema,
  v7SessionLimits, v7SessionPeer, v7SessionPollSchema, v7SessionReceipt, v7SessionSealContext, v7SessionSealSchema,
  v7SessionSendSchema, v7SessionSignBytes, type V7SessionAck, type V7SessionBinding, type V7SessionFrame,
  type V7SessionHeader, type V7SessionRole, type V7SessionSealed,
} from './v7-session.ts';
import { parseV7Canonical, v7CanonicalBytes, v7DigestSchema, v7Protocol } from './v7-wire.ts';
import type { AppError } from '../domain/errors.ts';
import type { Result } from '../domain/result.ts';

const domain = z.literal('ha.wss.v1');
export const haIdSchema = z.uuidv4().regex(/^[0-9a-f-]+$/u);
export const haHostSchema = z.enum(['node-hub', 'node-exec', 'node-research', 'node-build', 'node-portable']);
const host = { host: haHostSchema };
const op = {
  config: 'ha.wss.preflight-config.v1', services: 'ha.wss.preflight-services.v1', devices: 'ha.wss.device-index.v1',
  entities: 'ha.wss.entity-index.v1', watch: 'ha.wss.watch.v1', unwatch: 'ha.wss.unwatch.v1',
  on: 'ha.wss.canary-on.v1', off: 'ha.wss.canary-off.v1',
} as const;
export const haOps = op;
const autoOrLive = z.enum(['auto', 'live']);
const read = <T extends string, S extends z.ZodType>(operation: T, input: S) => z.strictObject({ op: z.literal(operation), mode: autoOrLive, input });
const write = <T extends string>(operation: T) => z.strictObject({ op: z.literal(operation), mode: z.literal('live'), input: z.strictObject({}) });
const empty = z.strictObject({});
export const haRequestSchema = z.discriminatedUnion('op', [
  read(op.config, empty), read(op.services, empty), read(op.devices, z.strictObject(host)), read(op.entities, z.strictObject(host)),
  read(op.watch, z.strictObject({ ...host, view: z.literal('checkin') })), read(op.unwatch, empty), write(op.on), write(op.off),
]);
export type HaRequest = z.infer<typeof haRequestSchema>;

export const haFailureSchema = z.enum([
  'invalid_input', 'permission_denied', 'approval_required', 'authority_expired', 'authority_revoked', 'quota_exhausted',
  'replay_conflict', 'deadline_exceeded', 'upstream_unavailable', 'upstream_auth', 'upstream_rejected', 'upstream_invalid',
  'upstream_too_large', 'resubscribe_required', 'uncertain_outcome', 'unsupported_ha_version', 'mqtt_unavailable', 'mqtt_publish_missing',
]);
export type HaFailure = z.infer<typeof haFailureSchema>;
export const haTimestampSchema = z.iso.datetime({ offset: true }).max(40);
export const haVersionSchema = z.string().regex(/^\d{1,6}\.\d{1,6}\.\d{1,6}$/u).max(20);
export const haInventoryKeySchema = z.string().max(40).regex(/^[a-z0-9]+(?:_[a-z0-9]+)*$/u);
const entity = z.string().max(128).regex(/^(?:binary_sensor|sensor)\.[a-z0-9_]+$/u);
export const haCheckinIds = (name: z.infer<typeof haHostSchema>, target: boolean) => {
  const slug = name.replaceAll('-', '_');
  const ids = [`binary_sensor.${slug}_alive`, `sensor.${slug}_t3_update`];
  if (name === 'node-hub' && target) ids.push('sensor.fleet_t3_code_target_version');
  return ids;
};
export const haStateSchema = z.strictObject({ entityId: entity, state: z.string().max(255), lastUpdated: haTimestampSchema,
  attrs: z.strictObject({ received_at: haTimestampSchema.optional(), read_at: haTimestampSchema.optional(), published_at: haTimestampSchema.optional(),
    mode: z.enum(['full', 'inventory']).optional(), host: z.literal('node-hub').optional(), source: z.string().max(200).optional() }),
});
export type HaState = z.infer<typeof haStateSchema>;
const ownership = z.enum(['owned', 'absent', 'mismatch']);
const projection = <T extends string, S extends z.ZodType>(operation: T, value: S) => z.strictObject({ op: z.literal(operation), value });
export const haProjectionSchema = z.discriminatedUnion('op', [
  projection(op.config, z.strictObject({ version: haVersionSchema, mqttLoaded: z.literal(true) })),
  projection(op.services, z.strictObject({ mqttPublish: z.literal(true), notifyPresent: z.boolean() })),
  projection(op.devices, z.strictObject({ ...host, present: z.boolean() })),
  projection(op.entities, z.strictObject({ ...host, fixed: z.record(entity, ownership), inventoryKeys: z.array(haInventoryKeySchema).max(64),
    nonFixedCount: z.int().min(0).max(64) })),
  projection(op.watch, z.strictObject({ subscribed: z.literal(true) })),
  projection(op.unwatch, z.strictObject({ closed: z.literal(true) })),
  projection(op.on, z.strictObject({ accepted: z.literal(true) })),
  projection(op.off, z.strictObject({ accepted: z.literal(true) })),
]);
const change = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('upsert'), value: haStateSchema }), z.strictObject({ kind: z.literal('remove'), entityId: entity }),
]);
const result = z.discriminatedUnion('ok', [
  z.strictObject({ ok: z.literal(true), projection: haProjectionSchema }), z.strictObject({ ok: z.literal(false), code: haFailureSchema }),
]);
const payload = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('request'), request: haRequestSchema }),
  z.strictObject({ kind: z.literal('reply'), result }),
  z.strictObject({ kind: z.literal('event'), sequence: z.int().positive(), snapshot: z.boolean(), changes: z.array(change).max(3) }),
]);
const haMessageSchema = z.strictObject({ domain, command: haIdSchema, subscription: haIdSchema.nullable(), payload });
export type HaPayload = z.infer<typeof payload>;
export type HaReply = z.infer<typeof result>;
type HaMessage = z.infer<typeof haMessageSchema>;

const matches = ({ command, subscription, direction }: V7SessionHeader, message: HaMessage) => {
  if (message.command !== command || message.subscription !== subscription) return false;
  const { payload: body } = message;
  if (body.kind === 'event') return direction === 'executor' && subscription !== null;
  if (body.kind === 'reply') return direction === 'executor';
  return direction === 'agent' && (subscription !== null) === (body.request.op === op.watch || body.request.op === op.unwatch);
};

type SealContext = ReturnType<typeof v7SessionSealContext>;
type FrameCrypto = {
  digest: (bytes: Uint8Array) => string;
  sign: (kid: string, bytes: Uint8Array) => Promise<string>;
  verify: (kid: string, bytes: Uint8Array, signature: string) => boolean;
  seal: (context: SealContext, plain: Uint8Array) => Promise<unknown>;
  open: (context: SealContext, body: V7SessionSealed) => Promise<Uint8Array>;
};
const context = (header: V7SessionHeader) => {
  const base = v7SessionSealContext(header);
  return { ...base, info: v7CanonicalBytes([v7Protocol, domain.value, header.binding.tenant, base.recipient]) };
};
export const haFrameCodec = (crypto: FrameCrypto) => ({
  digest: (frame: V7SessionFrame) => v7DigestSchema.parse(crypto.digest(v7SessionSignBytes(frame))),
  seal: async (header: V7SessionHeader, body: HaPayload) => {
    const message = haMessageSchema.parse({ domain: domain.value, command: header.command, subscription: header.subscription, payload: body });
    if (!matches(header, message)) throw new Error('Invalid HA message direction or context');
    const sealed = v7SessionSealSchema.parse(await crypto.seal(context(header), v7CanonicalBytes(message)));
    const frame = { ...sealed, format: 7 as const, header };
    return v7SessionFrameSchema.parse({ ...frame, signature: await crypto.sign(v7SessionPeer(header.binding, header.direction).signingKid, v7SessionSignBytes(frame)) });
  },
  open: async (frame: V7SessionFrame) => {
    const { header, signature } = frame;
    if (!crypto.verify(v7SessionPeer(header.binding, header.direction).signingKid, v7SessionSignBytes(frame), signature)) return undefined;
    const plain = await crypto.open(context(header), frame);
    const decoded = parseV7Canonical(haMessageSchema, plain, 9 * 1024);
    return decoded.ok && matches(header, decoded.value) ? decoded.value : undefined;
  },
});

const sameFrame = (item: Pick<V7SessionAck, 'session' | 'direction' | 'sequence' | 'digest'>, frame: V7SessionFrame, digest: string) =>
  item.session === frame.header.binding.session && item.direction === frame.header.direction && item.sequence === frame.header.sequence && item.digest === digest;

type HaRelay = {
  sendFrame: (session: string, frame: V7SessionFrame) => Promise<Result<unknown, AppError>>;
  pollFrame: (session: string) => Promise<Result<unknown, AppError>>;
  ackFrame: (session: string, receipt: V7SessionAck) => Promise<Result<unknown, AppError>>;
};
export const haFrameLane = (binding: V7SessionBinding, direction: V7SessionRole, relay: HaRelay, codec: ReturnType<typeof haFrameCodec>) => {
  let outgoing = 1;
  let incoming = 1;
  const seen = new Map<number, string>();
  const { session } = binding;
  const terminal = { status: 'terminal' } as const;
  const resubscribe = { status: 'resubscribe_required' } as const;
  return {
    send: async (command: string, subscription: string | null, body: HaPayload, current: () => boolean) => {
      const frame = await codec.seal({ binding, direction, sequence: outgoing, command, subscription }, body);
      if (!current()) return 'refused';
      const sent = await relay.sendFrame(session, frame);
      const parsed = sent.ok && v7SessionSendSchema.safeParse(sent.value);
      if (!parsed || !parsed.success) return 'refused';
      if (parsed.data.status === 'resubscribe_required') return 'resubscribe_required';
      if (!sameFrame(parsed.data, frame, codec.digest(frame))) return 'refused';
      outgoing++;
      return current() ? 'sent' : 'refused';
    },
    poll: async (current: () => boolean) => {
      const response = await relay.pollFrame(session);
      const parsed = response.ok && v7SessionPollSchema.safeParse(response.value);
      if (!parsed || !parsed.success || !current()) return terminal;
      if (parsed.data.status === 'resubscribe_required') return resubscribe;
      if (parsed.data.status === 'empty') return { status: 'empty' } as const;
      const { frame } = parsed.data;
      const { header } = frame;
      if (header.direction !== otherV7SessionRole(direction) || !sameV7SessionBinding(binding, header.binding)) return terminal;
      const message = await codec.open(frame);
      if (!message || !current()) return terminal;
      const digest = codec.digest(frame);
      const duplicate = header.sequence < incoming && seen.get(header.sequence) === digest;
      if (!sameFrame(parsed.data, frame, digest) || (!duplicate && header.sequence !== incoming)) return terminal;
      const receipt = v7SessionReceipt(parsed.data);
      const ack = await relay.ackFrame(session, receipt);
      const checked = ack.ok && v7SessionAckReplySchema.safeParse(ack.value);
      if (!checked || !checked.success || !current()) return terminal;
      if (checked.data.status === 'resubscribe_required') return resubscribe;
      if (!sameV7SessionDelivery(receipt, checked.data)) return terminal;
      if (duplicate) return { status: 'empty' } as const;
      seen.delete(incoming - v7SessionLimits.frames);
      seen.set(incoming++, digest);
      return { status: 'message', message } as const;
    },
  };
};
