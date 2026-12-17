import { z } from 'zod';

import { hostNameSchema, type Secret, type SecretHostRule } from './secret.js';

export const HOME_ASSISTANT_WEBSOCKET_OPERATION = 'http.websocket';
export const supportsHomeAssistantMessageTypes = (operation: string): boolean => operation === HOME_ASSISTANT_WEBSOCKET_OPERATION;

export const DEFAULT_HA_WEBSOCKET_PATH = '/api/websocket';

const homeAssistantTypeSchema = z.string().min(1).max(128).regex(/^[a-zA-Z0-9_]+(?:[./:-][a-zA-Z0-9_-]+)*\/?$/u);

export const homeAssistantMessageTypesSchema = homeAssistantTypeSchema.refine((type) => type === 'config/' || !type.endsWith('/')).array().max(128);

const messageId = z.number().int();
const message = z.looseObject({ id: messageId.optional(), type: homeAssistantTypeSchema });
const frame = <Schema extends z.ZodType>(schema: Schema) => z.union([schema, schema.array().min(1).max(4096)]);
export const homeAssistantClientFrameSchema = frame(message);
export const homeAssistantUpstreamFrameSchema = frame(message.extend({ id: messageId.nullish() }));
export const homeAssistantCommandSchema = message.required({ id: true });

const withinJsonDepth = (value: unknown, remaining: number): boolean => {
  if (typeof value !== 'object' || value === null) return true;
  if (remaining === 0) return false;
  const children: unknown[] = Array.isArray(value) ? value : Object.values(value);
  return children.every((child) => withinJsonDepth(child, remaining - 1));
};

export const parseHomeAssistantJson = (text: string): unknown => {
  try {
    const parsed: unknown = JSON.parse(text);
    return withinJsonDepth(parsed, 64) ? parsed : undefined;
  } catch {
    return undefined;
  }
};

export const homeAssistantAuthRequiredSchema = z.strictObject({ type: z.literal('auth_required'), ha_version: z.string().max(128) });
export const homeAssistantAuthOkSchema = z.strictObject({ type: z.literal('auth_ok'), ha_version: z.string().max(128) });
export const homeAssistantAuthInvalidSchema = z.looseObject({ type: z.literal('auth_invalid') });
export const homeAssistantClientAuthSchema = z.looseObject({ type: z.literal('auth'), access_token: z.string() });

export const websocketOriginSchema = z.string().max(280).refine((value) => {
  try {
    const url = new URL(value);
    return (url.protocol === 'wss:' || url.protocol === 'ws:') && hostNameSchema.safeParse(url.hostname).success && value === `${url.protocol}//${url.host}`;
  } catch {
    return false;
  }
}, 'Expected a canonical ws or wss origin');

export const websocketOriginOf = (rule: SecretHostRule): string =>
  new URL(`${rule.scheme === 'https' ? 'wss' : 'ws'}://${rule.host}${rule.port === undefined ? '' : `:${String(rule.port)}`}`).href.slice(0, -1);

export const websocketRule = (secret: Pick<Secret, 'hosts'>, destination: { origin: string; path: string }): SecretHostRule | undefined =>
  secret.hosts.find((rule) => websocketOriginOf(rule) === destination.origin && (rule.websocketPath ?? DEFAULT_HA_WEBSOCKET_PATH) === destination.path);
