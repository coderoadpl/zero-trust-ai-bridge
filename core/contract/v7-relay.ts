import { z } from 'zod';

import { v7MailboxAckPath, v7MailboxPath } from './v7-mailbox.ts';
import { v7CanonicalBytes, v7DigestSchema } from './v7-wire.ts';

export const v7ObjectLimits = Object.freeze({ objectBytes: 64 * 1024, count: 256, totalBytes: 4 * 1024 * 1024 });
export const v7RelayPaths = Object.freeze({ health: '/v7/health', object: '/v7/objects/:id' });
export const v7RelayMediaType = 'application/vnd.ztab.v7.stored-version+json';
export const v7RelayRoutes = [
  { method: 'GET', path: v7RelayPaths.health, access: 'public' },
  { method: 'PUT', path: v7RelayPaths.object, access: 'writer' },
  { method: 'GET', path: v7RelayPaths.object, access: 'reader' },
  { method: 'POST', path: v7MailboxPath, access: 'designated sender' },
  { method: 'GET', path: v7MailboxPath, access: 'designated receiver' },
  { method: 'POST', path: v7MailboxAckPath, access: 'designated receiver' },
] as const;

export const v7ObjectIdSchema = v7DigestSchema;
export const v7RelayTokenSchema = v7DigestSchema;
export const v7HttpsOriginSchema = z.url().refine((value) => {
  const url = new URL(value);
  return url.protocol === 'https:' && url.origin === value && url.hostname.length > 0;
});
const v7RelayDnsNameBytes = 254;
const v7RelayCaChars = 4096;
const v7IpLiteral = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]+\])$/iu;
export const v7RelayPeerSchema = z.strictObject({
  format: z.literal(7),
  origin: v7HttpsOriginSchema.refine((value) => {
    const { hostname } = new URL(value);
    return hostname.length <= v7RelayDnsNameBytes && !v7IpLiteral.test(hostname);
  }),
  port: z.int().min(1).max(65535),
  address: z.ipv4(),
  spki: v7DigestSchema,
  ca: z.string().max(v7RelayCaChars).regex(/^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n$/u),
}).refine((peer) => new URL(peer.origin).port === new URL(`https://port.invalid:${String(peer.port)}`).port);
export const v7HealthSchema = z.strictObject({ format: z.literal(7), status: z.literal('ok') });
export const v7StoredStatusSchema = z.strictObject({ format: z.literal(7), id: v7ObjectIdSchema });
export const v7RelayErrorSchema = z.strictObject({
  format: z.literal(7),
  error: z.enum(['validation', 'unauthorized', 'forbidden', 'not_found', 'credential_expired', 'internal', 'rate_limited', 'conflict', 'queue_full']),
});

export const readV7ObjectBody = async (body: ReadableStream<Uint8Array> | null, limit: number = v7ObjectLimits.objectBytes, signal?: AbortSignal) => {
  if (!body) return undefined;
  const reader = body.getReader();
  const buffer = new Uint8Array(limit);
  let length = 0;
  const abort = () => { void reader.cancel().catch(() => undefined); };
  signal?.addEventListener('abort', abort, { once: true });
  try {
    if (signal?.aborted) { abort(); return undefined; }
    for (;;) {
      const next = await reader.read();
      if (signal?.aborted) return undefined;
      if (next.done) return buffer.subarray(0, length);
      if (length + next.value.byteLength > buffer.byteLength) {
        void reader.cancel().catch(() => undefined);
        return undefined;
      }
      buffer.set(next.value, length);
      length += next.value.byteLength;
    }
  } finally {
    signal?.removeEventListener('abort', abort);
    reader.releaseLock();
  }
};

const localPath = z.string().min(1).max(4096);
export const v7RelayClientConfigSchema = z.strictObject({
  format: z.literal(7), origin: v7HttpsOriginSchema, token: v7RelayTokenSchema, scope: z.enum(['reader', 'writer']),
});
export const v7TransferArgsSchema = z.union([
  z.tuple([z.literal('put'), localPath, localPath]),
  z.tuple([z.literal('get'), localPath, v7ObjectIdSchema, localPath]),
]);
export type V7TransferArgs = z.infer<typeof v7TransferArgsSchema>;

export const v7MailboxClientConfigSchema = v7RelayClientConfigSchema.omit({ scope: true });
export const v7ExecutorRelayConfigMaxBytes = v7RelayCaChars * 2 + v7RelayDnsNameBytes + 256;
export const v7ExecutorRelayConfigSchema = z.strictObject({ format: z.literal(7), relay: v7RelayPeerSchema, token: v7RelayTokenSchema });
export const encodeV7ExecutorRelayConfig = (input: unknown) => v7CanonicalBytes(v7ExecutorRelayConfigSchema.parse(input));
export const v7ScheduledArgsSchema = z.tuple([localPath, localPath]);
