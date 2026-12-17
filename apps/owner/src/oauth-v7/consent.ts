import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

import type { V7OAuthGenerationAuthority, V7OAuthHeadRef, V7OAuthResult } from '#core/contract/v7-oauth.ts';
import { v7DigestSchema } from '#core/contract/v7-wire.ts';
import type { V7OAuthGenerationStore } from './generation-store.ts';

const driveFile = 'https://www.googleapis.com/auth/drive.file';
const issuer = 'https://accounts.google.com';
const tokenEndpoint = 'https://oauth2.googleapis.com/token';
const callbackPath = '/oauth/callback';
const maxAttemptMs = 120_000;
const uuidSchema = z.uuidv4();
const invalid = { ok: false, error: 'invalid' } as const;
const suspended = { ok: false, error: 'suspended' } as const;
const visible = (max: number) => z.string().min(1).max(max).regex(/^[!-~]+$/u);
const identitySchema = z.strictObject({
  issuer: z.literal(issuer), clientId: visible(256), accountSubject: visible(256), scopes: z.tuple([z.literal(driveFile)]),
});
const desktopSchema = z.strictObject({ kind: z.literal('desktop'), clientId: visible(256), tokenEndpoint: z.literal(tokenEndpoint) });
const authoritySchema = identitySchema.extend({
  tenantId: uuidSchema, familyId: uuidSchema, generationId: uuidSchema, poolId: uuidSchema,
  provider: z.literal('google'), tokenEndpoint: z.literal(tokenEndpoint), audience: v7DigestSchema, ownerKid: v7DigestSchema,
  writer: z.strictObject({ executorId: uuidSchema, signingKid: v7DigestSchema, epoch: z.int().positive() }),
});
const headSchema = authoritySchema.pick({ tenantId: true, familyId: true, generationId: true }).extend({
  generationDigest: v7DigestSchema, headDigest: v7DigestSchema, revision: z.literal(1), writerEpoch: z.int().positive(),
});
const callbackSchema = z.strictObject({ method: z.literal('GET'), target: visible(4096), host: visible(64), peer: z.literal('127.0.0.1') });
const stateSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/u);
const codeQuery = z.strictObject({ state: stateSchema, code: visible(2048) });
const denialQuery = z.strictObject({ state: stateSchema, error: z.literal('access_denied') });
const invalidCallback = new Error('Invalid callback');

type Attempt = { clientId: string; redirectUri: string; code: Uint8Array; verifier: Uint8Array; signal: AbortSignal };
type Exchanged = { identity: unknown; refresh: Uint8Array };
type Listener = { port: number; close: () => Promise<void> };
interface ConsentPorts {
  listen: (receive: (request: unknown) => void) => Promise<Listener>;
  openBrowser: (url: string, signal: AbortSignal) => Promise<void>;
  exchange: (attempt: Attempt) => Promise<Exchanged | undefined>;
  generationStore: V7OAuthGenerationStore;
}

const authorizationUrl = (clientId: string, redirectUri: string, state: string, verifier: Buffer) => {
  const url = new URL('/o/oauth2/v2/auth', issuer);
  url.search = new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri, state, scope: driveFile,
    response_type: 'code', access_type: 'offline', prompt: 'consent', code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier).digest('base64url') }).toString();
  return url.href;
};

const callbackCode = (request: unknown, port: number, state: string) => {
  const checked = callbackSchema.safeParse(request);
  if (!checked.success || checked.data.host !== `127.0.0.1:${port}`) return undefined;
  const { target } = checked.data;
  if (!target.startsWith(`${callbackPath}?`) || /#|%(?![\da-f]{2})/iu.test(target)) return undefined;
  const query = new URLSearchParams(target.slice(callbackPath.length + 1));
  if (new Set(query.keys()).size !== query.size) return undefined;
  const parsed = z.union([codeQuery, denialQuery]).safeParse(Object.fromEntries(query));
  if (!parsed.success || !timingSafeEqual(Buffer.from(parsed.data.state), Buffer.from(state))) return undefined;
  return 'code' in parsed.data ? Buffer.from(parsed.data.code, 'ascii') : undefined;
};

const matchesIdentity = (identity: unknown, approved: V7OAuthGenerationAuthority) => {
  const parsed = identitySchema.safeParse(identity);
  return parsed.success && parsed.data.clientId === approved.clientId && parsed.data.accountSubject === approved.accountSubject;
};

const matchedHead = (head: unknown, approved: V7OAuthGenerationAuthority) => {
  const checked = headSchema.safeParse(head);
  if (!checked.success) return undefined;
  const value = checked.data;
  return value.tenantId === approved.tenantId && value.familyId === approved.familyId && value.generationId === approved.generationId &&
    value.writerEpoch === approved.writer.epoch && value.generationDigest === value.headDigest ? value : undefined;
};

const mintVerifier = () => {
  const seed = randomBytes(32);
  try { return Buffer.from(seed.toString('base64url'), 'ascii'); }
  finally { seed.fill(0); }
};

export const runV7GoogleConsent = async (
  desktop: unknown, approved: V7OAuthGenerationAuthority, ports: ConsentPorts, timeoutMs = maxAttemptMs,
): Promise<V7OAuthResult<V7OAuthHeadRef>> => {
  const config = desktopSchema.safeParse(desktop);
  const authority = authoritySchema.safeParse(approved);
  if (!config.success || !authority.success || config.data.clientId !== authority.data.clientId ||
    !z.int().min(1).max(maxAttemptMs).safeParse(timeoutMs).success) return invalid;

  const deadline = performance.now() + timeoutMs;
  const controller = new AbortController();
  const signal = controller.signal;
  const stopped = new Promise<never>((_, reject) => {
    signal.addEventListener('abort', () => { reject(new Error('Consent deadline')); }, { once: true });
  });
  void stopped.catch(() => undefined);
  const within = <T>(work: Promise<T>) => Promise.race([stopped, work]);
  const expired = () => signal.aborted || performance.now() >= deadline;
  const timer = setTimeout(() => { controller.abort(); }, timeoutMs);
  let listener: Listener | undefined;
  let verifier: Buffer | undefined;
  let code: Buffer | undefined;
  try {
    verifier = mintVerifier();
    const state = randomBytes(32).toString('base64url');
    let notify: (valid: boolean) => void;
    const callback = new Promise<void>((resolve, reject) => {
      notify = (valid) => { if (valid) resolve(); else reject(invalidCallback); };
    });
    void callback.catch(() => undefined);
    let claimed = false;
    const bound = await within(Promise.resolve().then(() => ports.listen((request) => {
      if (claimed || !listener || expired()) return;
      claimed = true;
      code = callbackCode(request, listener.port, state);
      notify(code !== undefined);
    })).then(async (bound) => {
      if (expired()) { await bound.close(); throw new Error('Consent deadline'); }
      listener = bound;
      return bound;
    }));
    if (!z.int().min(1).max(65_535).safeParse(bound.port).success) return suspended;
    const redirectUri = `http://127.0.0.1:${bound.port}${callbackPath}`;
    const url = authorizationUrl(config.data.clientId, redirectUri, state, verifier);
    await within(Promise.all([callback, Promise.resolve().then(() => ports.openBrowser(url, signal))]));
    await within(bound.close());
    listener = undefined;
    if (!code || expired()) return suspended;
    const exchange = await within(ports.exchange({ clientId: config.data.clientId, redirectUri, code, verifier, signal }).then((reply) => {
      if (!expired()) return reply;
      reply?.refresh.fill(0);
      return undefined;
    }));
    if (!exchange) return suspended;
    try {
      if (!matchesIdentity(exchange.identity, authority.data) || !exchange.refresh.length || exchange.refresh.length > 16_384 || expired()) {
        return invalid;
      }
      const issued = await within(ports.generationStore.issue(authority.data, exchange.refresh));
      if (!issued.ok || expired()) return suspended;
      const head = matchedHead(issued.value, authority.data);
      return head ? { ok: true, value: head } : suspended;
    } finally { exchange.refresh.fill(0); }
  } catch (failure) {
    return failure === invalidCallback ? invalid : suspended;
  } finally {
    clearTimeout(timer);
    controller.abort();
    code?.fill(0);
    verifier?.fill(0);
    await listener?.close().catch(() => undefined);
  }
};
