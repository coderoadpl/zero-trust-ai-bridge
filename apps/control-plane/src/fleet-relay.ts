import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';

import type { Context, Hono } from 'hono';
import type { ZodType } from 'zod';

import {
  fleetRelayAckSchema, fleetRelayIdentity, fleetRelayIdSchema, fleetRelayLimits, fleetRelayMediaType, fleetRelayPaths,
  fleetRelayPinsSchema, fleetRelayProofSchema, fleetRelayRecordSchema, fleetRelaySignBytes, fleetRelaySignatureSchema, fleetRelayTarget,
  type FleetRelayPin,
} from '#core/contract/v7-fleet-relay.ts';
import { HTTP_STATUS_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { readV7ObjectBody, v7RelayErrorSchema } from '#core/contract/v7-relay.ts';
import { v7SessionAckSchema, v7SessionFrameSchema, v7SessionLimits } from '#core/contract/v7-session.ts';
import { parseV7Canonical, v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';
import type { AppError } from '#core/domain/errors.ts';
import type { Result } from '#core/domain/result.ts';
import { createFleetRelay, type FleetRelayPersistence } from '#core/server/v7-fleet-relay.ts';

const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const opaque = () => randomBytes(32).toString('base64url');
const signerBytes = (spki: string) => Buffer.from(spki, 'base64url');
const publicKey = (der: Buffer) => createPublicKey({ key: der, type: 'spki', format: 'der' });
const signerKid = (spki: string) => digest(signerBytes(spki));
const checkedSigner = (spki: string) => {
  const der = signerBytes(spki);
  const key = publicKey(der);
  if (key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' || der.subarray(-65)[0] !== 4 || !key.export({ type: 'spki', format: 'der' }).equals(der)) {
    throw new Error('Invalid fleet relay signer');
  }
  return key;
};
const securityHeaders = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Type': fleetRelayMediaType };
const json = (body: unknown, status: number) => new Response(Uint8Array.from(v7CanonicalBytes(body)), { status, headers: securityHeaders });
const refuse = (error: AppError['code']) => json(v7RelayErrorSchema.parse({ format: 7, error }), HTTP_STATUS_BY_ERROR_CODE[error]);
const respond = (result: Result<unknown, AppError>) => result.ok ? json(result.value, 200) : refuse(result.error.code);
const decimal = (input: string) => /^(?:0|[1-9][0-9]*)$/u.test(input);
const empty = new Uint8Array();
const maximum = v7SessionLimits.wireBytes;

const readBody = async (ctx: Context, method: 'GET' | 'POST') => {
  const length = ctx.req.header('content-length');
  if (ctx.req.header('content-encoding') !== undefined) return undefined;
  if (method === 'GET') return ctx.req.raw.body === null && (length ?? '0') === '0' && ctx.req.header('transfer-encoding') === undefined ? empty : undefined;
  if (ctx.req.header('content-type') !== fleetRelayMediaType || (length !== undefined && (!decimal(length) || Number(length) > maximum))) return undefined;
  const body = await readV7ObjectBody(ctx.req.raw.body, maximum, AbortSignal.timeout(fleetRelayLimits.ioMs));
  return length === undefined || body?.byteLength === Number(length) ? body : undefined;
};

type Auth = { caller: FleetRelayPin; id: string; current: () => boolean };
export const mountFleetRelay = (app: Hono, enrollment: unknown, persistence: FleetRelayPersistence, options: {
  clock: () => number;
  onFailure: () => void;
}) => {
  const pins = fleetRelayPinsSchema.parse(enrollment);
  const keys = new Map(pins.map(({ signerSpki }) => [signerSpki, checkedSigner(signerSpki)]));
  const kids = new Set(pins.map(({ signerSpki }) => signerKid(signerSpki)));
  if (pins.some(({ recipientKid }) => kids.has(recipientKid))) throw new Error('Fleet relay signing and recipient keys must be distinct');
  const signatureValid = (spki: string, bytes: Uint8Array, signature: string) => {
    const key = keys.get(spki);
    return key !== undefined && verify('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));
  };
  const instance = opaque();
  const core = createFleetRelay(pins, instance, persistence, { clock: options.clock, digest, opaque, verify: signatureValid, signerKid });
  const nonces = new Map<string, number>();
  const expireNonces = (now: number) => {
    for (const [nonce, expiry] of nonces) if (expiry <= now) nonces.delete(nonce);
  };
  let active = 0;
  let cleanup: Promise<void> | undefined;
  const timer = setInterval(() => {
    const time = core.now();
    if (time !== undefined) expireNonces(time);
    cleanup ??= core.expire().then((result) => { if (!result.ok) options.onFailure(); }, options.onFailure).finally(() => { cleanup = undefined; });
  }, fleetRelayLimits.cleanupMs);
  timer.unref();
  const mount = (method: 'GET' | 'POST', route: keyof typeof fleetRelayPaths, idSchema: ZodType<string>,
    perform: (auth: Auth, body: Uint8Array) => Result<unknown, AppError> | Promise<Result<unknown, AppError>>) => {
    app.on(method, fleetRelayPaths[route], async (ctx) => {
      const id = idSchema.safeParse(ctx.req.param('id'));
      if (!id.success) return refuse('not_found');
      const target = fleetRelayTarget(route, id.data);
      if (ctx.req.url !== new URL(target, ctx.req.url).href || ctx.req.method !== method) return refuse('not_found');
      const expiry = ctx.req.header('x-ztab-expires') ?? '';
      const proof = fleetRelayProofSchema.safeParse({
        tenant: ctx.req.header('x-ztab-tenant'), principal: ctx.req.header('x-ztab-principal'), digest: ctx.req.header('x-ztab-digest'),
        nonce: ctx.req.header('x-ztab-nonce'), expiresAt: decimal(expiry) ? Number(expiry) : NaN,
      });
      const signature = fleetRelaySignatureSchema.safeParse(ctx.req.header('x-ztab-signature'));
      if (!proof.success || !signature.success) return refuse('unauthorized');
      const caller = core.pin(proof.data);
      const time = core.now();
      if (!caller || time === undefined || proof.data.expiresAt <= time || proof.data.expiresAt - time > fleetRelayLimits.proofMs ||
        !signatureValid(caller.signerSpki, fleetRelaySignBytes(instance, method, target, proof.data), signature.data)) return refuse('unauthorized');
      expireNonces(time);
      const key = `${fleetRelayIdentity(caller)}/${proof.data.nonce}`;
      if (nonces.has(key)) return refuse('unauthorized');
      if (nonces.size >= fleetRelayLimits.nonces || active >= fleetRelayLimits.active) return refuse('queue_full');
      nonces.set(key, proof.data.expiresAt);
      const current = () => core.pin(caller) === caller && (core.now() ?? Infinity) < proof.data.expiresAt;
      active++;
      try {
        const body = await readBody(ctx, method);
        if (!current()) return refuse('unauthorized');
        if (!body || digest(body) !== proof.data.digest) return refuse('validation');
        const result = await perform({ caller, id: id.data, current }, body);
        return current() ? respond(result) : refuse('unauthorized');
      } catch {
        options.onFailure();
        return refuse('internal');
      } finally {
        active--;
      }
    });
  };
  const parsed = <T>(schema: ZodType<T>, apply: (auth: Auth, body: T, size: number) => Result<unknown, AppError> | Promise<Result<unknown, AppError>>) =>
    (auth: Auth, body: Uint8Array) => {
      const result = parseV7Canonical(schema, body, maximum);
      return result.ok ? apply(auth, result.value, body.byteLength) : result;
    };
  mount('POST', 'inbox', v7DigestSchema, parsed(fleetRelayRecordSchema, ({ caller, id, current }, body) => core.send(caller, id, body, current)));
  mount('GET', 'inbox', v7DigestSchema, ({ caller, id, current }) => core.poll(caller, id, current));
  mount('POST', 'inboxAck', v7DigestSchema, parsed(fleetRelayAckSchema, ({ caller, id, current }, body) => core.ack(caller, id, body, current)));
  mount('POST', 'frames', fleetRelayIdSchema, parsed(v7SessionFrameSchema, ({ caller, id }, frame, size) =>
    core.session(caller, id, (queue, role) => queue.send(id, role, frame, size))));
  mount('GET', 'frames', fleetRelayIdSchema, ({ caller, id }) => core.session(caller, id, (queue, role) => queue.poll(id, role)));
  mount('POST', 'framesAck', fleetRelayIdSchema, parsed(v7SessionAckSchema, ({ caller, id }, receipt) =>
    core.session(caller, id, (queue, role) => queue.ack(id, role, receipt))));
  return { instance, admitSession: core.admitSession, revoke: core.revoke, close: async () => {
    clearInterval(timer);
    await core.close();
    await cleanup;
    nonces.clear();
  } };
};
