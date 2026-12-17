import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';

import type { Context, Hono } from 'hono';

import { readV7ObjectBody, v7RelayErrorSchema } from '#core/contract/v7-relay.ts';
import {
  matchV7SessionTarget, v7SessionAckSchema, v7SessionAdmissionSchema, v7SessionFrameSchema, v7SessionLimits, v7SessionMediaType,
  v7SessionPaths, v7SessionPeer, type V7SessionRole,
} from '#core/contract/v7-session.ts';
import { parseV7Canonical, v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import { createV7SessionQueue } from '#core/server/v7-session.ts';

import { relayAuthorization } from './authority.ts';
import type { V7RelayConfig } from './config.ts';

export type V7LocalSessionOptions = { clock?: () => number };
type RelayError = ReturnType<typeof v7RelayErrorSchema.parse>['error'];
const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const opaqueToken = () => randomBytes(32).toString('base64url');
const publicKey = (der: Buffer) => createPublicKey({ key: der, type: 'spki', format: 'der' });
const validSigner = (spki: string, kid: string) => {
  try {
    const der = Buffer.from(spki, 'base64url');
    const key = publicKey(der);
    return key.asymmetricKeyDetails?.namedCurve === 'prime256v1' && key.export({ type: 'spki', format: 'der' }).equals(der) &&
      der.subarray(-65)[0] === 4 && digest(der) === kid;
  } catch {
    return false;
  }
};

const securityHeaders = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
const json = (body: unknown, status = 200) => new Response(Uint8Array.from(v7CanonicalBytes(body)), {
  status, headers: { ...securityHeaders, 'Content-Type': v7SessionMediaType },
});
const roles = ['agent', 'executor'] as const;

export const mountV7Session = (app: Hono, env: V7RelayConfig, statusFor: (error: RelayError) => number,
  logFailure: () => void, options: V7LocalSessionOptions) => {
  const relayInstance = opaqueToken();
  const otherCredentials = new Set([env.ZTAB_V7_READER_SHA256, env.ZTAB_V7_WRITER_SHA256, env.ZTAB_V7_MAIL_AGENT_SHA256,
    env.ZTAB_V7_MAIL_OWNER_SHA256, env.ZTAB_V7_MAIL_EXECUTOR_SHA256]);
  const queue = createV7SessionQueue({
    clock: options.clock ?? Date.now, digest, delivery: opaqueToken,
    verify: (spki, bytes, signature) => verify('sha256', bytes, { key: publicKey(Buffer.from(spki, 'base64url')), dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature, 'base64url')),
  });
  const timer = setInterval(() => {
    try { queue.expire(); } catch { logFailure(); }
  }, v7SessionLimits.requestMs);
  timer.unref();
  const refuse = (input: string) => {
    const parsed = v7RelayErrorSchema.shape.error.safeParse(input);
    const error = parsed.success ? parsed.data : 'internal';
    return json({ format: 7, error }, statusFor(error));
  };
  let reading = 0;
  const readsByPeer = new Map<string, { active: number }>();
  const mount = (method: 'GET' | 'POST', path: string,
    operation: (ctx: Context, id: string, role: V7SessionRole, stillAdmitted: () => boolean) => Response | Promise<Response>) => {
    app.on(method, path, (ctx) => {
      const id = matchV7SessionTarget(ctx.req.method, ctx.req.path);
      if (!id) return refuse('not_found');
      const credentials = queue.credentials(id);
      if (!credentials) return refuse('not_found');
      const role = roles.find((candidate) => relayAuthorization(ctx.req.header('authorization'), credentials[candidate].tokenDigest));
      if (!role) return refuse('unauthorized');
      return operation(ctx, id, role, () => queue.credentials(id) === credentials);
    });
  };
  const read = async (ctx: Context, id: string, role: V7SessionRole, stillAdmitted: () => boolean, consume: (bytes: Uint8Array) => Response) => {
    const length = ctx.req.header('content-length');
    if (ctx.req.header('content-type') !== v7SessionMediaType || ctx.req.header('content-encoding') !== undefined ||
      (length !== undefined && (!/^(?:0|[1-9][0-9]*)$/u.test(length) || Number(length) > v7SessionLimits.wireBytes))) return refuse('validation');
    const key = `${id}/${role}`;
    const peerReads = readsByPeer.get(key) ?? { active: 0 };
    if (reading >= v7SessionLimits.concurrentReads || peerReads.active >= v7SessionLimits.concurrentReadsPerPeer) return refuse('queue_full');
    reading++;
    peerReads.active++;
    readsByPeer.set(key, peerReads);
    try {
      const body = await readV7ObjectBody(ctx.req.raw.body, v7SessionLimits.wireBytes, AbortSignal.timeout(v7SessionLimits.requestMs));
      if (!body || (length !== undefined && Number(length) !== body.byteLength)) return refuse('validation');
      if (!stillAdmitted()) return refuse('not_found');
      return consume(body);
    } finally {
      reading--;
      peerReads.active--;
      if (peerReads.active === 0) readsByPeer.delete(key);
    }
  };
  const bodyless = (ctx: Context) => ctx.req.raw.body === null && !ctx.req.raw.headers.has('transfer-encoding') &&
    (ctx.req.header('content-length') ?? '0') === '0' && !ctx.req.raw.headers.has('content-encoding');
  mount('POST', v7SessionPaths.frames, (ctx, id, role, stillAdmitted) => read(ctx, id, role, stillAdmitted, (body) => {
    const parsed = parseV7Canonical(v7SessionFrameSchema, body, v7SessionLimits.wireBytes);
    if (!parsed.ok) return refuse(parsed.error.code);
    const result = queue.send(id, role, parsed.value, body.byteLength);
    return result.ok ? json(result.value) : refuse(result.error.code);
  }));
  mount('POST', v7SessionPaths.ack, (ctx, id, role, stillAdmitted) => read(ctx, id, role, stillAdmitted, (body) => {
    const parsed = parseV7Canonical(v7SessionAckSchema, body, v7SessionLimits.wireBytes);
    if (!parsed.ok) return refuse(parsed.error.code);
    const result = queue.ack(id, role, parsed.value);
    return result.ok ? json(result.value) : refuse(result.error.code);
  }));
  mount('GET', v7SessionPaths.frames, (ctx, id, role) => {
    if (!bodyless(ctx)) return refuse('validation');
    const result = queue.poll(id, role);
    return result.ok ? json(result.value) : refuse(result.error.code);
  });
  mount('GET', v7SessionPaths.hint, (ctx, id, role) => {
    if (!bodyless(ctx)) return refuse('validation');
    return queue.hint(id, role) ? new Response('event: wake\ndata: 1\n\n', { headers: { ...securityHeaders, 'Content-Type': 'text/event-stream' } })
      : new Response(null, { status: 204, headers: securityHeaders });
  });
  return {
    relayInstance,
    admit: (candidate: unknown) => {
      const parsed = v7SessionAdmissionSchema.safeParse(candidate);
      if (!parsed.success) return false;
      const { binding, credentials } = parsed.data;
      return binding.tenant === env.ZTAB_V7_TENANT && binding.relayInstance === relayInstance && roles.every((role) => {
        const { tokenDigest, signerSpki } = credentials[role];
        return !otherCredentials.has(tokenDigest) && validSigner(signerSpki, v7SessionPeer(binding, role).signingKid);
      }) && queue.admit(parsed.data);
    },
    revoke: queue.revoke,
    close: () => {
      clearInterval(timer);
      queue.close();
    },
  };
};
