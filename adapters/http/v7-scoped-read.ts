import { createHash, X509Certificate } from 'node:crypto';
import { request as httpRequest, type ClientRequest, type IncomingMessage } from 'node:http';
import { checkServerIdentity, connect as tlsConnect, type TLSSocket } from 'node:tls';

import { z } from 'zod';

import { classifyV7EffectTime, v7EffectDeadline, v7CompiledHaRead, v7CompiledRead, v7CompiledStatusRead, v7FixtureAddress, v7FixturePeerName, v7FixtureResponseSchema,
  v7HaFixturePeerName, v7IsStatusReadProfile, v7ReadProfileIdSchema, v7StatusProjectionSchema, type V7FixturePeer, type V7ReadOutcome,
  type V7ReadProfileId } from '#core/contract/v7-scoped-read.ts';
import type { V7AuthorizeSocket, V7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';

const loopback = v7FixtureAddress;
const syntheticBearer = z.string().regex(/^synthetic-v7-[0-9a-f]{48}$/u);
const failed = { status: 'failed' } as const;
const uncertain = { status: 'uncertain_outcome' } as const;
const statusProjection = Object.freeze(v7StatusProjectionSchema.parse({ upstreamStatus: 200, available: true }));

type SocketAuthorization = { kind: 'pinned'; permit: V7EffectPermit; signal: AbortSignal };

interface PinnedHttpsPeer {
  host: string;
  connectPort: number;
  spki: string;
  authorizeConnect: V7AuthorizeSocket;
  authorizeRequest: V7AuthorizeSocket;
}

interface PinnedRead {
  readonly trustAnchors: readonly string[];
  readonly pinnedHttpsPeer: Readonly<PinnedHttpsPeer>;
  readonly authorization: string;
  readonly connectTimeoutMs: number;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly signal: AbortSignal | undefined;
  readonly profileId: V7ReadProfileId;
}

const checkPinnedIdentity = (pin: string): typeof checkServerIdentity => (name, certificate) => {
  const invalidName = checkServerIdentity(name, certificate);
  if (invalidName) return invalidName;
  const spki = new X509Certificate(certificate.raw).publicKey.export({ type: 'spki', format: 'der' });
  if (createHash('sha256').update(spki).digest('base64url') !== pin) return new Error('Unapproved provider identity');
  return undefined;
};

const projectV7Response = (incoming: IncomingMessage, body: Buffer): V7ReadOutcome => {
  const mediaType = incoming.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
  const encoding = incoming.headers['content-encoding'] ?? 'identity';
  if (incoming.statusCode !== 200 || mediaType !== 'application/json' || encoding !== 'identity') return failed;
  let document: unknown;
  try {
    document = JSON.parse(body.toString('utf8'));
  } catch {
    return failed;
  }
  const parsed = v7FixtureResponseSchema.safeParse(document);
  return parsed.success ? { status: 'ok', projection: parsed.data } : failed;
};

const projectV7Status = (incoming: IncomingMessage): V7ReadOutcome => {
  const upstreamStatus = incoming.statusCode;
  if (!incoming.complete) return uncertain;
  if (upstreamStatus === 200) return { status: 'ok', projection: statusProjection };
  if (upstreamStatus === 401 || upstreamStatus === 403) return { status: 'failed', code: 'upstream_auth', upstreamStatus };
  if (upstreamStatus === undefined || upstreamStatus < 100 || upstreamStatus > 599) return failed;
  return { status: 'failed', code: 'upstream_http', upstreamStatus };
};

const readV7Pinned = (options: Readonly<PinnedRead>): Promise<V7ReadOutcome> => new Promise((resolve) => {
  const peer = options.pinnedHttpsPeer;
  const cancel = new AbortController();
  const pending: Promise<void>[] = [];
  const sockets: TLSSocket[] = [];
  let connectTimer: ReturnType<typeof setTimeout> | undefined;
  let sent = false;
  let settled = false;
  const finish = (outcome: V7ReadOutcome): void => {
    if (settled) return;
    settled = true;
    clearTimeout(connectTimer);
    clearTimeout(operationTimer);
    options.signal?.removeEventListener('abort', fail);
    cancel.abort();
    for (const socket of sockets) socket.destroy();
    void Promise.allSettled(pending).then(() => { resolve(outcome); });
  };
  const fail = (): void => { finish(sent ? uncertain : failed); };
  const operationTimer = setTimeout(fail, options.timeoutMs);
  const receive = (incoming: IncomingMessage): void => {
    const live = v7IsStatusReadProfile(options.profileId);
    const chunks: Buffer[] = [];
    let size = 0;
    incoming.on('error', fail);
    incoming.on('close', () => { if (!incoming.complete) fail(); });
    if (live && (incoming.headers['content-encoding'] ?? 'identity') !== 'identity') { fail(); return; }
    incoming.on('data', (chunk: Buffer) => {
      size += chunk.byteLength;
      if (size > options.maxResponseBytes) finish(live ? { status: 'failed', code: 'upstream_too_large' } : failed);
      else if (!live) chunks.push(chunk);
    });
    incoming.on('end', () => { finish(live ? projectV7Status(incoming) : projectV7Response(incoming, Buffer.concat(chunks))); });
  };
  const openSocket = (authorization: SocketAuthorization) => {
    if (authorization.signal.aborted) return;
    const secure = tlsConnect({ host: loopback, port: peer.connectPort, servername: peer.host, ca: [...options.trustAnchors],
      checkServerIdentity: checkPinnedIdentity(peer.spki), rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] });
    sockets.push(secure);
    connectTimer = setTimeout(fail, options.connectTimeoutMs);
    secure.on('error', fail);
    const sendRequest = (permitted: SocketAuthorization) => {
      if (permitted.signal.aborted) return undefined;
      let outgoing: ClientRequest;
      try {
        outgoing = httpRequest({ method: v7CompiledRead.method, path: options.profileId === 'ha.rest.status.v1' ? v7CompiledHaRead.path
          : options.profileId === 'fixture.status.v1' ? v7CompiledStatusRead.path : v7CompiledRead.path,
          setHost: false, createConnection: () => secure,
          headers: { host: peer.host, 'user-agent': 'ztab-v7-executor', accept: 'application/json', authorization: options.authorization } });
      } catch {
        fail();
        return undefined;
      }
      sent = true;
      outgoing.on('error', fail);
      outgoing.on('response', receive);
      outgoing.end();
      return 'request-issued' as const;
    };
    secure.once('secureConnect', () => {
      clearTimeout(connectTimer);
      if (settled || !secure.authorized) {
        fail();
        return;
      }
      pending.push(peer.authorizeRequest(cancel.signal, (permit) => { return sendRequest({ kind: 'pinned', permit, signal: cancel.signal }); })
        .then(() => { if (!sent) fail(); }, fail));
    });
  };
  if (options.signal?.aborted) { fail(); return; }
  options.signal?.addEventListener('abort', fail, { once: true });
  pending.push(peer.authorizeConnect(cancel.signal, (permit) => {
    openSocket({ kind: 'pinned', permit, signal: cancel.signal });
    return undefined;
  }).then(() => { if (sockets.length === 0) fail(); }, fail));
});

export const sendV7ScopedRead = (peer: Readonly<V7FixturePeer>, bytes: Uint8Array, deadline: number, clock: () => number | undefined,
  authorize: V7AuthorizeSocket, signal?: AbortSignal, profileId: V7ReadProfileId = 'fixture.read.v1'): Promise<V7ReadOutcome> => {
  if (!v7ReadProfileIdSchema.safeParse(profileId).success) return Promise.resolve(failed);
  const now = clock();
  if (now === undefined || classifyV7EffectTime(now, v7EffectDeadline(deadline)) !== 'covered' || peer.address !== loopback) return Promise.resolve(failed);
  const token = syntheticBearer.safeParse(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1'));
  if (!token.success) return Promise.resolve(failed);
  const host = profileId === 'ha.rest.status.v1' ? v7HaFixturePeerName : v7FixturePeerName;
  return readV7Pinned({
    trustAnchors: [peer.ca],
    pinnedHttpsPeer: { host, connectPort: peer.port, spki: peer.spki, authorizeConnect: authorize, authorizeRequest: authorize },
    authorization: `Bearer ${token.data}`, connectTimeoutMs: v7IsStatusReadProfile(profileId) ? Math.min(3000, deadline - now) : 2000,
    timeoutMs: Math.min(5000, deadline - now), maxResponseBytes: v7IsStatusReadProfile(profileId) ? 1024 : 8192, signal, profileId,
  });
};
