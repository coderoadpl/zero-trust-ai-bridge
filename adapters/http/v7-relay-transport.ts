import { createHash, X509Certificate } from 'node:crypto';
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { checkServerIdentity, connect as tlsConnect, type TLSSocket } from 'node:tls';

import { z } from 'zod';

import { v7MailboxLimits, v7MailboxMediaType, v7MailboxRequestTimeoutMs } from '#core/contract/v7-mailbox.ts';
import { v7RelayPeerSchema, v7RelayTokenSchema } from '#core/contract/v7-relay.ts';
import { classifyV7EffectTime, v7EffectDeadline } from '#core/contract/v7-scoped-read.ts';
import type { V7AuthorizeSocket, V7EffectPermit } from '#adapters/v7-executor/effect-permit.ts';

const failed = { status: 'failed' } as const;
const uncertain = { status: 'uncertain_outcome' } as const;
const relayRequestSchema = z.strictObject({
  method: z.enum(['GET', 'POST']),
  path: z.string().max(256).regex(/^\/v7\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/u),
  body: z.instanceof(Uint8Array).refine((body) => body.byteLength <= v7MailboxLimits.requestBytes).optional(),
});

const relayAnswerSchema = z.union([
  z.strictObject({ status: z.literal('answered'), code: z.int().min(100).max(599), body: z.instanceof(Uint8Array) }),
  z.strictObject({ status: z.literal('uncertain_outcome') }),
]).catch(uncertain);

type V7RelayRequest = z.infer<typeof relayRequestSchema>;
export type V7RelayAnswer = z.infer<typeof relayAnswerSchema> | typeof failed;

type SocketAuthorization = { kind: 'pinned'; permit: V7EffectPermit; signal: AbortSignal };

interface PinnedHttpsPeer {
  host: string;
  address: string;
  connectPort: number;
  authority: string;
  spki: string;
  authorizeConnect: V7AuthorizeSocket;
  authorizeRequest: V7AuthorizeSocket;
}

interface PinnedExchange {
  readonly trustAnchors: readonly string[];
  readonly pinnedHttpsPeer: Readonly<PinnedHttpsPeer>;
  readonly authorization: string;
  readonly request: Readonly<V7RelayRequest>;
  readonly connectTimeoutMs: number;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly signal: AbortSignal | undefined;
}

const checkPinnedIdentity = (pin: string): typeof checkServerIdentity => (name, certificate) => {
  const invalidName = checkServerIdentity(name, certificate);
  if (invalidName) return invalidName;
  const spki = new X509Certificate(certificate.raw).publicKey.export({ type: 'spki', format: 'der' });
  if (createHash('sha256').update(spki).digest('base64url') !== pin) return new Error('Unapproved relay identity');
  return undefined;
};

const exchangeV7Pinned = (options: Readonly<PinnedExchange>): Promise<V7RelayAnswer> => new Promise((resolve) => {
  const peer = options.pinnedHttpsPeer;
  const cancel = new AbortController();
  const pending: Promise<void>[] = [];
  const sockets: TLSSocket[] = [];
  let connectTimer: ReturnType<typeof setTimeout> | undefined;
  let sent = false;
  let settled = false;
  const finish = (outcome: V7RelayAnswer): void => {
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
    const chunks: Buffer[] = [];
    let size = 0;
    incoming.on('data', (chunk: Buffer) => {
      size += chunk.byteLength;
      if (size > options.maxResponseBytes) fail();
      else chunks.push(chunk);
    });
    incoming.on('error', fail);
    incoming.on('close', () => { if (!incoming.complete) fail(); });
    incoming.on('end', () => {
      finish(relayAnswerSchema.parse({ status: 'answered', code: incoming.statusCode, body: new Uint8Array(Buffer.concat(chunks)) }));
    });
  };
  const openSocket = (authorization: SocketAuthorization) => {
    if (authorization.signal.aborted) return;
    const secure = tlsConnect({ host: peer.address, port: peer.connectPort, servername: peer.host, ca: [...options.trustAnchors], minVersion: 'TLSv1.3',
      checkServerIdentity: checkPinnedIdentity(peer.spki), rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] });
    sockets.push(secure);
    connectTimer = setTimeout(fail, options.connectTimeoutMs);
    secure.on('error', fail);
    const sendRequest = (permitted: SocketAuthorization) => {
      if (permitted.signal.aborted) return undefined;
      const { method, path, body } = options.request;
      const outgoing = httpRequest({ method, path, setHost: false, createConnection: () => secure,
        headers: { host: peer.authority, 'user-agent': 'ztab-v7-executor', accept: 'application/json', authorization: options.authorization,
          ...(body === undefined ? {} : { 'content-type': v7MailboxMediaType, 'content-length': String(body.byteLength) }) } });
      sent = true;
      outgoing.on('error', fail);
      outgoing.on('response', receive);
      outgoing.end(body === undefined ? undefined : Buffer.from(body.buffer, body.byteOffset, body.byteLength));
      return 'request-issued' as const;
    };
    secure.once('secureConnect', () => {
      clearTimeout(connectTimer);
      if (settled || !secure.authorized || secure.getProtocol() !== 'TLSv1.3') {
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

export const sendV7RelayRequest = (relay: unknown, token: unknown, request: unknown, deadline: number, clock: () => number | undefined,
  authorize: V7AuthorizeSocket, signal?: AbortSignal): Promise<V7RelayAnswer> => {
  const now = clock();
  const peer = v7RelayPeerSchema.safeParse(relay);
  const bearer = v7RelayTokenSchema.safeParse(token);
  const exchange = relayRequestSchema.safeParse(request);
  if (now === undefined || classifyV7EffectTime(now, v7EffectDeadline(deadline)) !== 'covered' || !peer.success || !bearer.success || !exchange.success) {
    return Promise.resolve(failed);
  }
  const origin = new URL(peer.data.origin);
  return exchangeV7Pinned({
    trustAnchors: [peer.data.ca],
    pinnedHttpsPeer: { host: origin.hostname, address: peer.data.address, connectPort: peer.data.port, authority: origin.host,
      spki: peer.data.spki, authorizeConnect: authorize, authorizeRequest: authorize },
    authorization: `Bearer ${bearer.data}`, request: exchange.data, connectTimeoutMs: 2000,
    timeoutMs: Math.min(v7MailboxRequestTimeoutMs, deadline - now), maxResponseBytes: v7MailboxLimits.requestBytes, signal,
  });
};
