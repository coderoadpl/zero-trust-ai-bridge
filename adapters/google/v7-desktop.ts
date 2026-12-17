import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto';
import { createServer, request, type IncomingMessage, type ServerResponse } from 'node:http';
import { checkServerIdentity, connect } from 'node:tls';
import { z } from 'zod';

const loopback = '127.0.0.1';
const endpoint = new URL('https://oauth2.googleapis.com/token');
const maxReplyBytes = 32_768;
const maxProofMs = 120_000;
const p256SpkiBytes = 91;
const visible = (limit: number) => z.string().min(1).max(limit).regex(/^[!-~]+$/u);
const isCanonicalBase64url = (value: string) => Buffer.from(value, 'base64url').toString('base64url') === value;
const base64url = (length: number) => z.string().length(length).refine(isCanonicalBase64url);
const digest = base64url(43);
const fixtureSchema = z.strictObject({
  port: z.int().min(1).max(65_535), ca: z.string().min(1).max(8192), spki: digest,
  proofKey: z.string().min(1).max(256).refine(isCanonicalBase64url),
});
const attemptSchema = z.strictObject({
  clientId: visible(256), redirectUri: z.string().regex(/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/oauth\/callback$/u)
    .refine((uri) => Number(new URL(uri).port) > 0),
  code: z.custom<Uint8Array>((value) => value instanceof Uint8Array && value.buffer instanceof ArrayBuffer),
  verifier: z.custom<Uint8Array>((value) => value instanceof Uint8Array && value.buffer instanceof ArrayBuffer), signal: z.instanceof(AbortSignal),
});
const claimsSchema = z.strictObject({
  issuer: visible(256), clientId: visible(256), accountSubject: visible(256), scopes: z.array(visible(256)).min(1).max(16),
  scopesVerified: z.literal(true), issuedAt: z.int().nonnegative(), expiresAt: z.int().positive(),
  requestDigest: digest, accessDigest: digest, refreshDigest: digest,
});
const replySchema = z.strictObject({
  access_token: visible(8192), refresh_token: visible(16_384), token_type: z.literal('Bearer'),
  evidence: z.strictObject({ claims: claimsSchema, signature: base64url(86) }),
});
const sha256 = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('base64url');
const refused = () => new Error('Desktop fixture exchange refused');

export const listenV7DesktopCallback = (receive: (request: unknown) => void) => new Promise<{
  port: number; close: () => Promise<void>;
}>((resolve, reject) => {
  const empty = (response: ServerResponse) => {
    response.sendDate = false;
    response.writeHead(204, { connection: 'close', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' }).end();
  };
  const server = createServer({ maxHeaderSize: 8192, headersTimeout: 5000, requestTimeout: 5000 }, (incoming, response) => {
    const hosts = incoming.headersDistinct.host;
    const hasBody = incoming.headers['content-length'] !== undefined || incoming.headers['transfer-encoding'] !== undefined;
    empty(response);
    receive(hosts?.length === 1 && !hasBody && incoming.headers.upgrade === undefined
      ? { method: incoming.method, target: incoming.url, host: hosts[0], peer: incoming.socket.remoteAddress }
      : undefined);
  });
  const rejectExpectation = (_incoming: IncomingMessage, response: ServerResponse) => { empty(response); receive(undefined); };
  server.on('checkContinue', rejectExpectation);
  server.on('checkExpectation', rejectExpectation);
  server.on('connect', (_incoming, socket) => { socket.destroy(); receive(undefined); });
  server.on('clientError', (_error, socket) => { socket.destroy(); receive(undefined); });
  server.once('error', () => { reject(refused()); });
  server.listen({ host: loopback, port: 0 }, () => {
    const address = server.address();
    if (!address || typeof address === 'string') {
      server.close();
      reject(refused());
      return;
    }
    let closing: Promise<void> | undefined;
    resolve({ port: address.port, close: () => {
      closing ??= new Promise((closed) => {
        server.close(() => { closed(); });
        server.closeAllConnections();
      });
      return closing;
    } });
  });
});

const readResponse = async (incoming: IncomingMessage) => {
  const body = Buffer.alloc(maxReplyBytes);
  let length = 0;
  try {
    const media = incoming.headersDistinct['content-type'];
    if (incoming.statusCode !== 200 || media?.length !== 1 || media[0] !== 'application/json' ||
      incoming.headers['content-encoding'] !== undefined) throw refused();
    for await (const chunk of incoming) {
      if (!Buffer.isBuffer(chunk)) throw refused();
      try {
        if (length + chunk.length > body.length) throw refused();
        length += chunk.copy(body, length);
      } finally { chunk.fill(0); }
    }
    if (!incoming.complete) throw refused();
    const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body.subarray(0, length)));
    return replySchema.parse(parsed);
  } finally { body.fill(0); }
};

const post = async (fixture: z.infer<typeof fixtureSchema>, form: Buffer, signal: AbortSignal) => {
  signal.throwIfAborted();
  const secure = connect({
    host: loopback, port: fixture.port, servername: endpoint.hostname, ca: fixture.ca, rejectUnauthorized: true,
    minVersion: 'TLSv1.2',
    checkServerIdentity: (name, certificate) => checkServerIdentity(name, certificate) ??
      (sha256(new X509Certificate(certificate.raw).publicKey.export({ type: 'spki', format: 'der' })) === fixture.spki
        ? undefined : refused()),
  });
  const abort = () => { secure.destroy(refused()); };
  signal.addEventListener('abort', abort, { once: true });
  try {
    await new Promise<void>((resolve, reject) => {
      secure.on('error', reject);
      secure.once('close', () => { reject(refused()); });
      secure.once('secureConnect', resolve);
    });
    signal.throwIfAborted();
    return await new Promise<Awaited<ReturnType<typeof readResponse>>>((resolve, reject) => {
      const outgoing = request({
        method: 'POST', path: endpoint.pathname, setHost: false, createConnection: () => secure, signal,
        headers: { host: endpoint.host, connection: 'close', 'content-type': 'application/x-www-form-urlencoded',
          'content-length': form.length, accept: 'application/json' },
      }, (incoming) => { void readResponse(incoming).then(resolve, reject); });
      outgoing.on('error', reject);
      outgoing.end(form);
    });
  } finally { signal.removeEventListener('abort', abort); secure.destroy(); }
};

const verifiedIdentity = (reply: z.infer<typeof replySchema>, form: Buffer, key: ReturnType<typeof createPublicKey>) => {
  const { claims, signature } = reply.evidence;
  const { issuer, clientId, accountSubject, scopes, scopesVerified, issuedAt, expiresAt, requestDigest, accessDigest, refreshDigest } = claims;
  const now = Date.now();
  if (issuedAt > now || expiresAt <= now || expiresAt - issuedAt > maxProofMs || requestDigest !== sha256(form) ||
    accessDigest !== sha256(reply.access_token) || refreshDigest !== sha256(reply.refresh_token)) return undefined;
  const signed = JSON.stringify(['ztab-v7-google-desktop-fixture', issuer, clientId, accountSubject, scopes, scopesVerified,
    issuedAt, expiresAt, requestDigest, accessDigest, refreshDigest]);
  return verify('sha256', Buffer.from(signed), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'))
    ? { issuer, clientId, accountSubject, scopes } : undefined;
};

const formFor = ({ code, verifier, clientId, redirectUri }: z.infer<typeof attemptSchema>) => {
  if (code.length > 2048 || verifier.length !== 43) throw refused();
  const codeText = visible(2048).parse(Buffer.from(code.buffer, code.byteOffset, code.byteLength).toString('utf8'));
  const verifierText = base64url(43).parse(Buffer.from(verifier.buffer, verifier.byteOffset, verifier.byteLength).toString('utf8'));
  return Buffer.from(new URLSearchParams({ grant_type: 'authorization_code', client_id: clientId, redirect_uri: redirectUri,
    code: codeText, code_verifier: verifierText }).toString(), 'ascii');
};

export const exchangeV7DesktopCode = async (fixture: unknown, attempt: z.infer<typeof attemptSchema>) => {
  let form: Buffer | undefined;
  try {
    const peer = fixtureSchema.parse(fixture);
    const checked = attemptSchema.parse(attempt);
    const der = Buffer.from(peer.proofKey, 'base64url');
    const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
    if (key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' || der.length !== p256SpkiBytes ||
      !key.export({ type: 'spki', format: 'der' }).equals(der)) return undefined;
    form = formFor(checked);
    const signal = AbortSignal.any([checked.signal, AbortSignal.timeout(5000)]);
    const reply = await post(peer, form, signal);
    const identity = verifiedIdentity(reply, form, key);
    return identity ? { identity, refresh: Buffer.from(reply.refresh_token, 'ascii') } : undefined;
  } catch { return undefined; }
  finally { form?.fill(0); }
};
