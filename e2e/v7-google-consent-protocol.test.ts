import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, sign, verify, X509Certificate, type KeyObject } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer, request, Server, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { connect as connectTcp } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { describe, expect, it, vi, type Mock } from 'vitest';

import { openV7DataKey, sealV7DataKey } from '#adapters/crypto/v7-hpke.ts';
import type { V7OAuthCheckpointStore } from '#adapters/crypto/v7-oauth-checkpoint.ts';
import { exchangeV7DesktopCode, listenV7DesktopCallback } from '#adapters/google/v7-desktop.ts';
import {
  parseV7OAuthRecord, v7OAuthCheckpointMatches, v7OAuthDigestBytes, v7OAuthGenerationMatches, v7OAuthHeadMatches,
  v7OAuthMaterialAad, v7OAuthMaterialHead, v7OAuthRecipientInfo, v7OAuthSigningBytes, type V7OAuthCheckpoint,
  type V7OAuthGeneration, type V7OAuthGenerationAuthority, type V7OAuthHeadRef,
} from '#core/contract/v7-oauth.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';
import { err, ok } from '#core/domain/result.ts';
import { runV7GoogleConsent } from '../apps/owner/src/oauth-v7/consent.ts';
import type { V7OAuthGenerationStore } from '../apps/owner/src/oauth-v7/generation-store.ts';
import { selfSignedCertificate } from './self-signed-certificate.ts';

const scope = 'https://www.googleapis.com/auth/drive.file';
const tokenHost = 'oauth2.googleapis.com';
const tokenEndpoint = `https://${tokenHost}/token` as const;
const issuer = 'https://accounts.google.com';
const codeSentinel = 'synthetic-consent-code/+=';
const refreshSentinel = 'synthetic-consent-refresh';
const accessSentinel = 'synthetic-consent-access';
const sha256 = (data: Uint8Array | string) => createHash('sha256').update(data).digest('base64url');
const keys = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const spki = (key: KeyObject) => key.export({ type: 'spki', format: 'der' });
const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const owner = keys();
const writer = keys();
const executor = keys();
const recovery = keys();
const checkpointSigner = keys();
const providerSigner = keys();
const cert = selfSignedCertificate(tokenHost);
const otherCert = selfSignedCertificate(tokenHost);
const wrongName = selfSignedCertificate('foreign.fixture.invalid');
const twoRecipients = { executorKid: sha256(spki(executor.publicKey)), recoveryKid: sha256(spki(recovery.publicKey)) };
const approved: V7OAuthGenerationAuthority = {
  issuer, tokenEndpoint, scopes: [scope], provider: 'google', clientId: 'approved-synthetic-desktop', accountSubject: 'approved-subject',
  tenantId: id(1), poolId: id(2), familyId: id(3), generationId: id(4), audience: sha256('fixture audience'), ownerKid: sha256(spki(owner.publicKey)),
  writer: { executorId: id(5), epoch: 2, signingKid: sha256(spki(writer.publicKey)) },
};
const desktop = { kind: 'desktop', clientId: approved.clientId, tokenEndpoint };
const matchingIdentity = { issuer, clientId: approved.clientId, accountSubject: approved.accountSubject, scopes: [scope] };
const blankSig = Buffer.alloc(64).toString('base64url');
const signed = <T extends V7OAuthGeneration | V7OAuthCheckpoint>(record: T, key: KeyObject): T => ({ ...record,
  signature: sign('sha256', v7OAuthSigningBytes(record), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url'),
});
const verifies = (record: V7OAuthGeneration | V7OAuthCheckpoint, key: KeyObject) => verify('sha256', v7OAuthSigningBytes(record),
  { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(record.signature, 'base64url'));
const expectNoRaw = (value: string, extra: string[] = []) => {
  for (const sentinel of [codeSentinel, refreshSentinel, accessSentinel, ...extra]) expect(value).not.toContain(sentinel);
};

type Ports = Parameters<typeof runV7GoogleConsent>[2];
type Attempt = Parameters<typeof exchangeV7DesktopCode>[1];
type Callback = (request: unknown) => void;
type Claims = { issuer: string; clientId: string; accountSubject: string; scopes: string[]; scopesVerified: boolean;
  issuedAt: number; expiresAt: number; requestDigest: string; accessDigest: string; refreshDigest: string };

const providerReply = (body: Buffer, overrides: Partial<Claims> = {}, key = providerSigner.privateKey) => {
  const now = Date.now();
  const claims: Claims = { ...matchingIdentity, scopesVerified: true, issuedAt: now - 1, expiresAt: now + 30_000,
    requestDigest: sha256(body), accessDigest: sha256(accessSentinel), refreshDigest: sha256(refreshSentinel), ...overrides };
  const signedInput = JSON.stringify(['ztab-v7-google-desktop-fixture', claims.issuer, claims.clientId, claims.accountSubject, claims.scopes,
    claims.scopesVerified, claims.issuedAt, claims.expiresAt, claims.requestDigest, claims.accessDigest, claims.refreshDigest]);
  const signature = sign('sha256', Buffer.from(signedInput), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return { access_token: accessSentinel, refresh_token: refreshSentinel, token_type: 'Bearer', evidence: { claims, signature } };
};

const readBody = async (input: IncomingMessage) => {
  const chunks: Buffer[] = [];
  for await (const chunk of input) if (Buffer.isBuffer(chunk)) chunks.push(chunk);
  return Buffer.concat(chunks);
};
const serve = async <T>(server: Server | ReturnType<typeof createHttpsServer>, use: (port: number) => Promise<T>) => {
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected fixture listener');
    return await use(addr.port);
  } finally {
    await new Promise<void>((resolve) => {
      server.close(() => { resolve(); });
      server.closeAllConnections();
    });
  }
};

const answerJson = (output: ServerResponse, body: unknown) => { output.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body)); };
type Answer = (output: ServerResponse, body: Buffer) => void;
const fixturePin = (port: number, certificate = cert) => ({ port, ca: certificate.cert,
  spki: sha256(spki(new X509Certificate(certificate.cert).publicKey)), proofKey: spki(providerSigner.publicKey).toString('base64url') });
const withProvider = <T>(use: (pin: ReturnType<typeof fixturePin>, seen: ReturnType<typeof providerRequests>) => Promise<T>,
  answer: Answer = (output, body) => { answerJson(output, providerReply(body)); }, certificate = cert) => {
  const seen = providerRequests();
  return serve(createHttpsServer(certificate, (input, output) => {
    seen.requests.push({ method: input.method, target: input.url, host: input.headers.host, type: input.headers['content-type'] });
    void readBody(input).then((body) => {
      seen.forms.push(new URLSearchParams(body.toString()));
      answer(output, body);
      body.fill(0);
    }).catch(() => { output.destroy(); });
  }), (port) => use(fixturePin(port, certificate), seen));
};
const providerRequests = () => ({ requests: new Array<{ method: string | undefined; target: string | undefined; host: string | undefined; type: string | undefined }>(),
  forms: new Array<URLSearchParams>() });

const callbackUrl = (authUrl: string) => {
  const auth = new URL(authUrl);
  const redirect = new URL(auth.searchParams.get('redirect_uri') ?? '');
  redirect.searchParams.set('state', auth.searchParams.get('state') ?? '');
  redirect.searchParams.set('code', codeSentinel);
  return redirect;
};
const callLoopback = (url: URL, options: { method?: string; target?: string; headers?: string[] } = {}) =>
  new Promise<{ status: number | undefined; body: string; headers: IncomingMessage['headers'] }>((resolve, reject) => {
    const call = request({ host: '127.0.0.1', port: url.port, method: options.method ?? 'GET', path: options.target ?? `${url.pathname}${url.search}`,
      ...(options.headers ? { headers: options.headers } : {}), agent: false }, (incoming) => {
      void readBody(incoming).then((body) => { resolve({ status: incoming.statusCode, body: body.toString(), headers: incoming.headers }); }, reject);
    });
    call.once('error', reject);
    call.end();
  });
const malformedCallback = (port: number) => new Promise<void>((resolve, reject) => {
  const socket = connectTcp({ host: '127.0.0.1', port }, () => { socket.end('Not an HTTP request\r\n\r\n'); });
  socket.once('error', reject);
  socket.once('close', () => { resolve(); });
  socket.setTimeout(1000, () => { socket.destroy(new Error('Fixture callback did not close')); });
});
const consentBrowser = async (authorization: string) => {
  expect(await callLoopback(callbackUrl(authorization))).toMatchObject({ status: 204, body: '', headers: { 'cache-control': 'no-store' } });
};
const refusedStore = () => ({ issue: vi.fn<V7OAuthGenerationStore['issue']>().mockResolvedValue(err('conflict')) });
const portsWith = (overrides: Partial<Ports> = {}): Ports => ({ listen: listenV7DesktopCallback,
  openBrowser: consentBrowser, exchange: () => Promise.resolve(undefined), generationStore: refusedStore(), ...overrides });

const withGenerationStore = async <T>(cut: 'none' | 'conflict' | 'lost-readback', use: (fixture: {
  store: { issue: Mock<V7OAuthGenerationStore['issue']> }; checkpoint: V7OAuthCheckpointStore;
  files: { generationFile: string; checkpointFile: string };
}) => Promise<T>) => {
  const temp = await mkdtemp(join(tmpdir(), 'v7-desktop-generation-'));
  try {
    const generationFile = join(temp, 'sealed');
    const checkpointFile = join(temp, 'current');
    const checkpoint: V7OAuthCheckpointStore = {
      async readCurrent(family) {
        const result = parseV7OAuthRecord(await readFile(checkpointFile));
        if (!result.ok || result.value.kind !== 'oauth-checkpoint' || !verifies(result.value, checkpointSigner.publicKey) ||
          family.familyId !== result.value.body.head.familyId || family.tenantId !== result.value.body.head.tenantId) return err('suspended');
        return ok(result.value);
      },
      async compareAndSwap(expected, next) {
        if (expected !== null || cut === 'conflict' || !verifies(next, checkpointSigner.publicKey)) return err('conflict');
        await writeFile(checkpointFile, v7CanonicalBytes(next), { flag: 'wx', mode: 0o600 });
        return ok(undefined);
      },
    };
    const store = {
      issue: vi.fn<V7OAuthGenerationStore['issue']>(async (authority, refresh) => {
        const header = { ...authority, revision: 1, priorDigest: null } as const;
        const recipients = [{ purpose: 'executor-recipient', kid: twoRecipients.executorKid }, { purpose: 'recovery-recipient', kid: twoRecipients.recoveryKid }] as const;
        const materialCtx: Parameters<typeof v7OAuthMaterialAad>[0] = {
          kind: 'oauth-generation', body: { ...header, material: { recipients: [{ ...recipients[0] }, { ...recipients[1] }] } },
        };
        const aad = v7OAuthMaterialAad(materialCtx);
        const key = randomBytes(32);
        const nonce = randomBytes(12);
        let generation: V7OAuthGeneration;
        try {
          const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
          const sealed = Buffer.concat([cipher.update(refresh), cipher.final(), cipher.getAuthTag()]);
          const wrappedExecutor = await sealV7DataKey(executor.publicKey, v7OAuthRecipientInfo(materialCtx, twoRecipients.executorKid), aad, key);
          const wrappedRecovery = await sealV7DataKey(recovery.publicKey, v7OAuthRecipientInfo(materialCtx, twoRecipients.recoveryKid), aad, key);
          generation = signed({ format: 7, kind: 'oauth-generation', signature: blankSig,
            body: { ...header, material: { nonce: nonce.toString('base64url'), sealedValue: sealed.toString('base64url'),
              recipients: [{ ...recipients[0], ...wrappedExecutor }, { ...recipients[1], ...wrappedRecovery }] } } }, owner.privateKey);
        } finally { key.fill(0); }
        if (!v7OAuthGenerationMatches(generation.body, approved, twoRecipients)) return err('conflict');
        const wire = v7CanonicalBytes(generation);
        await writeFile(generationFile, wire, { flag: 'wx', mode: 0o600 });
        const disk = await readFile(generationFile);
        const parsed = parseV7OAuthRecord(disk);
        if (!disk.equals(wire) || !parsed.ok || parsed.value.kind !== 'oauth-generation' || !verifies(parsed.value, owner.publicKey)) return err('suspended');
        const head = v7OAuthMaterialHead(parsed.value, sha256(v7OAuthDigestBytes(parsed.value)));
        const next = signed({ format: 7, kind: 'oauth-checkpoint', signature: blankSig, body: { head, phase: { kind: 'current' } } }, checkpointSigner.privateKey);
        if (!(await checkpoint.compareAndSwap(null, next)).ok) return err('conflict');
        if (cut === 'lost-readback') throw new Error(refreshSentinel);
        const readback = await checkpoint.readCurrent(approved);
        return readback.ok && v7OAuthCheckpointMatches(readback.value.body, next.body) ? ok(head) : err('suspended');
      }),
    };
    return await use({ store, checkpoint, files: { generationFile, checkpointFile } });
  } finally { await rm(temp, { recursive: true, force: true }); }
};

const verifiedGeneration = async (wire: Buffer) => {
  const record = parseV7OAuthRecord(wire);
  if (!record.ok || record.value.kind !== 'oauth-generation') throw new Error('Expected signed generation');
  const generation = record.value;
  expect(verifies(generation, owner.publicKey)).toBe(true);
  expect(v7OAuthGenerationMatches(generation.body, approved, twoRecipients)).toBe(true);
  const { recipients, nonce, sealedValue } = generation.body.material;
  const aad = v7OAuthMaterialAad(generation);
  for (const [wrap, pair] of [[recipients[0], executor], [recipients[1], recovery]] as const) {
    const key = await openV7DataKey({ key: pair.privateKey, publicKey: pair.publicKey }, v7OAuthRecipientInfo(generation, wrap.kid), aad, wrap);
    if (!key) throw new Error('Expected recipient decryption');
    const sealed = Buffer.from(sealedValue, 'base64url');
    const cipher = createDecipheriv('aes-256-gcm', key, Buffer.from(nonce, 'base64url')).setAAD(aad).setAuthTag(sealed.subarray(-16));
    const material = Buffer.concat([cipher.update(sealed.subarray(0, -16)), cipher.final()]);
    try { expect(material.equals(Buffer.from(refreshSentinel))).toBe(true); }
    finally { material.fill(0); key.fill(0); }
  }
  return v7OAuthMaterialHead(generation, sha256(v7OAuthDigestBytes(generation)));
};

const fakeHead: V7OAuthHeadRef = { tenantId: approved.tenantId, familyId: approved.familyId, generationId: approved.generationId,
  generationDigest: sha256('candidate generation'), headDigest: sha256('candidate generation'), revision: 1, writerEpoch: approved.writer.epoch };
const matchingExchange = () => Promise.resolve({ identity: matchingIdentity, refresh: Buffer.from(refreshSentinel) });
const bad = (error: 'invalid' | 'suspended') => ({ ok: false, error });
const latch = () => {
  let resolve: () => void = () => undefined;
  const promise = new Promise<void>((complete) => { resolve = complete; });
  return { promise, resolve };
};

const directAttempt = (signal = new AbortController().signal): Attempt => ({ clientId: approved.clientId,
  redirectUri: 'http://127.0.0.1:49153/oauth/callback', code: Buffer.from(codeSentinel), verifier: Buffer.from(randomBytes(32).toString('base64url')), signal });

describe('v7 attended Google desktop consent fixture', () => {
  it('claims one loopback callback, exchanges once and witnesses the exact signed and sealed genesis', async () => {
    await withGenerationStore('none', async ({ store, files, checkpoint }) => withProvider(async (pin, seen) => {
      const browserUrls: string[] = [];
      const exchange = vi.fn((attempt: Attempt) => exchangeV7DesktopCode(pin, attempt));
      const result = await runV7GoogleConsent(desktop, approved, portsWith({ exchange, generationStore: store,
        async openBrowser(url) {
          browserUrls.push(url);
          const callback = callbackUrl(url);
          const responses = await Promise.allSettled([callLoopback(callback), callLoopback(callback)]);
          expect(responses[0]).toMatchObject({ status: 'fulfilled', value: { status: 204, body: '' } });
        },
      }));
      const auth = new URL(browserUrls[0] ?? '');
      const callback = callbackUrl(auth.href);
      expect(auth.origin + auth.pathname).toBe(`${issuer}/o/oauth2/v2/auth`);
      expect(auth.searchParams.get('state')).toMatch(/^[\w-]{43}$/u);
      expect(seen.requests).toEqual([{ method: 'POST', target: '/token', host: tokenHost, type: 'application/x-www-form-urlencoded' }]);
      const form = seen.forms[0];
      const verifier = form?.get('code_verifier') ?? '';
      expect(Buffer.from(verifier, 'base64url').byteLength).toBe(32);
      expect(Object.fromEntries(form ?? [])).toEqual({ grant_type: 'authorization_code', client_id: approved.clientId, code: codeSentinel,
        code_verifier: verifier, redirect_uri: callback.origin + callback.pathname });
      expect(Object.fromEntries(auth.searchParams)).toEqual({ response_type: 'code', access_type: 'offline', prompt: 'consent',
        code_challenge_method: 'S256', code_challenge: sha256(verifier), state: callback.searchParams.get('state'), scope,
        client_id: approved.clientId, redirect_uri: callback.origin + '/oauth/callback' });
      expect(exchange).toHaveBeenCalledTimes(1);
      const exchangeInput = exchange.mock.calls[0]?.[0];
      expect(exchangeInput?.code.every((byte) => byte === 0)).toBe(true);
      expect(exchangeInput?.verifier.every((byte) => byte === 0)).toBe(true);
      expect(store.issue).toHaveBeenCalledTimes(1);
      expect(store.issue).toHaveBeenCalledWith(approved, Buffer.alloc(refreshSentinel.length));
      const wire = await readFile(files.generationFile);
      const independent = await checkpoint.readCurrent(approved);
      const head = await verifiedGeneration(wire);
      if (!independent.ok) throw new Error('Expected independent current checkpoint');
      expect(independent.value.body.phase.kind).toBe('current');
      expect(v7OAuthHeadMatches(independent.value.body.head, head)).toBe(true);
      expect(result).toEqual(ok(head));
      expectNoRaw(wire.toString() + await readFile(files.checkpointFile, 'utf8') + JSON.stringify(result), [verifier]);
      await expect(callLoopback(callback)).rejects.toMatchObject({ code: 'ECONNREFUSED' });
      expect(seen.requests).toHaveLength(1);
    }));
  });

  it.each(['wrong state', 'wrong port', 'wrong host', 'wrong path', 'absolute target', 'wrong method', 'duplicate', 'mixed',
    'denied', 'unknown key', 'fragment', 'malformed escape', 'duplicate host', 'body framing', 'expect continue', 'other expectation',
    'upgrade', 'connect', 'malformed request'] as const)('rejects callback: %s', async (scenario) => {
    const exchange = vi.fn(matchingExchange);
    const generationStore = refusedStore();
    let last: URL | undefined;
    let completed: ReturnType<typeof callLoopback> | Promise<void> | undefined;
    const result = await runV7GoogleConsent(desktop, approved, portsWith({ exchange, generationStore, async openBrowser(authorization) {
      const url = callbackUrl(authorization);
      last = url;
      if (scenario === 'wrong state') url.searchParams.set('state', 'x'.repeat(43));
      if (scenario === 'wrong path') url.pathname = '/other';
      if (scenario === 'duplicate') url.searchParams.append('state', url.searchParams.get('state') ?? '');
      if (scenario === 'mixed' || scenario === 'denied') url.searchParams.set('error', 'access_denied');
      if (scenario === 'denied') url.searchParams.delete('code');
      if (scenario === 'unknown key') url.searchParams.set('other', 'value');
      let options: NonNullable<Parameters<typeof callLoopback>[1]> = {};
      if (scenario === 'absolute target') options = { target: url.href };
      if (scenario === 'fragment') options = { target: `${url.pathname}${url.search}#fragment` };
      if (scenario === 'malformed escape') options = { target: `${url.pathname}${url.search}%xz` };
      if (scenario === 'malformed request') { completed = malformedCallback(Number(url.port)); await completed; return; }
      if (scenario === 'wrong method') options = { method: 'POST' };
      if (scenario === 'connect') options = { method: 'CONNECT', target: url.host };
      if (scenario === 'wrong host') options = { headers: ['Host', `localhost:${url.port}`] };
      if (scenario === 'wrong port') options = { headers: ['Host', '127.0.0.1:1'] };
      if (scenario === 'duplicate host') options = { headers: ['Host', url.host, 'Host', url.host] };
      if (scenario === 'body framing') options = { headers: ['Host', url.host, 'Content-Length', '0'] };
      if (scenario === 'expect continue') options = { headers: ['Host', url.host, 'Expect', '100-continue'] };
      if (scenario === 'other expectation') options = { headers: ['Host', url.host, 'Expect', 'other'] };
      if (scenario === 'upgrade') options = { headers: ['Host', url.host, 'Upgrade', 'other', 'Connection', 'upgrade'] };
      completed = callLoopback(url, options);
      await completed;
    } }), 2000);
    expect(result).toEqual(bad('invalid'));
    if (!completed) throw new Error('Expected callback request');
    if (scenario === 'connect') await expect(completed).rejects.toMatchObject({ code: 'ECONNRESET' });
    else if (scenario === 'malformed request') await completed;
    else await expect(completed).resolves.toMatchObject({ status: 204, body: '' });
    expect(exchange).not.toHaveBeenCalled();
    expect(generationStore.issue).not.toHaveBeenCalled();
    if (!last) throw new Error('Expected browser invocation');
    await expect(callLoopback(last)).rejects.toMatchObject({ code: 'ECONNREFUSED' });
  });

  it.each(['foreign peer', 'duplicate claim'] as const)('checks the callback port boundary: %s', async (which) => {
    let receive: Callback = () => { throw new Error('Not listening'); };
    const generationStore = { issue: vi.fn<V7OAuthGenerationStore['issue']>().mockResolvedValue(ok(fakeHead)) };
    const exchange = vi.fn(matchingExchange);
    const result = await runV7GoogleConsent(desktop, approved, portsWith({ exchange, generationStore,
      listen: (callback) => { receive = callback; return listenV7DesktopCallback(callback); },
      openBrowser(authorization) {
        const url = callbackUrl(authorization);
        const request = { method: 'GET', target: url.pathname + url.search, host: url.host, peer: which === 'foreign peer' ? '::1' : '127.0.0.1' };
        receive(request);
        receive({ ...request, peer: '127.0.0.1' });
        return Promise.resolve();
      },
    }));
    const samePeer = which === 'duplicate claim';
    expect(result).toEqual(samePeer ? ok(fakeHead) : bad('invalid'));
    expect(exchange).toHaveBeenCalledTimes(samePeer ? 1 : 0);
    expect(generationStore.issue).toHaveBeenCalledTimes(samePeer ? 1 : 0);
  });

  it.each(['desktop', 'authority', 'client', 'timeout'] as const)('never binds or opens for invalid preflight: %s', async (fault) => {
    const listen = vi.fn(listenV7DesktopCallback);
    const openBrowser = vi.fn(consentBrowser);
    const exchange = vi.fn(matchingExchange);
    const generationStore = refusedStore();
    expect(await runV7GoogleConsent(fault === 'desktop' ? { ...desktop, tokenEndpoint: 'https://foreign.invalid/token' } :
      fault === 'client' ? { ...desktop, clientId: 'foreign' } : desktop, fault === 'authority' ? { ...approved, scopes: [scope, 'extra'] } : approved,
    portsWith({ listen, openBrowser, exchange, generationStore }), fault === 'timeout' ? 120_001 : 5000)).toEqual(bad('invalid'));
    expect(listen).not.toHaveBeenCalled();
    expect(openBrowser).not.toHaveBeenCalled();
    expect(exchange).not.toHaveBeenCalled();
    expect(generationStore.issue).not.toHaveBeenCalled();
  });

  it.each(['timeout', 'browser failure', 'listener failure', 'bad bound port'] as const)('stops cleanly on %s', async (fault) => {
    let url: URL | undefined;
    const exchange = vi.fn(matchingExchange);
    const generationStore = refusedStore();
    const close = vi.fn(() => Promise.resolve());
    const result = await runV7GoogleConsent(desktop, approved, portsWith({ exchange, generationStore,
      listen: fault === 'listener failure' ? () => Promise.reject(new Error(codeSentinel)) :
        fault === 'bad bound port' ? () => Promise.resolve({ port: 0, close }) : listenV7DesktopCallback,
      openBrowser(authorization) {
        url = callbackUrl(authorization);
        return fault === 'browser failure' ? Promise.reject(new Error(codeSentinel)) : new Promise(() => undefined);
      },
    }), fault === 'timeout' ? 100 : 5000);
    expect(result).toEqual(bad('suspended'));
    expect(exchange).not.toHaveBeenCalled();
    expect(generationStore.issue).not.toHaveBeenCalled();
    if (fault === 'bad bound port') expect(close).toHaveBeenCalledOnce();
    if (url) await expect(callLoopback(url)).rejects.toMatchObject({ code: 'ECONNREFUSED' });
  });

  it('closes a loopback listener without an address witness', async () => {
    const address = vi.spyOn(Server.prototype, 'address').mockReturnValueOnce(null);
    try { await expect(listenV7DesktopCallback(vi.fn())).rejects.toThrow('Desktop fixture exchange refused'); }
    finally { address.mockRestore(); }
  });

  it.each(['deadline', 'close failure'] as const)('does not exchange after a callback followed by %s', async (which) => {
    let now = 100;
    const clock = vi.spyOn(performance, 'now').mockImplementation(() => now);
    const exchange = vi.fn(matchingExchange);
    try {
      const result = await runV7GoogleConsent(desktop, approved, portsWith({ exchange, async listen(receive) {
        const listener = await listenV7DesktopCallback(receive);
        return { port: listener.port, async close() {
          await listener.close();
          if (which === 'close failure') throw new Error(codeSentinel);
          now += 5001;
        } };
      } }), 5000);
      expect(result).toEqual(bad('suspended'));
      expect(exchange).not.toHaveBeenCalled();
    } finally { clock.mockRestore(); }
  });

  it('closes a listener bound after the deadline and does not launch a browser', async () => {
    const openBrowser = vi.fn(consentBrowser);
    let socketPort = 0;
    const bound = latch();
    const result = await runV7GoogleConsent(desktop, approved, portsWith({ openBrowser, async listen(receive) {
      await delay(50);
      const listener = await listenV7DesktopCallback(receive);
      socketPort = listener.port;
      return { port: socketPort, async close() { await listener.close(); bound.resolve(); } };
    } }), 10);
    expect(result).toEqual(bad('suspended'));
    await bound.promise;
    expect(openBrowser).not.toHaveBeenCalled();
    await expect(callLoopback(new URL(`http://127.0.0.1:${socketPort}/oauth/callback`))).rejects.toMatchObject({ code: 'ECONNREFUSED' });
  });

  it('wipes a late exchange reply without issuing a generation', async () => {
    const generationStore = refusedStore();
    const refresh = Buffer.from(refreshSentinel);
    const returned = latch();
    const exchange = vi.fn(async (attempt: Attempt) => {
      await new Promise<void>((resolve) => { attempt.signal.addEventListener('abort', () => { resolve(); }, { once: true }); });
      returned.resolve();
      return { identity: matchingIdentity, refresh };
    });
    expect(await runV7GoogleConsent(desktop, approved, portsWith({ exchange, generationStore }), 200)).toEqual(bad('suspended'));
    expect(exchange).toHaveBeenCalledOnce();
    await returned.promise;
    expect(refresh.every((byte) => byte === 0)).toBe(true);
    expect(generationStore.issue).not.toHaveBeenCalled();
  });

  it.each(['wrong CA', 'wrong name', 'wrong SPKI', 'endpoint override'] as const)('sends zero HTTP requests with %s', async (which) => {
    await withProvider(async (pin, seen) => {
      const overridden = which === 'wrong CA' ? { ...pin, ca: otherCert.cert } : which === 'wrong SPKI' ? { ...pin, spki: sha256('foreign pin') } :
        which === 'endpoint override' ? { ...pin, endpoint: 'https://foreign.invalid/token' } : pin;
      const generationStore = refusedStore();
      expect(await runV7GoogleConsent(desktop, approved, portsWith({ generationStore,
        exchange: (attempt) => exchangeV7DesktopCode(overridden, attempt),
      }))).toEqual(bad('suspended'));
      expect(seen.requests).toHaveLength(0);
      expect(generationStore.issue).not.toHaveBeenCalled();
    }, undefined, which === 'wrong name' ? wrongName : cert);
  });

  it('never sends bytes to a redirect observer or retries the token POST', async () => {
    const observer = vi.fn((_input: IncomingMessage, output: ServerResponse) => { output.end(); });
    await serve(createHttpServer(observer), (port) => withProvider(async (pin, seen) => {
      const generationStore = refusedStore();
      expect(await runV7GoogleConsent(desktop, approved, portsWith({ generationStore,
        exchange: (attempt) => exchangeV7DesktopCode(pin, attempt),
      }))).toEqual(bad('suspended'));
      expect(seen.requests).toHaveLength(1);
      expect(observer).not.toHaveBeenCalled();
      expect(generationStore.issue).not.toHaveBeenCalled();
    }, (output) => { output.writeHead(307, { location: `http://127.0.0.1:${port}/unapproved` }).end(); }));
  });

  it.each(['truncated', 'oversize', 'wrong media', 'multiple media', 'encoded', 'bad json', 'bad utf8', 'lost reply', 'hang'] as const)(
    'consumes no untrusted material on %s', async (which) => withProvider(async (pin, seen) => {
      const generationStore = refusedStore();
      const result = await runV7GoogleConsent(desktop, approved, portsWith({ generationStore,
        exchange: (attempt) => exchangeV7DesktopCode(pin, attempt),
      }), which === 'hang' ? 250 : 5000);
      expect(result).toEqual(bad('suspended'));
      expect(seen.requests).toHaveLength(1);
      expect(generationStore.issue).not.toHaveBeenCalled();
      expectNoRaw(JSON.stringify(result));
    }, (output) => {
      const media = { 'content-type': 'application/json' };
      if (which === 'truncated') output.writeHead(200, { ...media, 'content-length': 1000 }).end(refreshSentinel);
      if (which === 'oversize') output.writeHead(200, media).end(Buffer.alloc(32_769, 0x61));
      if (which === 'wrong media') output.writeHead(200, { 'content-type': 'text/plain' }).end(accessSentinel);
      if (which === 'multiple media') output.writeHead(200, ['Content-Type', 'application/json', 'Content-Type', 'text/plain']).end(accessSentinel);
      if (which === 'encoded') output.writeHead(200, { ...media, 'content-encoding': 'gzip' }).end(accessSentinel);
      if (which === 'bad json') output.writeHead(200, media).end(refreshSentinel);
      if (which === 'bad utf8') output.writeHead(200, media).end(Buffer.from([0xff]));
      if (which === 'lost reply') output.destroy(new Error(refreshSentinel));
    }),
  );

  it.each([
    { patch: { issuer: 'https://foreign.invalid' }, result: 'invalid' }, { patch: { clientId: 'foreign' }, result: 'invalid' },
    { patch: { accountSubject: 'foreign-subject' }, result: 'invalid' }, { patch: { scopes: ['wrong-scope'] }, result: 'invalid' },
    { patch: { scopes: [scope, 'extra'] }, result: 'invalid' }, { patch: { scopes: [] }, result: 'suspended' },
    { patch: { scopesVerified: false }, result: 'suspended' }, { patch: { expiresAt: 1 }, result: 'suspended' },
    { patch: { issuedAt: Number.MAX_SAFE_INTEGER }, result: 'suspended' }, { patch: { issuedAt: 0 }, result: 'suspended' },
    { patch: { requestDigest: sha256('another consent') }, result: 'suspended' }, { patch: { accessDigest: sha256('different access') }, result: 'suspended' },
    { patch: { refreshDigest: sha256('different refresh') }, result: 'suspended' },
  ] as const)('rejects signed claims patch $patch', async ({ patch, result }) => {
    const overrides = 'scopes' in patch ? { ...patch, scopes: [...patch.scopes] } : patch;
    await withProvider(async (pin, seen) => {
      const generationStore = refusedStore();
      expect(await runV7GoogleConsent(desktop, approved, portsWith({ generationStore,
        exchange: (attempt) => exchangeV7DesktopCode(pin, attempt),
      }))).toEqual(bad(result));
      expect(seen.requests).toHaveLength(1);
      expect(generationStore.issue).not.toHaveBeenCalled();
    }, (output, body) => { answerJson(output, providerReply(body, overrides)); });
  });

  it.each(['forged proof', 'missing refresh', 'unverified identity'] as const)('rejects %s', async (which) => {
    await withProvider(async (pin, seen) => {
      const generationStore = refusedStore();
      expect(await runV7GoogleConsent(desktop, approved, portsWith({ generationStore,
        exchange: (attempt) => exchangeV7DesktopCode(pin, attempt),
      }))).toEqual(bad('suspended'));
      expect(seen.requests).toHaveLength(1);
      expect(generationStore.issue).not.toHaveBeenCalled();
    }, (output, body) => {
      const reply = providerReply(body, {}, which === 'forged proof' ? owner.privateKey : providerSigner.privateKey);
      if (which === 'missing refresh') answerJson(output, { ...reply, refresh_token: undefined });
      else if (which === 'unverified identity') answerJson(output, { ...matchingIdentity, ...reply, evidence: undefined });
      else answerJson(output, reply);
    });
  });

  it.each(['aborted', 'code size', 'invalid code bytes', 'verifier size', 'noncanonical verifier', 'foreign redirect', 'default redirect port',
    'bad proof key', 'wrong proof curve', 'proof key with trailing bytes'] as const)(
    'refuses a malformed exchange input: %s', async (which) => withProvider(async (pin, seen) => {
      const controller = new AbortController();
      const attempt = directAttempt(controller.signal);
      if (which === 'aborted') controller.abort();
      if (which === 'code size') attempt.code = Buffer.alloc(2049, 0x61);
      if (which === 'invalid code bytes') attempt.code = Buffer.from([0xff]);
      if (which === 'verifier size') attempt.verifier = Buffer.alloc(42, 0x61);
      if (which === 'noncanonical verifier') attempt.verifier = Buffer.from('Z'.repeat(43));
      if (which === 'foreign redirect') attempt.redirectUri = 'http://other.invalid:49153/oauth/callback';
      if (which === 'default redirect port') attempt.redirectUri = 'http://127.0.0.1:80/oauth/callback';
      if (which === 'bad proof key') pin.proofKey = Buffer.alloc(91, 1).toString('base64url');
      if (which === 'wrong proof curve') pin.proofKey = spki(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey).toString('base64url');
      if (which === 'proof key with trailing bytes') pin.proofKey = Buffer.concat([spki(providerSigner.publicKey), Buffer.alloc(1)]).toString('base64url');
      expect(await exchangeV7DesktopCode(pin, attempt)).toBeUndefined();
      expect(seen.requests).toHaveLength(0);
    }),
  );

  it.each(['conflict', 'lost-readback'] as const)('reports no usable generation after %s, without a second exchange', async (cut) => {
    await withGenerationStore(cut, async ({ store, files }) => withProvider(async (pin, seen) => {
      const result = await runV7GoogleConsent(desktop, approved, portsWith({ generationStore: store,
        exchange: (attempt) => exchangeV7DesktopCode(pin, attempt),
      }));
      expect(result).toEqual(bad('suspended'));
      expect(store.issue).toHaveBeenCalledOnce();
      expect(seen.requests).toHaveLength(1);
      expectNoRaw((await readFile(files.generationFile)).toString() + JSON.stringify(result));
      if (cut === 'conflict') await expect(readFile(files.checkpointFile)).rejects.toMatchObject({ code: 'ENOENT' });
      else expectNoRaw(await readFile(files.checkpointFile, 'utf8'));
    }));
  });

  it.each([{ tenantId: id(6) }, { familyId: id(6) }, { generationId: id(6) }, { generationDigest: sha256('foreign') },
    { writerEpoch: 9 }, { headDigest: 'not-a-digest' }, { revision: 2 }, { extra: 'opaque' }])('refuses issue head patch %j', async (patch) => {
    const exchange = vi.fn(matchingExchange);
    const issue = vi.fn().mockResolvedValue(ok({ ...fakeHead, ...patch }));
    expect(await runV7GoogleConsent(desktop, approved, portsWith({ exchange, generationStore: { issue } }))).toEqual(bad('suspended'));
    expect(issue).toHaveBeenCalledOnce();
    expect(exchange).toHaveBeenCalledOnce();
  });

  it.each([0, 16_385])('never issues a refresh with invalid length %s', async (size) => {
    const refresh = Buffer.alloc(size, 1);
    const generationStore = refusedStore();
    expect(await runV7GoogleConsent(desktop, approved, portsWith({ generationStore,
      exchange: () => Promise.resolve({ identity: matchingIdentity, refresh }),
    }))).toEqual(bad('invalid'));
    expect(generationStore.issue).not.toHaveBeenCalled();
    expect(refresh.every((byte) => byte === 0)).toBe(true);
  });
});
