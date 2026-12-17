import { createHash, verify, X509Certificate, type KeyObject } from 'node:crypto';
import { request, type ClientRequest } from 'node:http';
import { connect } from 'node:tls';
import { z } from 'zod';

const hostname = 'oauth2.googleapis.com';
const endpoint = 'https://oauth2.googleapis.com/token';
const digest = z.string().regex(/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u);
const visible = z.string().min(1).max(256).regex(/^[!-~]+$/u);
const token = z.string().min(1).max(8192).regex(/^[!-~]+$/u);
const binding = z.strictObject({
  clientId: visible, issuer: z.literal('https://accounts.google.com'), accountSubject: visible,
  tokenEndpoint: z.literal(endpoint), scopes: z.array(visible).min(1).max(16)
    .refine((scopes) => scopes.every((scope, index) => index === 0 || scope > (scopes[index - 1] ?? ''))),
  audience: digest,
});
const leaseSchema = z.strictObject({ attemptId: z.uuid(), head: z.strictObject({
  tenantId: z.uuid(), familyId: z.uuid(), generationId: z.uuid(), generationDigest: digest,
  revision: z.int().positive(), headDigest: digest, writerEpoch: z.int().positive(),
}) });
const peerSchema = z.strictObject({ port: z.int().min(1).max(65_535), ca: z.string().min(1).max(8192), spkiSha256: digest });
const success = z.strictObject({
  binding, access_token: token, refresh_token: token.optional(), token_type: z.literal('Bearer'), expires_in: z.int().min(1).max(3600),
});
const refused = z.strictObject({ binding, error: z.literal('invalid_grant') });
const ambiguous = { kind: 'ambiguous' } as const;
const invalidGrant = { kind: 'invalid-grant' } as const;
const maxBody = 32 * 1024;
const maxForm = 24 * 1024;
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');

type Binding = z.infer<typeof binding>;
type Lease = z.infer<typeof leaseSchema>;

export type V7GoogleFixtureExchangeOptions = {
  approved: Binding;
  peer: z.infer<typeof peerSchema>;
  proofKey: KeyObject;
  resolveRefresh: (lease: Lease) => Promise<Uint8Array | undefined>;
};

const sameBinding = (a: Binding, b: Binding) => a.clientId === b.clientId && a.accountSubject === b.accountSubject && a.audience === b.audience &&
  a.scopes.length === b.scopes.length && a.scopes.every((scope, index) => scope === b.scopes[index]);

const decodeResponse = (status: number, header: string | string[] | undefined, bytes: Buffer,
  attemptId: string, requestDigest: string, approved: Binding, proofKey: KeyObject) => {
  try {
    if (typeof header !== 'string' || !/^[A-Za-z0-9_-]{85}[AQgw]$/u.test(header)) return ambiguous;
    const signature = Buffer.from(header, 'base64url');
    const signed = Buffer.concat([Buffer.from(`ztab/v7/google-refresh-fixture\n${attemptId}\n${requestDigest}\n${status}\n`), bytes]);
    try {
      if (!verify('sha256', signed, { key: proofKey, dsaEncoding: 'ieee-p1363' }, signature)) return ambiguous;
    } finally {
      signed.fill(0);
    }
    const json: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (status === 400) {
      const parsed = refused.safeParse(json);
      return parsed.success && sameBinding(parsed.data.binding, approved) ? invalidGrant : ambiguous;
    }
    const parsed = success.safeParse(json);
    if (!parsed.success || !sameBinding(parsed.data.binding, approved)) return ambiguous;
    const access = Buffer.from(parsed.data.access_token);
    const validForMs = parsed.data.expires_in * 1000;
    return parsed.data.refresh_token === undefined ? { kind: 'access-only', access, validForMs } as const
      : { kind: 'replacement', access, validForMs, refresh: Buffer.from(parsed.data.refresh_token) } as const;
  } catch {
    return ambiguous;
  }
};

const post = (peer: z.infer<typeof peerSchema>, form: Buffer, attemptId: string, approved: Binding, proofKey: KeyObject, canDispatch: () => boolean) =>
  new Promise<ReturnType<typeof decodeResponse>>((resolve) => {
    const secure = connect({ host: '127.0.0.1', port: peer.port, servername: hostname, ca: peer.ca, rejectUnauthorized: true, minVersion: 'TLSv1.3' });
    const requestDigest = sha256(form);
    const chunks: Buffer[] = [];
    let sent: ClientRequest | undefined;
    let size = 0;
    let settled = false;
    const finish = (result: ReturnType<typeof decodeResponse>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sent?.destroy();
      secure.destroy();
      for (const chunk of chunks) chunk.fill(0);
      resolve(result);
    };
    const fail = () => { finish(ambiguous); };
    const timer = setTimeout(fail, 1500);
    secure.on('error', fail);
    secure.once('secureConnect', () => {
      try {
        const cert = secure.getPeerCertificate();
        if (!secure.authorized || sha256(new X509Certificate(cert.raw).publicKey.export({ type: 'spki', format: 'der' })) !== peer.spkiSha256 || !canDispatch()) {
          fail();
          return;
        }
        sent = request({ host: hostname, path: '/token', method: 'POST', setHost: false, maxHeaderSize: 4096,
          createConnection: () => secure, headers: { host: hostname, connection: 'close', 'content-type': 'application/x-www-form-urlencoded',
            'content-length': form.byteLength, 'x-ztab-attempt': attemptId } }, (response) => {
          const status = response.statusCode;
          if ((status !== 200 && status !== 400) || response.headers['content-type'] !== 'application/json') {
            fail();
            return;
          }
          response.on('error', fail);
          response.on('data', (chunk: Buffer) => {
            size += chunk.byteLength;
            if (size > maxBody) {
              chunk.fill(0);
              fail();
            } else chunks.push(chunk);
          });
          response.once('end', () => {
            const bytes = Buffer.concat(chunks, size);
            try {
              finish(decodeResponse(status, response.headers['x-ztab-proof'], bytes, attemptId, requestDigest, approved, proofKey));
            } finally {
              bytes.fill(0);
            }
          });
        });
        sent.on('error', fail);
        sent.end(form);
      } catch {
        fail();
      }
    });
  });

export const createV7GoogleFixtureExchange = (options: V7GoogleFixtureExchangeOptions) => {
  const { proofKey, resolveRefresh } = options;
  const peer = peerSchema.parse(options.peer);
  const approved = binding.parse(options.approved);
  if (proofKey.type !== 'public' || proofKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('Invalid fixture proof key');
  return async (lease: Lease, expected: Binding, canDispatch: () => boolean) => {
    const target = leaseSchema.safeParse(lease);
    const expectedBinding = binding.safeParse(expected);
    if (!target.success || !expectedBinding.success || !sameBinding(approved, expectedBinding.data)) return ambiguous;
    let material: Uint8Array | undefined;
    let form: Buffer | undefined;
    try {
      material = await resolveRefresh(target.data);
      if (!(material instanceof Uint8Array) || material.byteLength > 8192) return ambiguous;
      const refresh = token.safeParse(new TextDecoder('utf-8', { fatal: true }).decode(material));
      if (!refresh.success) return ambiguous;
      form = Buffer.from(new URLSearchParams({ client_id: approved.clientId, grant_type: 'refresh_token', refresh_token: refresh.data }).toString());
      if (form.byteLength > maxForm || !canDispatch()) return ambiguous;
      return await post(peer, form, target.data.attemptId, approved, proofKey, canDispatch);
    } catch {
      return ambiguous;
    } finally {
      material?.fill(0);
      form?.fill(0);
    }
  };
};
