import {
  createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, X509Certificate,
  type KeyObject,
} from 'node:crypto';
import { request, type RequestOptions } from 'node:https';
import { checkServerIdentity } from 'node:tls';

import { z } from 'zod';

import { v7HttpsOriginSchema, v7RelayPeerSchema } from '#core/contract/v7-relay.ts';
import { parseV7Canonical, v7Base64url, v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';
import { uuidSchema } from '#core/domain/primitives.ts';

export const v7ArchiveMaxBytes = 6 * 1024 * 1024;
const headerLimit = 2048;
const tagLength = 16;
const framingLength = 4;
const wireLimit = v7ArchiveMaxBytes + headerLimit + tagLength + framingLength;
const domain = 'ztab/v7/off-node-backup/1';
const versionHeader = 'x-ztab-version';
const mediaType = 'application/vnd.ztab.v7.off-node-backup';
const digest = z.string().regex(/^[a-f0-9]{64}$/u);
const prefix = z.string().regex(/^\/[a-z0-9][a-z0-9-]{0,62}$/u);
const keyPin = v7Base64url(44);
const namespace = z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/u);
const repositoryIdentity = z.strictObject({ origin: v7HttpsOriginSchema.max(512), prefix }).readonly();
const context = z.strictObject({ origin: v7HttpsOriginSchema.max(512), tenantId: uuidSchema, signerKid: v7DigestSchema,
  sourceSha: z.string().regex(/^[a-f0-9]{40}$/u) }).readonly();
export const v7ExportEvidence = z.strictObject({
  context, namespace, snapshotId: uuidSchema, archiveSha256: digest, archiveBytes: z.int().positive().max(v7ArchiveMaxBytes),
  archivedAt: z.int().positive().max(253_402_300_799_999),
}).readonly();
const objectName = z.string().regex(/^[a-f0-9-]{36}-[a-f0-9]{64}$/u);
const objectFor = (evidence: z.infer<typeof v7ExportEvidence>) => `${evidence.snapshotId}-${evidence.archiveSha256}`;
export const v7OffNodeLocator = z.strictObject({
  repository: repositoryIdentity, object: objectName, version: digest, bytes: z.int().positive().max(wireLimit),
}).readonly();
const envelopeHeader = z.strictObject({
  domain: z.literal(domain), repository: repositoryIdentity, evidence: v7ExportEvidence, object: objectName,
  recipient: keyPin, ephemeral: keyPin, nonce: v7Base64url(12),
}).readonly();
export const v7RepositoryCapability = z.strictObject({
  peer: v7RelayPeerSchema.readonly(), prefix, token: v7DigestSchema, role: z.enum(['append', 'read']),
}).readonly();
export type V7RepositoryCapability = z.infer<typeof v7RepositoryCapability>;
type Evidence = z.infer<typeof v7ExportEvidence>;
type Locator = z.infer<typeof v7OffNodeLocator>;
type Header = z.infer<typeof envelopeHeader>;

export const v7OffNodeSha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const equalRecord = (left: unknown, right: unknown) => Buffer.from(v7CanonicalBytes(left)).equals(v7CanonicalBytes(right));
const rejectEnvelope = () => new Error('Invalid v7 off-node envelope');
const rejectRepository = () => new Error('Unconfirmed v7 off-node repository operation');
const publicPin = (key: KeyObject) => key.export({ type: 'spki', format: 'der' }).toString('base64url');
const pinnedKey = (pin: string) => {
  const key = createPublicKey({ key: Buffer.from(keyPin.parse(pin), 'base64url'), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'x25519' || publicPin(key) !== pin) throw rejectEnvelope();
  return key;
};
const dataKey = (privateKey: KeyObject, publicKey: KeyObject, aad: Uint8Array) => {
  const secret = diffieHellman({ privateKey, publicKey });
  try {
    return Buffer.from(hkdfSync('sha256', secret, createHash('sha256').update(aad).digest(), domain, 32));
  } finally {
    secret.fill(0);
  }
};

export const sealV7OffNodeArchive = (archive: Uint8Array, input: unknown, repositoryPin: unknown, recipientPin: string) => {
  const evidence = v7ExportEvidence.parse(input);
  if (archive.byteLength !== evidence.archiveBytes || v7OffNodeSha256(archive) !== evidence.archiveSha256) throw rejectEnvelope();
  const repository = repositoryIdentity.parse(repositoryPin);
  const recipient = pinnedKey(recipientPin);
  const ephemeral = generateKeyPairSync('x25519');
  const nonce = randomBytes(12);
  const object = objectFor(evidence);
  const aad = v7CanonicalBytes(envelopeHeader.parse({ domain, repository, evidence, object, recipient: recipientPin,
    ephemeral: publicPin(ephemeral.publicKey), nonce: nonce.toString('base64url') }));
  if (aad.byteLength > headerLimit) throw rejectEnvelope();
  const length = Buffer.alloc(framingLength);
  length.writeUInt32BE(aad.byteLength);
  const key = dataKey(ephemeral.privateKey, recipient, aad);
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
    const wire = Buffer.concat([length, aad, cipher.update(archive), cipher.final(), cipher.getAuthTag()]);
    const locator = v7OffNodeLocator.parse({ repository, object, version: v7OffNodeSha256(wire), bytes: wire.byteLength });
    return { locator, wire };
  } finally {
    key.fill(0);
  }
};

const readHeader = (wire: Buffer) => {
  if (wire.byteLength <= framingLength + tagLength || wire.byteLength > wireLimit) throw rejectEnvelope();
  const length = wire.readUInt32BE();
  const end = framingLength + length;
  if (length === 0 || length > headerLimit || end + tagLength >= wire.byteLength) throw rejectEnvelope();
  const aad = wire.subarray(framingLength, end);
  const result = parseV7Canonical(envelopeHeader, aad, headerLimit);
  if (!result.ok) throw rejectEnvelope();
  return { header: result.value, aad, encrypted: wire.subarray(end, -tagLength), tag: wire.subarray(-tagLength) };
};
const matchesEnvelope = (header: Header, locator: Locator, evidence: Evidence, pin: string) =>
  header.recipient === pin && header.object === locator.object && header.object === objectFor(evidence)
  && equalRecord(header.evidence, evidence) && equalRecord(header.repository, locator.repository);

export const openV7OffNodeArchive = (wire: Buffer, locatorInput: unknown, evidenceInput: unknown, recipientPin: string, privateKey: KeyObject) => {
  const locator = v7OffNodeLocator.parse(locatorInput);
  const evidence = v7ExportEvidence.parse(evidenceInput);
  if (wire.byteLength !== locator.bytes || v7OffNodeSha256(wire) !== locator.version) throw rejectEnvelope();
  const { header, aad, encrypted, tag } = readHeader(wire);
  if (encrypted.byteLength !== evidence.archiveBytes || !matchesEnvelope(header, locator, evidence, recipientPin)
    || privateKey.type !== 'private' || privateKey.asymmetricKeyType !== 'x25519' || publicPin(createPublicKey(privateKey)) !== recipientPin) {
    throw rejectEnvelope();
  }
  const key = dataKey(privateKey, pinnedKey(header.ephemeral), aad);
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(header.nonce, 'base64url')).setAAD(aad).setAuthTag(tag);
    const archive = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    if (v7OffNodeSha256(archive) !== evidence.archiveSha256) throw rejectEnvelope();
    return archive;
  } catch {
    throw rejectEnvelope();
  } finally {
    key.fill(0);
  }
};

const transport = (capability: V7RepositoryCapability, method: 'PUT' | 'GET', locator: Locator, body?: Buffer) => {
  const { peer, token } = capability;
  const { hostname } = new URL(peer.origin);
  const path = `${capability.prefix}/${locator.object}`;
  const options: RequestOptions = {
    hostname: peer.address, port: peer.port, servername: hostname, method, path: method === 'GET' ? `${path}?version=${locator.version}` : path,
    agent: false, ca: peer.ca, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxHeaderSize: 4096,
    signal: AbortSignal.timeout(15_000),
    checkServerIdentity: (_name, cert) => checkServerIdentity(hostname, cert)
      ?? (createHash('sha256').update(new X509Certificate(cert.raw).publicKey.export({ type: 'spki', format: 'der' }))
        .digest('base64url') === peer.spki ? undefined : rejectRepository()),
    headers: {
      host: new URL(peer.origin).host, authorization: `Bearer ${token}`, connection: 'close', 'accept-encoding': 'identity',
      [versionHeader]: locator.version,
      ...(body === undefined ? { accept: mediaType } : { 'if-none-match': '*', 'content-type': mediaType, 'content-length': body.byteLength }),
    },
  };
  return new Promise<{ status: number; bytes: Buffer }>((resolve, reject) => {
    const fail = () => { reject(rejectRepository()); };
    const req = request(options, (response) => {
      response.on('error', fail);
      if (method === 'PUT' && response.statusCode === 412) {
        resolve({ status: 412, bytes: Buffer.alloc(0) });
        response.destroy();
        return;
      }
      const status = method === 'PUT' ? 201 : 200;
      const size = method === 'PUT' ? 0 : locator.bytes;
      if (response.statusCode !== status || response.headers[versionHeader] !== locator.version
        || response.headers['content-length'] !== String(size) || response.headers['content-encoding'] !== undefined
        || (method === 'GET' && response.headers['content-type'] !== mediaType)) {
        fail();
        response.destroy();
        return;
      }
      const bytes = Buffer.alloc(size);
      let offset = 0;
      response.on('data', (chunk: unknown) => {
        if (!Buffer.isBuffer(chunk) || chunk.byteLength > size - offset) {
          fail();
          response.destroy();
          return;
        }
        offset += chunk.copy(bytes, offset);
      });
      response.on('aborted', fail);
      response.on('end', () => {
        if (offset !== size || !response.complete) fail();
        else resolve({ status, bytes });
      });
    });
    req.on('error', fail);
    req.end(body);
  });
};

export const connectV7OffNodeRepository = (input: unknown) => {
  const capability = v7RepositoryCapability.parse(input);
  const matchingLocator = (value: unknown) => {
    const locator = v7OffNodeLocator.parse(value);
    if (locator.repository.origin !== capability.peer.origin || locator.repository.prefix !== capability.prefix) throw rejectRepository();
    return locator;
  };
  return {
    create: async (value: unknown, wire: Buffer) => {
      const locator = matchingLocator(value);
      if (capability.role !== 'append' || wire.byteLength !== locator.bytes || v7OffNodeSha256(wire) !== locator.version) throw rejectRepository();
      const body = Buffer.from(wire);
      const put = async () => transport(capability, 'PUT', locator, body);
      const result = await put().catch(put).catch(() => undefined);
      return { locator, upload: result?.status === 201 ? 'created' : 'unconfirmed' } as const;
    },
    read: async (value: unknown) => {
      const locator = matchingLocator(value);
      if (capability.role !== 'read') throw rejectRepository();
      const { bytes } = await transport(capability, 'GET', locator);
      if (v7OffNodeSha256(bytes) !== locator.version) throw rejectRepository();
      return bytes;
    },
  };
};
