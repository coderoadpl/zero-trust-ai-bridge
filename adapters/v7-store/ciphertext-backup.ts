import { createHash, createPublicKey, randomUUID, verify, type KeyObject } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdtemp, open, realpath, rm, unlink, type FileHandle } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';

import { z } from 'zod';

import { parseV7StoredVersion, v7SigningBytes, v7StaticHeaderSchema } from '#core/contract/v7-record.ts';
import { v7HttpsOriginSchema, v7ObjectIdSchema, v7ObjectLimits } from '#core/contract/v7-relay.ts';
import { parseV7Canonical, v7Base64url, v7CanonicalBytes, v7DigestSchema, v7Protocol } from '#core/contract/v7-wire.ts';

import { openV7ObjectStore } from './database.ts';

const kind = 'ciphertext-backup';
const maxArchiveBytes = 6 * 1024 * 1024;
const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/u);
const contextFields = {
  origin: v7HttpsOriginSchema.max(512),
  tenantId: v7StaticHeaderSchema.shape.tenantId,
  signerKid: v7DigestSchema,
  sourceSha: z.string().regex(/^[0-9a-f]{40}$/u),
};
const contextSchema = z.strictObject(contextFields);
const keyFields = { archiveSignerSpki: v7Base64url(91), objectSignerSpki: v7Base64url(91) };
const inventorySchema = z.array(z.strictObject({
  id: v7ObjectIdSchema, bytes: z.int().min(1).max(v7ObjectLimits.objectBytes), sha256: sha256Schema,
})).max(v7ObjectLimits.count).refine((entries) =>
  entries.every((entry, index) => entry.id > (entries[index - 1]?.id ?? ''))
  && entries.reduce((sum, entry) => sum + entry.bytes, 0) <= v7ObjectLimits.totalBytes);
const bodySchema = z.strictObject({
  ...contextFields, storeFormat: z.literal(7),
  count: z.int().min(0).max(v7ObjectLimits.count), totalBytes: z.int().min(0).max(v7ObjectLimits.totalBytes), inventory: inventorySchema,
});
const archiveSchema = z.strictObject({
  manifest: z.strictObject({ format: z.literal(7), kind: z.literal(kind), body: bodySchema, signature: v7Base64url(64) }),
  objects: z.array(v7Base64url(1, v7ObjectLimits.objectBytes)).max(v7ObjectLimits.count),
});
const pathSchema = z.string().min(1).refine((path) => !path.includes('\0'));
const optionsFields = { archivePath: pathSchema, context: contextSchema, ...keyFields };
type ArchiveSigner = (preimage: Uint8Array) => Promise<Uint8Array>;
const exportOptions = z.strictObject({ ...optionsFields, signArchive: z.custom<ArchiveSigner>((value) => typeof value === 'function') });
const importOptions = z.strictObject({ ...optionsFields, archiveSha256: sha256Schema, inventory: inventorySchema, candidateParent: pathSchema });

type Context = z.infer<typeof contextSchema>;
type Inventory = z.infer<typeof inventorySchema>;
type Body = z.infer<typeof bodySchema>;
type Store = Awaited<ReturnType<typeof openV7ObjectStore>>;
type Snapshot = Awaited<ReturnType<Store['readBackupSnapshot']>>;
type Row = Snapshot['objects'][number];

const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const idHash = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('base64url');
const signingBytes = (body: Body) => v7CanonicalBytes([v7Protocol, kind, body.tenantId, body]);
const equalCanonical = (left: unknown, right: unknown) => Buffer.from(v7CanonicalBytes(left)).equals(v7CanonicalBytes(right));
const identity = (context: Context) => [context.origin, context.tenantId, context.signerKid] as const;
const rowEvidence = ({ id, wire }: Row) => ({ id, bytes: wire.byteLength, sha256: sha256(wire) });
const totals = (inventory: Inventory) => ({ count: inventory.length, totalBytes: inventory.reduce((sum, row) => sum + row.bytes, 0) });
const invalidArchive = () => new Error('Invalid v7 ciphertext archive');

const verificationKey = (pin: string) => {
  const der = Buffer.from(pin, 'base64url');
  const jwk = createPublicKey({ key: der, type: 'spki', format: 'der' }).export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') throw new Error('Invalid v7 backup key');
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  if (!key.export({ type: 'spki', format: 'der' }).equals(der)) throw new Error('Invalid v7 backup key');
  return key;
};

const verificationKeys = ({ archiveSignerSpki, objectSignerSpki, context }: z.infer<z.ZodObject<typeof optionsFields>>) => {
  if (archiveSignerSpki === objectSignerSpki || idHash(Buffer.from(objectSignerSpki, 'base64url')) !== context.signerKid) {
    throw new Error('Invalid v7 backup key pins');
  }
  return { archive: verificationKey(archiveSignerSpki), object: verificationKey(objectSignerSpki) };
};

const validSignature = (key: KeyObject, bytes: Uint8Array, signature: string) =>
  verify('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'));

const verifyRow = (row: Row, entry: Inventory[number], context: Context, key: KeyObject) => {
  const record = parseV7StoredVersion(row.wire);
  if (!record.ok) throw invalidArchive();
  const { body, signature } = record.value;
  const preimage = v7SigningBytes(body);
  if (body.header.tenantId !== context.tenantId || body.signerKid !== context.signerKid || idHash(preimage) !== row.id
    || !validSignature(key, preimage, signature) || !equalCanonical(rowEvidence(row), entry)) throw invalidArchive();
};

const verifyArchive = (wire: Uint8Array, context: Context, inventory: Inventory, keys: ReturnType<typeof verificationKeys>) => {
  const parsed = parseV7Canonical(archiveSchema, wire, maxArchiveBytes);
  if (!parsed.ok) throw invalidArchive();
  const { manifest, objects } = parsed.value;
  const { body } = manifest;
  const evidence = totals(inventory);
  if (!equalCanonical(body, { ...context, storeFormat: 7, ...evidence, inventory })
    || !validSignature(keys.archive, signingBytes(body), manifest.signature)) throw invalidArchive();
  const rows = inventory.map((entry, index) => {
    const encoded = objects[index];
    if (encoded?.length !== Math.ceil(entry.bytes * 4 / 3)) throw invalidArchive();
    const row = { id: entry.id, wire: Buffer.from(encoded, 'base64url') };
    verifyRow(row, entry, context, keys.object);
    return row;
  });
  if (rows.length !== objects.length) throw invalidArchive();
  return { rows, evidence: { sha256: sha256(wire), ...evidence } };
};

const snapshotInventory = (snapshot: Snapshot, context: Context) => {
  if (!equalCanonical([snapshot.format, ...snapshot.identity], [7, ...identity(context)])) throw invalidArchive();
  return inventorySchema.parse(snapshot.objects.map(rowEvidence));
};

const privateDirectory = async (directory: string) => {
  const info = await lstat(directory);
  if (!info.isDirectory() || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0 || await realpath(directory) !== directory) {
    throw new Error('Invalid v7 backup directory');
  }
};

const readHandle = async (file: FileHandle) => {
  const info = await file.stat();
  if (!info.isFile() || info.size === 0 || info.size > maxArchiveBytes) throw invalidArchive();
  const buffer = Buffer.alloc(info.size + 1);
  const { bytesRead } = await file.read(buffer, { position: 0 });
  if (bytesRead !== info.size) throw invalidArchive();
  return { info, bytes: buffer.subarray(0, bytesRead) };
};

const readArchive = async (path: string) => {
  const listed = await lstat(path);
  if (!listed.isFile()) throw invalidArchive();
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const read = await readHandle(file);
    if (listed.ino !== read.info.ino || listed.dev !== read.info.dev) throw invalidArchive();
    return read;
  } finally {
    await file.close();
  }
};

const publishArchive = async (path: string, wire: Buffer) => {
  const directory = dirname(path);
  await privateDirectory(directory);
  const parent = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    const staged = join(directory, `.ciphertext-backup-${randomUUID()}.tmp`);
    const file = await open(staged, 'wx+', 0o600);
    try {
      await file.writeFile(wire);
      await file.sync();
      const checked = await readHandle(file);
      if (!wire.equals(checked.bytes)) throw invalidArchive();
      await link(staged, path);
      await parent.sync();
      const published = await readArchive(path);
      if (!wire.equals(published.bytes) || published.info.ino !== checked.info.ino || published.info.dev !== checked.info.dev) {
        throw invalidArchive();
      }
    } finally {
      try {
        await file.close();
      } finally {
        await unlink(staged);
      }
    }
  } finally {
    await parent.close();
  }
};

export const exportV7CiphertextBackup = async (store: Store, input: z.input<typeof exportOptions>) => {
  const options = exportOptions.parse(input);
  const { context } = options;
  const keys = verificationKeys(options);
  const snapshot = await store.readBackupSnapshot();
  const inventory = snapshotInventory(snapshot, context);
  const body: Body = { ...context, storeFormat: 7, ...totals(inventory), inventory };
  const signed = z.instanceof(Uint8Array).parse(await options.signArchive(signingBytes(body)));
  const wire = Buffer.from(v7CanonicalBytes({
    manifest: { format: 7, kind, body, signature: Buffer.from(signed).toString('base64url') },
    objects: snapshot.objects.map(({ wire: bytes }) => Buffer.from(bytes).toString('base64url')),
  }));
  const { evidence } = verifyArchive(wire, context, inventory, keys);
  await publishArchive(resolve(options.archivePath), wire);
  return evidence;
};

const restoreAndConfirm = async (directory: string, context: Context, rows: Row[], inventory: Inventory) => {
  const target = await openV7ObjectStore(directory, identity(context));
  try {
    for (const { id, wire } of rows) {
      if (!await target.store.put(id, wire)) throw invalidArchive();
    }
  } finally {
    await target.close();
  }
  const reopened = await openV7ObjectStore(directory, identity(context));
  try {
    const actual = snapshotInventory(await reopened.readBackupSnapshot(), context);
    if (!equalCanonical(actual, inventory)) throw invalidArchive();
  } finally {
    await reopened.close();
  }
};

export const importV7CiphertextBackup = async (input: z.input<typeof importOptions>) => {
  const options = importOptions.parse(input);
  const { context, inventory } = options;
  const keys = verificationKeys(options);
  const { bytes } = await readArchive(resolve(options.archivePath));
  if (sha256(bytes) !== options.archiveSha256) throw invalidArchive();
  const { rows, evidence } = verifyArchive(bytes, context, inventory, keys);
  const parent = resolve(options.candidateParent);
  await privateDirectory(parent);
  const directory = await mkdtemp(join(parent, `${kind}-candidate-`));
  let confirmed = false;
  try {
    await restoreAndConfirm(directory, context, rows, inventory);
    confirmed = true;
    return { candidateDirectory: directory, ...evidence };
  } finally {
    if (!confirmed) await rm(directory, { recursive: true, force: true });
  }
};
