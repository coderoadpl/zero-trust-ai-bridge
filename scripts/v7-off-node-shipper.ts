import { createPublicKey, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import { v7ObjectLimits } from '#core/contract/v7-relay.ts';
import { parseV7Canonical, v7Base64url, v7CanonicalBytes, v7Protocol } from '#core/contract/v7-wire.ts';

import {
  connectV7OffNodeRepository, sealV7OffNodeArchive, v7ArchiveMaxBytes, v7ExportEvidence, type v7OffNodeLocator, v7RepositoryCapability,
} from './v7-off-node-repository.ts';

const config = z.strictObject({
  repository: v7RepositoryCapability.refine(({ role }) => role === 'append'),
  recipientPin: v7Base64url(44), archiveSignerSpki: v7Base64url(91), evidence: v7ExportEvidence, publisherUid: z.int().nonnegative(),
});
const exportFields = v7ExportEvidence.unwrap().shape;
const archiveSchema = z.strictObject({
  manifest: z.strictObject({ format: z.literal(7), kind: z.literal('ciphertext-backup'), signature: v7Base64url(64),
    body: exportFields.context.unwrap().extend({
      storeFormat: z.literal(7), count: z.int().min(0).max(v7ObjectLimits.count), totalBytes: z.int().min(0).max(v7ObjectLimits.totalBytes),
      inventory: z.array(z.strictObject({ id: v7Base64url(32), bytes: z.int().positive().max(v7ObjectLimits.objectBytes),
        sha256: exportFields.archiveSha256 })).max(v7ObjectLimits.count),
    }) }),
  objects: z.array(v7Base64url(1, v7ObjectLimits.objectBytes)).max(v7ObjectLimits.count),
});
const invalidArchive = () => new Error('Unpublished or invalid v7 off-node source');

const readPublished = async (archiveDirectory: string, settings: z.infer<typeof config>) => {
  const { evidence, publisherUid } = settings;
  const parent = await lstat(archiveDirectory);
  if (!parent.isDirectory() || parent.uid !== publisherUid || (parent.mode & 0o022) !== 0 || await realpath(archiveDirectory) !== archiveDirectory) {
    throw invalidArchive();
  }
  const file = await open(join(archiveDirectory, `${evidence.snapshotId}.json`), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await file.stat();
    if (!before.isFile() || before.uid !== publisherUid || before.nlink !== 1 || (before.mode & 0o022) !== 0 || before.size !== evidence.archiveBytes) {
      throw invalidArchive();
    }
    const bytes = Buffer.alloc(evidence.archiveBytes + 1);
    const { bytesRead } = await file.read(bytes, 0, bytes.byteLength, 0);
    const after = await file.stat();
    if (bytesRead !== evidence.archiveBytes || after.size !== before.size || after.ctimeMs !== before.ctimeMs) throw invalidArchive();
    return bytes.subarray(0, bytesRead);
  } finally {
    await file.close();
  }
};

const verifyManifest = (archive: z.infer<typeof archiveSchema>, settings: z.infer<typeof config>) => {
  const { body, signature, kind } = archive.manifest;
  const { origin, tenantId, signerKid, sourceSha, count, inventory } = body;
  const { evidence, archiveSignerSpki } = settings;
  if (origin !== evidence.context.origin || tenantId !== evidence.context.tenantId || signerKid !== evidence.context.signerKid
    || sourceSha !== evidence.context.sourceSha || count !== inventory.length || count !== archive.objects.length) throw invalidArchive();
  const key = createPublicKey({ key: Buffer.from(archiveSignerSpki, 'base64url'), type: 'spki', format: 'der' });
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
    || key.export({ type: 'spki', format: 'der' }).toString('base64url') !== archiveSignerSpki
    || !verify('sha256', v7CanonicalBytes([v7Protocol, kind, tenantId, body]), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'))) {
    throw invalidArchive();
  }
};

export const shipV7OffNodeArchive = async (archiveDirectory: string, input: unknown,
  recordProposal: (locator: z.infer<typeof v7OffNodeLocator>) => Promise<void>) => {
  const settings = config.parse(input);
  const { evidence, repository, recipientPin } = settings;
  const bytes = await readPublished(archiveDirectory, settings);
  const archive = parseV7Canonical(archiveSchema, bytes, v7ArchiveMaxBytes);
  if (!archive.ok) throw invalidArchive();
  verifyManifest(archive.value, settings);
  const { locator, wire } = sealV7OffNodeArchive(bytes, evidence, { origin: repository.peer.origin, prefix: repository.prefix }, recipientPin);
  await recordProposal(locator);
  return connectV7OffNodeRepository(repository).create(locator, wire);
};

const writeStatus = async (value: unknown) => new Promise<void>((resolve, reject) => {
  process.stdout.write(Buffer.concat([v7CanonicalBytes(value), Buffer.from('\n')]), error => {
    if (error) reject(error);
    else resolve();
  });
});

const run = async () => {
  const input = await open('/run/ztab-shipper/config.json', 'r');
  try {
    const buffer = Buffer.alloc(16 * 1024 + 1);
    const { bytesRead } = await input.read(buffer);
    if (bytesRead === buffer.byteLength) throw invalidArchive();
    const settings = parseV7Canonical(config, buffer.subarray(0, bytesRead), buffer.byteLength - 1);
    if (!settings.ok) throw invalidArchive();
    const handoff = await shipV7OffNodeArchive('/var/lib/ztab-published', settings.value, async locator => writeStatus({ locator, upload: 'proposed' }));
    await writeStatus(handoff);
    if (handoff.upload !== 'created') process.exitCode = 1;
  } finally {
    await input.close();
  }
};

if (import.meta.main) {
  await run().catch(() => {
    process.stderr.write('Unconfirmed v7 off-node shipment\n');
    process.exitCode = 1;
  });
}
