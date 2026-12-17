import { z } from 'zod';

import { hashSchema } from '#core/domain/index.js';

const backupAuditHeadSchema = z
  .object({
    seq: z.number().int().nonnegative(),
    hash: z.string().min(1),
  })
  .strict();

const backupManifestBaseSchema = z
  .object({
    createdAt: z.iso.datetime(),
    appVersion: z.string().min(1),
    commit: z.string().min(1),
    dbDriver: z.literal('pglite'),
    archiveFile: z.string().min(1),
    archiveSha256: hashSchema,
    archiveBytes: z.number().int().nonnegative(),
    auditHead: backupAuditHeadSchema,
    migrationsHead: z.string().min(1).nullable(),
    masterKeyKid: z.string().min(1),
    anchorFile: z.string().min(1),
    anchorSha256: hashSchema.nullable(),
  })
  .strict();

const backupManifestV1Schema = backupManifestBaseSchema.extend({
  format: z.literal('ztab-backup/1'),
});

export const backupManifestV2UnsignedSchema = backupManifestBaseSchema.extend({
  format: z.literal('ztab-backup/2'),
});

const backupManifestV2Schema = backupManifestV2UnsignedSchema.extend({
  manifestMac: hashSchema,
});

export const backupManifestSchema = z.discriminatedUnion('format', [backupManifestV1Schema, backupManifestV2Schema]);

export const backupCreateOutputSchema = z
  .object({
    directory: z.string().min(1),
    manifest: backupManifestSchema,
  })
  .strict();

export const backupListOutputSchema = z
  .object({
    backups: backupCreateOutputSchema.array(),
  })
  .strict();

export type BackupCreateOutput = z.output<typeof backupCreateOutputSchema>;

export type BackupListOutput = z.output<typeof backupListOutputSchema>;
