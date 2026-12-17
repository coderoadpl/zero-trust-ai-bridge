import { z } from 'zod';

import type { OperationMetaWithoutCustody } from '../../operation.js';
import { DRIVE_READONLY_SCOPE } from './scopes.js';

const driveParentsAllowed = { relation: 'drive.parents', self: 'allowed', required: true } as const;
const driveParentsDenied = { relation: 'drive.parents', self: 'denied', required: true } as const;

const driveFilesListInputSchema = z.strictObject({
  parentId: z.string().min(1).optional(),
  nameContains: z.string().min(1).optional(),
  mimeType: z.string().min(1).optional(),
  modifiedAfter: z.iso.datetime().optional(),
  pageSize: z.number().int().min(1).max(100).optional(),
  pageToken: z.string().min(1).optional(),
  includeTrashed: z.boolean().optional(),
});

const driveFilesGetInputSchema = z.strictObject({
  fileId: z.string().min(1),
});

const driveFilesReadContentInputSchema = z.strictObject({
  fileId: z.string().min(1),
  exportMimeType: z.string().min(1).optional(),
});

export const driveFilesListMeta = {
  id: 'drive.files.list',
  provider: 'drive',
  version: '1',
  title: 'List Drive files',
  scopes: [DRIVE_READONLY_SCOPE],
  input: driveFilesListInputSchema,
  constrainable: [
    {
      path: 'parentId',
      absenceWidens: true,
      absenceWidening: 'omitting parentId lists from My Drive root',
      containment: driveParentsAllowed,
    },
    { path: 'nameContains' },
    { path: 'mimeType' },
    { path: 'modifiedAfter' },
    { path: 'pageSize' },
    {
      path: 'includeTrashed',
      absenceWidens: true,
      absenceWidening: 'omitting includeTrashed changes the trash visibility boundary',
    },
  ],
  idempotent: true,
  readOnly: true,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;

export const driveFilesGetMeta = {
  id: 'drive.files.get',
  provider: 'drive',
  version: '1',
  title: 'Get Drive file metadata',
  scopes: [DRIVE_READONLY_SCOPE],
  input: driveFilesGetInputSchema,
  constrainable: [{ path: 'fileId', containment: driveParentsAllowed }],
  idempotent: true,
  readOnly: true,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;

export const driveFilesReadContentMeta = {
  id: 'drive.files.readContent',
  provider: 'drive',
  version: '1',
  title: 'Read Drive file content',
  scopes: [DRIVE_READONLY_SCOPE],
  input: driveFilesReadContentInputSchema,
  constrainable: [{ path: 'fileId', containment: driveParentsDenied }, { path: 'exportMimeType' }],
  idempotent: true,
  readOnly: true,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;
