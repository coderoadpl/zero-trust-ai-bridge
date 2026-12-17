import { z } from 'zod';

import type { OperationMetaWithoutCustody } from '../../operation.js';
import { DRIVE_SCOPE } from './scopes.js';

const driveParentsAllowed = { relation: 'drive.parents', self: 'allowed', required: true } as const;
const driveParentsDenied = { relation: 'drive.parents', self: 'denied', required: true } as const;

const driveFileIdInputSchema = z.strictObject({
  fileId: z.string().min(1),
});

const driveFilesRenameInputSchema = z.strictObject({
  fileId: z.string().min(1),
  name: z.string().min(1),
});

const driveFilesMoveInputSchema = z.strictObject({
  fileId: z.string().min(1),
  newParentId: z.string().min(1),
});

const driveFilesCreateInputSchema = z
  .strictObject({
    parentId: z.string().min(1).optional(),
    name: z.string().min(1),
    mimeType: z.string().min(1),
    content: z.string().optional(),
    contentBase64: z.base64().optional(),
    convertTo: z.literal('document').optional(),
  })
  .refine((input) => input.content === undefined || input.contentBase64 === undefined, {
    message: 'Exactly one of content and contentBase64 is allowed',
    path: ['content'],
  });

const driveFilesCopyInputSchema = z.strictObject({
  fileId: z.string().min(1),
  parentId: z.string().min(1).optional(),
  name: z.string().min(1).optional(),
});

const driveFilesUpdateContentInputSchema = z
  .strictObject({
    fileId: z.string().min(1),
    content: z.string().optional(),
    contentBase64: z.base64().optional(),
  })
  .refine((input) => (input.content === undefined) !== (input.contentBase64 === undefined), {
    message: 'Exactly one of content and contentBase64 is allowed',
    path: ['content'],
  });

const driveFilesReplaceDocContentInputSchema = z.strictObject({
  fileId: z.string().min(1),
  sourceMimeType: z.enum(['text/markdown', 'text/html', 'text/plain']),
  content: z.string(),
});

export const driveFilesCreateMeta = {
  id: 'drive.files.create',
  provider: 'drive',
  version: '1',
  title: 'Create Drive file',
  scopes: [DRIVE_SCOPE],
  input: driveFilesCreateInputSchema,
  constrainable: [
    {
      path: 'parentId',
      absenceWidens: true,
      absenceWidening: 'absent parentId creates in My Drive root',
      containment: driveParentsAllowed,
    },
    { path: 'name' },
    { path: 'mimeType' },
    { path: 'convertTo' },
  ],
  idempotent: false,
  readOnly: false,
  reversible: true,
  undoReversible: false,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;

export const driveFilesCopyMeta = {
  id: 'drive.files.copy',
  provider: 'drive',
  version: '1',
  title: 'Copy Drive file',
  scopes: [DRIVE_SCOPE],
  input: driveFilesCopyInputSchema,
  constrainable: [
    { path: 'fileId', containment: driveParentsDenied },
    {
      path: 'parentId',
      absenceWidens: true,
      absenceWidening: 'absent parentId copies into My Drive root',
      containment: driveParentsAllowed,
    },
    { path: 'name' },
  ],
  idempotent: false,
  readOnly: false,
  reversible: true,
  undoReversible: false,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;

export const driveFilesUpdateContentMeta = {
  id: 'drive.files.updateContent',
  provider: 'drive',
  version: '1',
  title: 'Update Drive file content',
  scopes: [DRIVE_SCOPE],
  input: driveFilesUpdateContentInputSchema,
  constrainable: [{ path: 'fileId', containment: driveParentsDenied }],
  idempotent: false,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;

export const driveFilesReplaceDocContentMeta = {
  id: 'drive.files.replaceDocContent',
  provider: 'drive',
  version: '1',
  title: 'Replace Google Doc content',
  scopes: [DRIVE_SCOPE],
  input: driveFilesReplaceDocContentInputSchema,
  constrainable: [{ path: 'fileId', containment: driveParentsDenied }, { path: 'sourceMimeType' }],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
} satisfies OperationMetaWithoutCustody;

export const driveFilesRenameMeta = {
  id: 'drive.files.rename',
  provider: 'drive',
  version: '1',
  title: 'Rename Drive file',
  scopes: [DRIVE_SCOPE],
  input: driveFilesRenameInputSchema,
  constrainable: [{ path: 'fileId', containment: driveParentsDenied }, { path: 'name' }],
  idempotent: true,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'low',
} satisfies OperationMetaWithoutCustody;

export const driveFilesMoveMeta = {
  id: 'drive.files.move',
  provider: 'drive',
  version: '1',
  title: 'Move Drive file',
  scopes: [DRIVE_SCOPE],
  input: driveFilesMoveInputSchema,
  constrainable: [
    { path: 'fileId', containment: driveParentsDenied },
    { path: 'newParentId', containment: driveParentsAllowed },
  ],
  idempotent: true,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;

export const driveFilesTrashMeta = {
  id: 'drive.files.trash',
  provider: 'drive',
  version: '1',
  title: 'Trash Drive file',
  scopes: [DRIVE_SCOPE],
  input: driveFileIdInputSchema,
  constrainable: [{ path: 'fileId', containment: driveParentsDenied }],
  idempotent: true,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'high',
} satisfies OperationMetaWithoutCustody;

export const driveFilesUntrashMeta = {
  id: 'drive.files.untrash',
  provider: 'drive',
  version: '1',
  title: 'Untrash Drive file',
  scopes: [DRIVE_SCOPE],
  input: driveFileIdInputSchema,
  constrainable: [{ path: 'fileId', containment: driveParentsDenied }],
  idempotent: true,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
} satisfies OperationMetaWithoutCustody;
