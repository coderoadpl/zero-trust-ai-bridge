import { createHash } from 'node:crypto';
import { basename, dirname, extname, join } from 'node:path';

import { z } from 'zod';

import { DRIVE_DOC_MIME_TYPE, DRIVE_FOLDER_MIME_TYPE, DRIVE_SHORTCUT_MIME_TYPE } from '../drive-api.js';

export interface FakeDriveRevision {
  id: string;
  mimeType: string;
  contentBase64: string;
  md5Checksum: string;
  size: number;
  keepForever: boolean;
  modifiedTime: string;
}

export interface FakeDriveFile {
  id: string;
  name: string;
  mimeType: string;
  parents: readonly string[];
  trashed: boolean;
  explicitlyTrashed: boolean;
  shared: boolean;
  modifiedTime: string;
  driveId?: string | undefined;
  shortcutDetails?: { targetId: string; targetMimeType: string } | undefined;
  revisions?: readonly FakeDriveRevision[] | undefined;
  docText?: string | undefined;
  version?: number | undefined;
}

export interface FakeDriveTrigger {
  after: {
    method: string;
    fileId?: string | undefined;
  };
  then:
    | { move: { id: string; to: string } }
    | { edit: { id: string; content: string; mimeType?: string | undefined } }
    | { trash: { id: string } };
}

export interface FakeDriveState {
  files: readonly FakeDriveFile[];
  triggers: readonly FakeDriveTrigger[];
  nextId: number;
  nextRevisionId: number;
  now: string;
}

const fakeDriveRevisionSchema = z.strictObject({
  id: z.string(),
  mimeType: z.string(),
  contentBase64: z.base64(),
  md5Checksum: z.string(),
  size: z.number().int().nonnegative(),
  keepForever: z.boolean(),
  modifiedTime: z.string(),
});

const fakeDriveFileSchema = z.strictObject({
  id: z.string(),
  name: z.string(),
  mimeType: z.string(),
  parents: z.string().array(),
  trashed: z.boolean(),
  explicitlyTrashed: z.boolean(),
  shared: z.boolean(),
  modifiedTime: z.string(),
  driveId: z.string().optional(),
  shortcutDetails: z.strictObject({ targetId: z.string(), targetMimeType: z.string() }).optional(),
  revisions: fakeDriveRevisionSchema.array().optional(),
  docText: z.string().optional(),
  version: z.number().int().nonnegative().optional(),
});

const fakeDriveTriggerSchema = z.strictObject({
  after: z.strictObject({
    method: z.string(),
    fileId: z.string().optional(),
  }),
  then: z.union([
    z.strictObject({ move: z.strictObject({ id: z.string(), to: z.string() }) }),
    z.strictObject({ edit: z.strictObject({ id: z.string(), content: z.string(), mimeType: z.string().optional() }) }),
    z.strictObject({ trash: z.strictObject({ id: z.string() }) }),
  ]),
});

export const fakeDriveStateSchema = z.strictObject({
  files: fakeDriveFileSchema.array(),
  triggers: fakeDriveTriggerSchema.array(),
  nextId: z.number().int().positive(),
  nextRevisionId: z.number().int().positive(),
  now: z.string(),
});

const md5Base64 = (contentBase64: string): string =>
  createHash('md5').update(Buffer.from(contentBase64, 'base64')).digest('hex');

const encoded = (value: string): string => Buffer.from(value, 'utf8').toString('base64');

const fakeDriveRevision = (input: {
  id: string;
  content: string;
  mimeType: string;
  keepForever?: boolean | undefined;
  modifiedTime: string;
}): FakeDriveRevision => {
  const contentBase64 = encoded(input.content);
  return {
    id: input.id,
    mimeType: input.mimeType,
    contentBase64,
    md5Checksum: md5Base64(contentBase64),
    size: Buffer.byteLength(input.content, 'utf8'),
    keepForever: input.keepForever ?? false,
    modifiedTime: input.modifiedTime,
  };
};

export const seededFakeDriveState = (): FakeDriveState => ({
  files: [
    {
      id: 'drive-root',
      name: 'My Drive',
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: [],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:00:00.000Z',
    },
    {
      id: 'agents',
      name: 'Agents',
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: ['drive-root'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:01:00.000Z',
    },
    {
      id: 'reports',
      name: 'Reports',
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: ['agents'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:02:00.000Z',
    },
    {
      id: 'drafts',
      name: 'Drafts',
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: ['agents'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:03:00.000Z',
    },
    {
      id: 'draft-x',
      name: 'x',
      mimeType: 'text/plain',
      parents: ['drafts'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:04:00.000Z',
      revisions: [
        fakeDriveRevision({
          id: 'rev-draft-x-1',
          content: 'draft x\n',
          mimeType: 'text/plain',
          modifiedTime: '2026-09-22T08:04:00.000Z',
        }),
      ],
    },
    {
      id: 'report-md',
      name: 'report.md',
      mimeType: 'text/markdown',
      parents: ['reports'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:05:00.000Z',
      revisions: [
        fakeDriveRevision({
          id: 'rev-report-md-1',
          content: '# Report\n\nInitial report.\n',
          mimeType: 'text/markdown',
          keepForever: true,
          modifiedTime: '2026-09-22T08:05:00.000Z',
        }),
      ],
    },
    {
      id: 'native-doc',
      name: 'Native Doc',
      mimeType: DRIVE_DOC_MIME_TYPE,
      parents: ['reports'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:06:00.000Z',
      docText: 'Native document text\n',
      version: 3,
    },
    {
      id: 'shared',
      name: 'Shared',
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: ['agents'],
      trashed: false,
      explicitlyTrashed: false,
      shared: true,
      modifiedTime: '2026-09-22T08:07:00.000Z',
    },
    {
      id: 'outside',
      name: 'Outside',
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: ['drive-root'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:08:00.000Z',
    },
    {
      id: 'shared-drive-item',
      name: 'Shared Drive Item',
      mimeType: 'text/plain',
      parents: ['shared-drive-root'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      driveId: 'shared-drive-1',
      modifiedTime: '2026-09-22T08:09:00.000Z',
      revisions: [
        fakeDriveRevision({
          id: 'rev-shared-drive-1',
          content: 'shared drive\n',
          mimeType: 'text/plain',
          modifiedTime: '2026-09-22T08:09:00.000Z',
        }),
      ],
    },
    {
      id: 'trashed-folder',
      name: 'Trashed Folder',
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: ['agents'],
      trashed: true,
      explicitlyTrashed: true,
      shared: false,
      modifiedTime: '2026-09-22T08:10:00.000Z',
    },
    {
      id: 'implicitly-trashed',
      name: 'implicitly-trashed.txt',
      mimeType: 'text/plain',
      parents: ['trashed-folder'],
      trashed: true,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:11:00.000Z',
      revisions: [
        fakeDriveRevision({
          id: 'rev-implicit-1',
          content: 'implicitly trashed\n',
          mimeType: 'text/plain',
          modifiedTime: '2026-09-22T08:11:00.000Z',
        }),
      ],
    },
    {
      id: 'shortcut-to-report',
      name: 'Report Shortcut',
      mimeType: DRIVE_SHORTCUT_MIME_TYPE,
      parents: ['agents'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:12:00.000Z',
      shortcutDetails: { targetId: 'report-md', targetMimeType: 'text/markdown' },
    },
    {
      id: 'legacy-multiparent',
      name: 'Legacy Multiparent',
      mimeType: 'text/plain',
      parents: ['reports', 'drafts'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: '2026-09-22T08:13:00.000Z',
      revisions: [
        fakeDriveRevision({
          id: 'rev-legacy-1',
          content: 'legacy\n',
          mimeType: 'text/plain',
          modifiedTime: '2026-09-22T08:13:00.000Z',
        }),
      ],
    },
  ],
  triggers: [],
  nextId: 1,
  nextRevisionId: 1,
  now: '2026-09-22T08:30:00.000Z',
});

export const fakeDriveStateFileFor = (stateFile: string, connectionId: string): string => {
  const extension = extname(stateFile);
  return join(dirname(stateFile), `${basename(stateFile, extension)}.${connectionId}${extension}`);
};
