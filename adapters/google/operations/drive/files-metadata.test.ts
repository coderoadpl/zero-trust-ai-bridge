import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { err, ok, providerError, validation, type AppError, type JsonValue, type PreviewBlock, type Result } from '#core/domain/index.js';
import type { OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { createFakeDriveProvider, FakeDriveProvider } from '../../fake/drive.js';
import { type FakeDriveFile } from '../../fake/drive-fixtures.js';
import {
  DRIVE_FOLDER_MIME_TYPE,
  DRIVE_DOC_MIME_TYPE,
  DriveApiPort,
  type DriveContent,
  type DriveCopyFileRequest,
  type DriveCreateFileRequest,
  type DriveDownloadRequest,
  type DriveDownloadRevisionRequest,
  type DriveExport,
  type DriveExportRequest,
  type DriveFileList,
  type DriveFileMetadata,
  type DriveGetFileRequest,
  type DriveGetRevisionRequest,
  type DriveListFilesRequest,
  type DrivePinRevisionRequest,
  type DriveReplaceDocContentRequest,
  type DriveRevision,
  type DriveUpdateMetadataRequest,
  type DriveUploadContentRequest,
} from '../../drive-api.js';
import {
  driveFilesCopyHandlers,
  driveFilesCreateHandlers,
  driveFilesMoveHandlers,
  driveFilesRenameHandlers,
  driveFilesReplaceDocContentHandlers,
  driveFilesTrashHandlers,
  driveFilesUntrashHandlers,
  driveFilesUpdateContentHandlers,
} from './files-metadata.js';

const now = '2026-09-22T08:00:00.000Z';

interface ProviderCtxOptions {
  auditFailure?: boolean;
  quotaFailure?: boolean;
  maxContentBytes?: number | undefined;
  maxPreviewChars?: number | undefined;
}

const providerCtx = (
  drive: FakeDriveProvider = createFakeDriveProvider(),
  options: ProviderCtxOptions = {},
): { ctx: ProviderCtx; drive: FakeDriveProvider; audits: unknown[]; quotas: number[] } => {
  const audits: unknown[] = [];
  const quotas: number[] = [];
  return {
    audits,
    drive,
    quotas,
    ctx: {
      connection: {
        id: '00000000-0000-4000-8000-000000000001',
        label: 'personal',
        accountEmail: 'owner@example.com',
        providers: ['drive'],
        grantedScopes: ['https://www.googleapis.com/auth/drive'],
        accessTokenExpiresAt: null,
        status: 'active',
        createdAt: now,
        lastRefreshedAt: now,
        lastUsedAt: now,
      },
      tokenSupplier: {
        withProviderClient: (_provider, useClient) => useClient(drive),
      },
      audit: {
        providerCall: (event) => {
          audits.push(event);
          return Promise.resolve(options.auditFailure === true ? err(validation('audit failed')) : ok(undefined));
        },
      },
      quota: {
        consumeOutboundCall: () => {
          quotas.push(1);
          return Promise.resolve(options.quotaFailure === true ? err(validation('quota failed')) : ok(undefined));
        },
      },
      ...(options.maxContentBytes === undefined ? {} : { maxContentBytes: options.maxContentBytes }),
      ...(options.maxPreviewChars === undefined ? {} : { maxPreviewChars: options.maxPreviewChars }),
    },
  };
};

const providerCtxUnknown = (drive: unknown): { ctx: ProviderCtx; audits: unknown[]; quotas: number[] } => {
  const state = providerCtx();
  return {
    audits: state.audits,
    quotas: state.quotas,
    ctx: {
      ...state.ctx,
      tokenSupplier: {
        withProviderClient: (_provider, useClient) => useClient(drive),
      },
    },
  };
};

class MalformedGetDriveProvider extends FakeDriveProvider {
  override getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(ok(z.custom<DriveFileMetadata>().parse({ id: 'broken' })));
  }
}

class MalformedListDriveProvider extends FakeDriveProvider {
  override listFiles(): Promise<Result<DriveFileList, AppError>> {
    return Promise.resolve(ok(z.custom<DriveFileList>().parse({ files: [{ id: 'broken' }] })));
  }
}

class FailingListDriveProvider extends FakeDriveProvider {
  override listFiles(): Promise<Result<DriveFileList, AppError>> {
    return Promise.resolve(err(validation('list failed')));
  }
}

class FailingUndoDriveProvider extends FakeDriveProvider {
  override updateMetadata(input: DriveUpdateMetadataRequest): Promise<Result<DriveFileMetadata, AppError>> {
    return input.name === 'fail'
      ? Promise.resolve(err(validation('metadata update failed')))
      : super.updateMetadata(input);
  }
}

class FailingTrashUpdateDriveProvider extends FakeDriveProvider {
  override updateMetadata(input: DriveUpdateMetadataRequest): Promise<Result<DriveFileMetadata, AppError>> {
    return input.trashed === undefined
      ? super.updateMetadata(input)
      : Promise.resolve(err(validation('trash update failed')));
  }
}

class VanishingAfterUpdateDriveProvider extends FakeDriveProvider {
  private updated = false;
  override updateMetadata(input: DriveUpdateMetadataRequest): Promise<Result<DriveFileMetadata, AppError>> {
    this.updated = true;
    return super.updateMetadata(input);
  }
  override getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    return this.updated && input.fileId === 'report-md'
      ? Promise.resolve(err(validation('file vanished')))
      : super.getFile(input);
  }
}

class VanishingSecondFolderGetDriveProvider extends FakeDriveProvider {
  private folderGets = 0;
  override getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    if (input.fileId !== 'trashed-folder') return super.getFile(input);
    this.folderGets += 1;
    return this.folderGets > 1 ? Promise.resolve(err(validation('file vanished'))) : super.getFile(input);
  }
}

class FailingPinDriveProvider extends FakeDriveProvider {
  override pinRevision(): Promise<Result<DriveRevision, AppError>> {
    return Promise.resolve(err(providerError('pin failed upstream')));
  }
}

class MalformedPinDriveProvider extends FakeDriveProvider {
  override pinRevision(): Promise<Result<DriveRevision, AppError>> {
    return Promise.resolve(ok(z.custom<DriveRevision>().parse({ id: 'broken' })));
  }
}

class FailingUploadDriveProvider extends FakeDriveProvider {
  override uploadContent(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(err(validation('upload failed')));
  }
}

class FailingRestoringUploadDriveProvider extends FakeDriveProvider {
  private uploads = 0;
  override uploadContent(input: DriveUploadContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    this.uploads += 1;
    return this.uploads === 1 ? super.uploadContent(input) : Promise.resolve(err(validation('upload failed')));
  }
}

class MalformedUploadDriveProvider extends FakeDriveProvider {
  override uploadContent(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(ok(z.custom<DriveFileMetadata>().parse({ id: 'report-md' })));
  }
}

class MissingChecksumUploadDriveProvider extends FakeDriveProvider {
  override async uploadContent(input: DriveUploadContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const uploaded = await super.uploadContent(input);
    if (!uploaded.ok) return uploaded;
    const value = uploaded.value;
    if (value.headRevisionId === undefined) {
      return ok({
        id: value.id,
        name: value.name,
        mimeType: value.mimeType,
        parents: [...value.parents],
        trashed: value.trashed,
        explicitlyTrashed: value.explicitlyTrashed,
        shared: value.shared,
        modifiedTime: value.modifiedTime,
      });
    }
    return ok({
      id: value.id,
      name: value.name,
      mimeType: value.mimeType,
      parents: [...value.parents],
      trashed: value.trashed,
      explicitlyTrashed: value.explicitlyTrashed,
      shared: value.shared,
      modifiedTime: value.modifiedTime,
      headRevisionId: value.headRevisionId,
    });
  }
}

class MissingVersionReplaceDocDriveProvider extends FakeDriveProvider {
  override async replaceDocContent(input: DriveReplaceDocContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const replaced = await super.replaceDocContent(input);
    if (!replaced.ok) return replaced;
    return ok({
      id: replaced.value.id,
      name: replaced.value.name,
      mimeType: replaced.value.mimeType,
      parents: [...replaced.value.parents],
      trashed: replaced.value.trashed,
      explicitlyTrashed: replaced.value.explicitlyTrashed,
      shared: replaced.value.shared,
      modifiedTime: replaced.value.modifiedTime,
    });
  }
}

class MissingModifiedTimeDocDriveProvider extends FakeDriveProvider {
  override async getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const file = await super.getFile(input);
    if (!file.ok || input.fileId !== 'native-doc') return file;
    return ok(z.custom<DriveFileMetadata>().parse({
      id: file.value.id,
      name: file.value.name,
      mimeType: file.value.mimeType,
      parents: [...file.value.parents],
      trashed: file.value.trashed,
      explicitlyTrashed: file.value.explicitlyTrashed,
      shared: file.value.shared,
      version: file.value.version,
    }));
  }
}

class MalformedExportDocDriveProvider extends FakeDriveProvider {
  override exportFile(): Promise<Result<DriveExport, AppError>> {
    return Promise.resolve(ok(z.custom<DriveExport>().parse({ content: 1, mimeType: 'text/plain' })));
  }
}

class FailingExportDocDriveProvider extends FakeDriveProvider {
  override exportFile(): Promise<Result<DriveExport, AppError>> {
    return Promise.resolve(err(validation('export failed')));
  }
}

class FailingReplaceDocDriveProvider extends FakeDriveProvider {
  override replaceDocContent(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(err(validation('replace failed')));
  }
}

class MimeChangingReplaceDocDriveProvider extends FakeDriveProvider {
  override async replaceDocContent(input: DriveReplaceDocContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const replaced = await super.replaceDocContent(input);
    return replaced.ok ? ok({ ...replaced.value, mimeType: 'text/plain' }) : replaced;
  }
}

class MimeChangingUploadDriveProvider extends FakeDriveProvider {
  override uploadContent(input: DriveUploadContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    return super.uploadContent({ ...input, mimeType: 'application/octet-stream' });
  }
}

class FailingDownloadRevisionDriveProvider extends FakeDriveProvider {
  override downloadRevision(): Promise<Result<DriveContent, AppError>> {
    return Promise.resolve(err(validation('revision download failed')));
  }
}

class MalformedDownloadRevisionDriveProvider extends FakeDriveProvider {
  override downloadRevision(): Promise<Result<DriveContent, AppError>> {
    return Promise.resolve(ok(z.custom<DriveContent>().parse({ contentBase64: 'AA==' })));
  }
}

class MalformedDownloadDriveProvider extends FakeDriveProvider {
  override download(): Promise<Result<DriveContent, AppError>> {
    return Promise.resolve(ok(z.custom<DriveContent>().parse({ contentBase64: 'AA==' })));
  }
}

class FailingDownloadDriveProvider extends FakeDriveProvider {
  override download(): Promise<Result<DriveContent, AppError>> {
    return Promise.resolve(err(validation('download failed')));
  }
}

class MinimalDriveProvider extends DriveApiPort {
  getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error(`unused ${input.fileId}`);
  }
  listFiles(input: DriveListFilesRequest): Promise<Result<DriveFileList, AppError>> {
    throw new Error(`unused ${input.parentId}`);
  }
  download(input: DriveDownloadRequest): Promise<Result<DriveContent, AppError>> {
    throw new Error(`unused ${input.fileId}`);
  }
  exportFile(input: DriveExportRequest): Promise<Result<DriveExport, AppError>> {
    throw new Error(`unused ${input.fileId}`);
  }
  createFile(input: DriveCreateFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error(`unused ${input.name}`);
  }
  copyFile(input: DriveCopyFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error(`unused ${input.fileId}`);
  }
  updateMetadata(input: DriveUpdateMetadataRequest): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error(`unused ${input.fileId}`);
  }
  uploadContent(input: DriveUploadContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error(`unused ${input.fileId}`);
  }
  replaceDocContent(input: DriveReplaceDocContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error(`unused ${input.fileId}`);
  }
  getRevision(input: DriveGetRevisionRequest): Promise<Result<DriveRevision, AppError>> {
    throw new Error(`unused ${input.revisionId}`);
  }
  downloadRevision(input: DriveDownloadRevisionRequest): Promise<Result<DriveContent, AppError>> {
    throw new Error(`unused ${input.revisionId}`);
  }
  pinRevision(input: DrivePinRevisionRequest): Promise<Result<DriveRevision, AppError>> {
    throw new Error(`unused ${input.revisionId}`);
  }
}

class NoParentDriveProvider extends MinimalDriveProvider {
  override getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const base = {
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: now,
    };
    return Promise.resolve(
      ok(
        input.fileId === 'drive-root'
          ? { ...base, id: 'drive-root', name: 'My Drive', parents: [] }
          : { ...base, id: 'agents', name: 'Agents', parents: ['drive-root'] },
      ),
    );
  }
}

class MissingParentDriveProvider extends MinimalDriveProvider {
  override getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    if (input.fileId === 'report-md') {
      return Promise.resolve(
        ok({
          id: 'report-md',
          name: 'report.md',
          mimeType: 'text/markdown',
          parents: ['missing-parent'],
          trashed: false,
          explicitlyTrashed: false,
          shared: false,
          modifiedTime: now,
        }),
      );
    }
    if (input.fileId === 'drafts') {
      return Promise.resolve(
        ok({
          id: 'drafts',
          name: 'Drafts',
          mimeType: DRIVE_FOLDER_MIME_TYPE,
          parents: ['agents'],
          trashed: false,
          explicitlyTrashed: false,
          shared: false,
          modifiedTime: now,
        }),
      );
    }
    return Promise.resolve(err(validation('parent missing')));
  }
}

const value = <Output>(result: Result<Output, AppError>): Output => {
  if (!result.ok) throw new Error(`expected ok, got ${result.error.code}`);
  return result.value;
};

const fileById = (drive: FakeDriveProvider, id: string): FakeDriveFile => {
  const file = drive.stateSnapshot().files.find((item) => item.id === id);
  if (file === undefined) throw new Error(`missing ${id}`);
  return file;
};

const latestRevision = (drive: FakeDriveProvider, id: string) => {
  const revision = fileById(drive, id).revisions?.at(-1);
  if (revision === undefined) throw new Error(`missing latest revision for ${id}`);
  return revision;
};

const md5Hex = (value: Buffer): string => createHash('md5').update(value).digest('hex');

const capture = (handlers: OperationHandlers): NonNullable<OperationHandlers['captureState']> => {
  if (handlers.captureState === undefined) throw new Error('missing capture handler');
  return handlers.captureState;
};

const undo = (handlers: OperationHandlers): NonNullable<OperationHandlers['undo']> => {
  if (handlers.undo === undefined) throw new Error('missing undo handler');
  return handlers.undo;
};

const metadataSnapshot = (drive: FakeDriveProvider) =>
  drive.stateSnapshot().files.map((file) => ({
    id: file.id,
    name: file.name,
    parents: [...file.parents],
    trashed: file.trashed,
    explicitlyTrashed: file.explicitlyTrashed,
  }));

const previewLabels = (block: PreviewBlock): readonly string[] => {
  if (block.kind === 'group') return block.blocks.flatMap(previewLabels);
  return block.kind === 'count' || block.kind === 'diff' ? [block.label] : [];
};

const nextRandom = (seed: number) => {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
};

const pickOne = <Value>(values: readonly Value[], random: () => number): Value => {
  const value = values[Math.floor(random() * values.length)];
  if (value === undefined) throw new Error('empty values');
  return value;
};

describe('Drive metadata handlers', () => {
  it('creates markdown as a native Doc, copies files and trashes unchanged creations on undo', async () => {
    const state = providerCtx();
    const createInput = {
      parentId: 'drafts',
      name: 'proposal.md',
      mimeType: 'text/markdown',
      content: '# Proposal\n\nShip it.\n',
      convertTo: 'document',
    };

    const createPre = value(await capture(driveFilesCreateHandlers)(state.ctx, createInput));
    const created = value(await driveFilesCreateHandlers.execute(state.ctx, createInput, createPre));
    const createdFile = z.object({ id: z.string(), mimeType: z.string(), version: z.number() }).parse(created);

    expect(fileById(state.drive, createdFile.id)).toMatchObject({
      name: 'proposal.md',
      mimeType: 'application/vnd.google-apps.document',
      parents: ['drafts'],
      docText: '# Proposal\n\nShip it.\n',
    });
    expect(state.drive.callsOf('createFile').at(-1)).toMatchObject({
      args: {
        name: 'proposal.md',
        parents: ['drafts'],
        mimeType: 'application/vnd.google-apps.document',
        sourceMimeType: 'text/markdown',
      },
    });

    value(await undo(driveFilesCreateHandlers)(state.ctx, createPre, created));
    expect(fileById(state.drive, createdFile.id).trashed).toBe(true);

    const copyInput = { fileId: 'report-md', parentId: 'drafts', name: 'report-copy.md' };
    const copyPre = value(await capture(driveFilesCopyHandlers)(state.ctx, copyInput));
    const copied = value(await driveFilesCopyHandlers.execute(state.ctx, copyInput, copyPre));
    const copiedFile = z.object({ id: z.string(), md5Checksum: z.string() }).parse(copied);

    expect(fileById(state.drive, copiedFile.id)).toMatchObject({ name: 'report-copy.md', parents: ['drafts'] });
    value(await undo(driveFilesCopyHandlers)(state.ctx, copyPre, copied));
    expect(fileById(state.drive, copiedFile.id).trashed).toBe(true);
  });

  it('canonicalises My Drive root aliases so root creations undo and same-name files are counted', async () => {
    const state = providerCtx();
    const existing = value(await state.drive.createFile({ name: 'Rootnote', parents: ['root'], mimeType: 'text/markdown' }));
    const createInput = { name: 'Rootnote', mimeType: 'text/markdown', content: '# Root\n' };

    const preview = value(await driveFilesCreateHandlers.preview(state.ctx, createInput));
    expect(preview.block).toMatchObject({
      kind: 'group',
      blocks: [
        { kind: 'resource', role: 'Create in', id: 'drive-root' },
        { kind: 'count', label: 'Bytes' },
        { kind: 'count', label: 'Same-name files in destination', value: 1 },
      ],
    });

    const pre = value(await capture(driveFilesCreateHandlers)(state.ctx, createInput));
    expect(pre).toMatchObject({ parentId: 'drive-root', sameNameIds: [existing.id] });
    const created = value(await driveFilesCreateHandlers.execute(state.ctx, createInput, pre));
    const createdId = z.object({ id: z.string() }).parse(created).id;
    expect(fileById(state.drive, createdId).parents).toEqual(['drive-root']);
    expect(state.drive.callsOf('createFile').at(-1)).toMatchObject({ args: { parents: ['drive-root'] } });

    value(await undo(driveFilesCreateHandlers)(state.ctx, pre, created));
    expect(fileById(state.drive, createdId).trashed).toBe(true);

    const copyPre = value(await capture(driveFilesCopyHandlers)(state.ctx, { fileId: 'report-md', parentId: 'my-drive' }));
    expect(copyPre).toMatchObject({ parentId: 'drive-root' });
  });

  it('uses full name prefixes for ASCII, Unicode and punctuation names', async () => {
    const state = providerCtx();
    for (const name of ['Invoice 1', 'Źródła', '(draft)', '_x', '😀 note']) {
      value(await state.drive.createFile({ name, parents: ['root'], mimeType: 'text/plain' }));
      const preview = value(await driveFilesCreateHandlers.preview(state.ctx, { name, mimeType: 'text/plain' }));
      const blocks = z.object({ blocks: z.array(z.object({ kind: z.string(), label: z.string().optional(), value: z.number().optional() }).loose()) }).loose().parse(preview.block);
      expect(blocks.blocks.find((block) => block.label === 'Same-name files in destination')?.value).toBe(1);
      expect(state.drive.callsOf('listFiles').at(-1)).toMatchObject({ args: { nameContains: name } });
    }
  });

  it('refuses an incomplete same-name listing after ten pages', async () => {
    const state = providerCtx();
    for (let index = 0; index < 1001; index += 1) {
      value(await state.drive.createFile({ name: 'Invoice', parents: ['root'], mimeType: 'text/plain' }));
    }
    await expect(driveFilesCreateHandlers.preview(state.ctx, { name: 'Invoice', mimeType: 'text/plain' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'listing_incomplete' } },
    });
  });

  it('binds the copy pre-state to the source leaf and identity', async () => {
    const state = providerCtx();

    const pre = value(await capture(driveFilesCopyHandlers)(state.ctx, { fileId: 'report-md', parentId: 'drafts' }));

    expect(pre).toMatchObject({
      parentId: 'drafts',
      sameNameIds: [],
      leaf: { id: 'report-md', parents: ['reports'], mimeType: 'text/markdown', trashed: false, shared: false },
      source: { id: 'report-md', name: 'report.md', mimeType: 'text/markdown', md5Checksum: fileById(state.drive, 'report-md').revisions?.at(-1)?.md5Checksum },
    });
  });

  it('refuses copy of folders and create/copy undo after guard changes without deleting', async () => {
    const state = providerCtx();

    await expect(capture(driveFilesCopyHandlers)(state.ctx, { fileId: 'drafts', parentId: 'reports' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(driveFilesCopyHandlers.preview(state.ctx, { fileId: 'drafts', parentId: 'reports' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });

    const pre = value(await capture(driveFilesCreateHandlers)(state.ctx, {
      parentId: 'drafts',
      name: 'guarded.txt',
      mimeType: 'text/plain',
      content: 'initial\n',
    }));
    const created = value(await driveFilesCreateHandlers.execute(state.ctx, {
      parentId: 'drafts',
      name: 'guarded.txt',
      mimeType: 'text/plain',
      content: 'initial\n',
    }, pre));
    const id = z.object({ id: z.string() }).parse(created).id;
    value(await state.drive.uploadContent({
      fileId: id,
      mimeType: 'text/plain',
      contentBase64: Buffer.from('third party\n', 'utf8').toString('base64'),
    }));

    await expect(undo(driveFilesCreateHandlers)(state.ctx, pre, created)).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { guard: 'md5Checksum' } },
    });
    expect(fileById(state.drive, id).trashed).toBe(false);
  });

  it('previews create and copy with capped untrusted content and provider-origin destination resources', async () => {
    const state = providerCtx(undefined, { maxPreviewChars: 8 });

    const createPreviewResult = value(await driveFilesCreateHandlers.preview(state.ctx, {
      parentId: 'drafts',
      name: 'long.md',
      mimeType: 'text/markdown',
      content: '0123456789abcdef',
      convertTo: 'document',
    }));
    expect(createPreviewResult).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', role: 'Create in', id: 'drafts', title: 'Drafts', titleOrigin: 'provider', metaOrigin: 'provider' },
          { kind: 'count', label: 'Bytes', value: 16 },
          { kind: 'count', label: 'Same-name files in destination', value: 0 },
        ],
      },
      untrusted: [
        { label: 'Proposed name', value: 'long.md' },
        { label: 'Proposed content', value: createPreviewResult.untrusted[1]?.value },
      ],
    });
    expect(createPreviewResult.untrusted[1]?.value).toContain('[truncated: showing 8 of 16 characters, sha256 ');

    const binaryPreview = value(await driveFilesCreateHandlers.preview(state.ctx, {
      parentId: 'shared',
      name: 'blob.bin',
      mimeType: 'application/octet-stream',
      contentBase64: 'AAEC',
    }));
    expect(binaryPreview).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', role: 'Create in', id: 'shared', meta: { shared: 'yes' } },
          { kind: 'count', label: 'Bytes', value: 3 },
          { kind: 'count', label: 'Same-name files in destination', value: 0 },
          {
            kind: 'text',
            label: 'Warning',
            value: 'The new file becomes visible to everyone the destination folder is shared with',
          },
        ],
      },
      untrusted: [
        { label: 'Proposed name', value: 'blob.bin' },
        { label: 'Proposed content', value: binaryPreview.untrusted[1]?.value },
      ],
    });
    expect(binaryPreview.untrusted[1]?.value).toContain('binary content: 3 bytes, sha256 ');

    const copyPreviewResult = value(await driveFilesCopyHandlers.preview(state.ctx, {
      fileId: 'report-md',
      parentId: 'drafts',
      name: 'report.md',
    }));
    expect(copyPreviewResult).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', role: 'Copy from', id: 'report-md', title: 'report.md', titleOrigin: 'provider' },
          { kind: 'resource', role: 'Copy into', id: 'drafts' },
          { kind: 'count', label: 'Bytes', value: 26 },
          { kind: 'count', label: 'Same-name files in destination', value: 0 },
        ],
      },
      untrusted: [{ label: 'Proposed name', value: 'report.md' }],
    });

    const sharedCopy = value(await driveFilesCopyHandlers.preview(state.ctx, { fileId: 'report-md', parentId: 'shared' }));
    expect(sharedCopy.block).toMatchObject({
      kind: 'group',
      blocks: [
        { kind: 'resource', role: 'Copy from', id: 'report-md' },
        { kind: 'resource', role: 'Copy into', id: 'shared', meta: { shared: 'yes' } },
        { kind: 'count', label: 'Bytes' },
        { kind: 'count', label: 'Same-name files in destination' },
        { kind: 'text', label: 'Warning', value: 'The copy becomes visible to everyone the destination folder is shared with' },
      ],
    });
  });

  it('keeps Drive create and copy request bodies on the fake allowlist', async () => {
    const drive = createFakeDriveProvider();

    await expect(
      drive.createFile({
        name: 'strict.txt',
        parents: ['drafts'],
        mimeType: 'text/plain',
        contentBase64: Buffer.from('x', 'utf8').toString('base64'),
      }),
    ).resolves.toMatchObject({ ok: true });
    expect(() =>
      drive.copyFile(z.custom<DriveCopyFileRequest>().parse({
        fileId: 'report-md',
        parents: ['drafts'],
        writersCanShare: true,
      })),
    ).toThrow();
  });

  it('captures, previews and executes binary content updates by pinning the approved head first', async () => {
    const state = providerCtx(undefined, { maxPreviewChars: 40 });
    const input = { fileId: 'report-md', content: '# Report\n\nUpdated report.\n' };

    const pre = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, input));
    expect(pre).toMatchObject({
      headRevisionId: 'rev-report-md-1',
      md5Checksum: latestRevision(state.drive, 'report-md').md5Checksum,
      size: 26,
      mimeType: 'text/markdown',
      parents: ['reports'],
      trashed: false,
      leaf: { id: 'report-md', parents: ['reports'], mimeType: 'text/markdown', trashed: false, shared: false },
    });

    const preview = value(await driveFilesUpdateContentHandlers.preview(state.ctx, input));
    expect(preview).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', id: 'report-md', title: 'report.md', titleOrigin: 'provider', metaOrigin: 'provider' },
          { kind: 'count', label: 'Current bytes', value: 26 },
          { kind: 'count', label: 'Proposed bytes', value: 26 },
          { kind: 'count', label: 'Lines added', value: 1 },
          { kind: 'count', label: 'Lines removed', value: 1 },
        ],
      },
      untrusted: [
        { label: 'Current content', value: '# Report\n\nInitial report.\n' },
        { label: 'Proposed content', value: '# Report\n\nUpdated report.\n' },
      ],
    });

    const result = value(await driveFilesUpdateContentHandlers.execute(state.ctx, input, pre));
    expect(result).toMatchObject({
      pinnedRevisionId: 'rev-report-md-1',
      headRevisionId: latestRevision(state.drive, 'report-md').id,
      md5Checksum: latestRevision(state.drive, 'report-md').md5Checksum,
    });
    expect(fileById(state.drive, 'report-md')).toMatchObject({ mimeType: 'text/markdown' });
    expect(state.drive.callsOf('pinRevision').at(-1)).toMatchObject({
      args: { fileId: 'report-md', revisionId: 'rev-report-md-1' },
    });
    expect(state.drive.callsOf('uploadContent').at(-1)).toMatchObject({
      args: { fileId: 'report-md', mimeType: 'text/markdown' },
    });
  });

  it('aborts before upload when pinning the approved revision fails or the pin limit is reached', async () => {
    const failing = providerCtx(new FailingPinDriveProvider());
    const failingPre = value(await capture(driveFilesUpdateContentHandlers)(failing.ctx, { fileId: 'report-md', content: 'next' }));
    await expect(driveFilesUpdateContentHandlers.execute(failing.ctx, { fileId: 'report-md', content: 'next' }, failingPre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { reason: 'pin_failed' } },
    });
    expect(failing.drive.callsOf('uploadContent')).toHaveLength(0);

    const limited = providerCtx();
    for (const index of Array.from({ length: 199 }, (_value, item) => item)) {
      const uploaded = value(await limited.drive.uploadContent({
        fileId: 'report-md',
        mimeType: 'text/markdown',
        contentBase64: Buffer.from(`pinned ${index}`, 'utf8').toString('base64'),
      }));
      const head = z.object({ headRevisionId: z.string() }).parse(uploaded).headRevisionId;
      value(await limited.drive.pinRevision({ fileId: 'report-md', revisionId: head }));
    }
    value(await limited.drive.uploadContent({
      fileId: 'report-md',
      mimeType: 'text/markdown',
      contentBase64: Buffer.from('current unpinned', 'utf8').toString('base64'),
    }));
    const pre = value(await capture(driveFilesUpdateContentHandlers)(limited.ctx, { fileId: 'report-md', content: 'agent' }));
    const uploadsBefore = limited.drive.callsOf('uploadContent').length;

    await expect(driveFilesUpdateContentHandlers.execute(limited.ctx, { fileId: 'report-md', content: 'agent' }, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { reason: 'pin_failed' } },
    });
    expect(limited.drive.callsOf('uploadContent')).toHaveLength(uploadsBefore);
  });

  it('undoes content updates byte-exactly and lets undo-of-undo restore the agent revision', async () => {
    const state = providerCtx();
    const input = { fileId: 'report-md', contentBase64: Buffer.from('agent bytes\n', 'utf8').toString('base64') };
    const originalMd5 = latestRevision(state.drive, 'report-md').md5Checksum;
    const pre = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, input));
    const result = value(await driveFilesUpdateContentHandlers.execute(state.ctx, input, pre));
    const agentMd5 = latestRevision(state.drive, 'report-md').md5Checksum;
    const undoPre = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, input));

    const restored = value(await undo(driveFilesUpdateContentHandlers)(state.ctx, pre, result));
    expect(latestRevision(state.drive, 'report-md').md5Checksum).toBe(originalMd5);

    value(await undo(driveFilesUpdateContentHandlers)(state.ctx, undoPre, restored));
    expect(latestRevision(state.drive, 'report-md').md5Checksum).toBe(agentMd5);
  });

  it('refuses content undo after later modification, missing revision or checksum mismatch', async () => {
    const state = providerCtx();
    const input = { fileId: 'report-md', content: 'agent\n' };
    const pre = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, input));
    const result = value(await driveFilesUpdateContentHandlers.execute(state.ctx, input, pre));

    value(await state.drive.uploadContent({
      fileId: 'report-md',
      mimeType: 'text/markdown',
      contentBase64: Buffer.from('third party\n', 'utf8').toString('base64'),
    }));
    await expect(undo(driveFilesUpdateContentHandlers)(state.ctx, pre, result)).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { reason: 'modified_since' } },
    });

    const missingRevision = providerCtx();
    const missingPre = value(await capture(driveFilesUpdateContentHandlers)(missingRevision.ctx, input));
    const missingResult = value(await driveFilesUpdateContentHandlers.execute(missingRevision.ctx, input, missingPre));
    await expect(
      undo(driveFilesUpdateContentHandlers)(missingRevision.ctx, {
        ...z.looseObject({}).parse(missingPre),
        headRevisionId: 'missing-rev',
      }, missingResult),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { reason: 'revision_missing' } },
    });

    const mismatch = providerCtx();
    const mismatchPre = value(await capture(driveFilesUpdateContentHandlers)(mismatch.ctx, input));
    const mismatchResult = value(await driveFilesUpdateContentHandlers.execute(mismatch.ctx, input, mismatchPre));
    await expect(
      undo(driveFilesUpdateContentHandlers)(mismatch.ctx, {
        ...z.looseObject({}).parse(mismatchPre),
        md5Checksum: '00000000000000000000000000000000',
      }, mismatchResult),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { reason: 'revision_md5_mismatch' } },
    });
  });

  it('refuses oversize and native Google file content revisions at preview and execution', async () => {
    const oversize = providerCtx(undefined, { maxContentBytes: 5 });
    await expect(driveFilesUpdateContentHandlers.preview(oversize.ctx, { fileId: 'report-md', content: 'small' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'unavailable' } },
    });
    await expect(driveFilesUpdateContentHandlers.execute(oversize.ctx, { fileId: 'report-md', content: 'small' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'content_too_large' } },
    });

    const native = providerCtx();
    expect(fileById(native.drive, 'native-doc').mimeType).toBe(DRIVE_DOC_MIME_TYPE);
    const nativePreview = value(await driveFilesUpdateContentHandlers.preview(native.ctx, { fileId: 'native-doc', content: 'new doc' }));
    expect(nativePreview.block).toMatchObject({ kind: 'unavailable' });
    if (nativePreview.block.kind !== 'unavailable') throw new Error('expected unavailable preview');
    expect(nativePreview.block.reason).toContain('drive.files.replaceDocContent');
    await expect(driveFilesUpdateContentHandlers.execute(native.ctx, { fileId: 'native-doc', content: 'new doc' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
  });

  it('replaces Google Doc content with an irreversible staleness anchor and explicit preview warning', async () => {
    const state = providerCtx(undefined, { maxPreviewChars: 40 });
    const input = {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: '# Replacement\n\nOwner approved text.\n',
    };

    expect(driveFilesReplaceDocContentHandlers.resourceSelector(input)).toEqual(['native-doc']);
    const pre = value(await capture(driveFilesReplaceDocContentHandlers)(state.ctx, input));
    expect(pre).toMatchObject({
      version: 3,
      modifiedTime: '2026-09-22T08:06:00.000Z',
      parents: ['reports'],
      trashed: false,
      mimeType: DRIVE_DOC_MIME_TYPE,
      leaf: { id: 'native-doc', parents: ['reports'], mimeType: DRIVE_DOC_MIME_TYPE, trashed: false, shared: false },
    });

    const preview = value(await driveFilesReplaceDocContentHandlers.preview(state.ctx, input));
    expect(preview).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          {
            kind: 'resource',
            id: 'native-doc',
            title: 'Native Doc',
            titleOrigin: 'provider',
            meta: { version: '3', modifiedTime: '2026-09-22T08:06:00.000Z' },
            metaOrigin: 'provider',
          },
          { kind: 'count', label: 'Proposed characters', value: 36 },
          {
            kind: 'text',
            label: 'Irreversible',
            value: "Cannot be undone by the bridge; recovery is Docs' File → Version history",
          },
        ],
      },
      untrusted: [
        { label: 'Current exported text', value: 'Native document text\n' },
        { label: 'Proposed content', value: '# Replacement\n\nOwner approved text.\n' },
      ],
    });

    const result = value(await driveFilesReplaceDocContentHandlers.execute(state.ctx, input, pre));
    expect(result).toMatchObject({
      before: { version: 3, modifiedTime: '2026-09-22T08:06:00.000Z' },
      after: { version: 4 },
    });
    expect(fileById(state.drive, 'native-doc')).toMatchObject({
      docText: '# Replacement\n\nOwner approved text.\n',
      version: 4,
    });
    expect(state.drive.callsOf('replaceDocContent').at(-1)).toMatchObject({
      args: { fileId: 'native-doc', sourceMimeType: 'text/markdown', content: '# Replacement\n\nOwner approved text.\n' },
    });
    expect(driveFilesReplaceDocContentHandlers.undo).toBeUndefined();
  });

  it('refuses replace-doc for non-Docs targets and invalid provider shapes', async () => {
    const state = providerCtx();
    const input = { fileId: 'report-md', sourceMimeType: 'text/markdown', content: 'new text' };

    expect(driveFilesReplaceDocContentHandlers.resourceSelector({})).toEqual([]);
    await expect(capture(driveFilesReplaceDocContentHandlers)(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesReplaceDocContentHandlers.preview(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesReplaceDocContentHandlers.preview(state.ctx, {
      fileId: 'missing-file',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(driveFilesReplaceDocContentHandlers.execute(state.ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(capture(driveFilesReplaceDocContentHandlers)(state.ctx, input)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.preview(state.ctx, input)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.execute(state.ctx, input, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.execute(providerCtx(new MalformedGetDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(capture(driveFilesReplaceDocContentHandlers)(providerCtx(new MissingModifiedTimeDocDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.preview(providerCtx(new MissingModifiedTimeDocDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.preview(providerCtx(new MalformedExportDocDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.preview(providerCtx(new FailingExportDocDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    const pre = value(await capture(driveFilesReplaceDocContentHandlers)(state.ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    }));
    await expect(driveFilesReplaceDocContentHandlers.execute(state.ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    }, { version: '3' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.execute(state.ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    }, {
      ...z.object({
        version: z.number(),
        modifiedTime: z.string(),
        parents: z.string().array(),
        trashed: z.boolean(),
        leaf: z.object({
          id: z.string(),
          parents: z.string().array(),
          mimeType: z.string(),
          trashed: z.boolean(),
          shared: z.boolean(),
        }),
      }).parse(pre),
      mimeType: 'text/plain',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.execute(providerCtx(new FailingReplaceDocDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    }, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesReplaceDocContentHandlers.execute(providerCtx(new MissingVersionReplaceDocDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    }, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesReplaceDocContentHandlers.execute(providerCtx(new MimeChangingReplaceDocDriveProvider()).ctx, {
      fileId: 'native-doc',
      sourceMimeType: 'text/markdown',
      content: 'new text',
    }, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { reason: 'mime_type_changed' } },
    });
  });

  it('covers update content validation, binary previews and provider-shape refusal branches', async () => {
    const state = providerCtx(undefined, { maxContentBytes: 3 });

    expect(driveFilesUpdateContentHandlers.resourceSelector({ fileId: 'report-md', content: 'x' })).toEqual(['report-md']);
    expect(driveFilesUpdateContentHandlers.resourceSelector({})).toEqual([]);
    await expect(capture(driveFilesUpdateContentHandlers)(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesUpdateContentHandlers.preview(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesUpdateContentHandlers.preview(state.ctx, { fileId: 'missing-file', content: 'x' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(driveFilesUpdateContentHandlers.preview(providerCtx(new FailingDownloadDriveProvider()).ctx, {
      fileId: 'report-md',
      content: 'x',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesUpdateContentHandlers.execute(state.ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesUpdateContentHandlers.execute(state.ctx, { fileId: 'missing-file', content: 'x' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    await expect(capture(driveFilesUpdateContentHandlers)(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    const smallCreated = value(await state.drive.createFile({
      name: 'small.bin',
      parents: ['reports'],
      mimeType: 'application/octet-stream',
      contentBase64: 'AA==',
    }));
    const smallId = z.object({ id: z.string() }).parse(smallCreated).id;
    const largeBinary = Buffer.from([0, 1, 2, 3]).toString('base64');
    await expect(driveFilesUpdateContentHandlers.preview(state.ctx, { fileId: smallId, contentBase64: largeBinary })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'content_too_large' } },
    });
    const smallPre = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, { fileId: smallId, contentBase64: largeBinary }));
    await expect(driveFilesUpdateContentHandlers.execute(state.ctx, { fileId: smallId, contentBase64: largeBinary }, smallPre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'content_too_large' } },
    });

    const binaryCreated = value(await state.drive.createFile({
      name: 'blob.bin',
      parents: ['reports'],
      mimeType: 'application/octet-stream',
      contentBase64: 'AAEC',
    }));
    const binaryId = z.object({ id: z.string() }).parse(binaryCreated).id;
    const binaryPreview = value(await driveFilesUpdateContentHandlers.preview(state.ctx, {
      fileId: binaryId,
      contentBase64: 'AwQF',
    }));
    expect(binaryPreview).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', id: binaryId },
          { kind: 'count', label: 'Current bytes', value: 3 },
          { kind: 'count', label: 'Proposed bytes', value: 3 },
          { kind: 'count', label: 'Lines added', value: 0 },
          { kind: 'count', label: 'Lines removed', value: 0 },
        ],
      },
      untrusted: [
        { label: 'Current content', value: binaryPreview.untrusted[0]?.value },
        { label: 'Proposed content', value: binaryPreview.untrusted[1]?.value },
      ],
    });
    expect(binaryPreview.untrusted[0]?.value).toContain('binary content: 3 bytes, sha256 ');
    expect(binaryPreview.untrusted[1]?.value).toContain('binary content: 3 bytes, sha256 ');

    await expect(driveFilesUpdateContentHandlers.preview(providerCtx(new MalformedDownloadDriveProvider()).ctx, {
      fileId: 'report-md',
      content: 'next',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    const pre = value(await capture(driveFilesUpdateContentHandlers)(providerCtx().ctx, { fileId: 'report-md', content: 'next' }));
    await expect(driveFilesUpdateContentHandlers.execute(state.ctx, { fileId: 'report-md', content: 'larger' }, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'content_too_large' } },
    });
    await expect(driveFilesUpdateContentHandlers.execute(providerCtx().ctx, { fileId: 'report-md', content: 'next' }, {
      ...z.looseObject({}).parse(pre),
      mimeType: DRIVE_DOC_MIME_TYPE,
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
  });

  it('covers update content upload and undo provider failure branches', async () => {
    const base = providerCtx();
    const input = { fileId: 'report-md', content: 'agent\n' };
    const pre = value(await capture(driveFilesUpdateContentHandlers)(base.ctx, input));

    await expect(driveFilesUpdateContentHandlers.execute(providerCtx(new FailingUploadDriveProvider()).ctx, input, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'upload failed' },
    });
    await expect(driveFilesUpdateContentHandlers.execute(providerCtx(new MalformedPinDriveProvider()).ctx, input, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesUpdateContentHandlers.execute(providerCtx(new MalformedUploadDriveProvider()).ctx, input, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesUpdateContentHandlers.execute(providerCtx(new MissingChecksumUploadDriveProvider()).ctx, input, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesUpdateContentHandlers.execute(providerCtx(new MimeChangingUploadDriveProvider()).ctx, input, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { reason: 'mime_type_changed' } },
    });
    await expect(undo(driveFilesUpdateContentHandlers)(base.ctx, {}, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(undo(driveFilesUpdateContentHandlers)(base.ctx, pre, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });

    const undoState = async (drive: FakeDriveProvider) => {
      const state = providerCtx(drive);
      const captured = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, input));
      value(await state.drive.uploadContent({
        fileId: 'report-md',
        mimeType: 'text/markdown',
        contentBase64: Buffer.from('agent\n', 'utf8').toString('base64'),
      }));
      const head = latestRevision(state.drive, 'report-md');
      const capturedHead = z.object({ headRevisionId: z.string() }).parse(captured).headRevisionId;
      return {
        ctx: state.ctx,
        pre: captured,
        result: { pinnedRevisionId: capturedHead, headRevisionId: head.id, md5Checksum: head.md5Checksum },
      };
    };

    const failingPin = await undoState(new FailingPinDriveProvider());
    await expect(undo(driveFilesUpdateContentHandlers)(failingPin.ctx, failingPin.pre, failingPin.result)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { reason: 'pin_failed' } },
    });
    const missingCurrent = await undoState(createFakeDriveProvider());
    const missingPre = z.looseObject({ leaf: z.looseObject({}) }).parse(missingCurrent.pre);
    await expect(undo(driveFilesUpdateContentHandlers)(missingCurrent.ctx, {
      ...missingPre,
      leaf: { ...missingPre.leaf, id: 'missing-file' },
    }, missingCurrent.result)).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    const failingDownload = await undoState(new FailingDownloadRevisionDriveProvider());
    await expect(undo(driveFilesUpdateContentHandlers)(failingDownload.ctx, failingDownload.pre, failingDownload.result)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'revision download failed' },
    });
    const malformedDownload = await undoState(new MalformedDownloadRevisionDriveProvider());
    await expect(undo(driveFilesUpdateContentHandlers)(malformedDownload.ctx, malformedDownload.pre, malformedDownload.result)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    const failingUpload = await undoState(new FailingRestoringUploadDriveProvider());
    await expect(undo(driveFilesUpdateContentHandlers)(failingUpload.ctx, failingUpload.pre, failingUpload.result)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'upload failed' },
    });
  });

  it('restores identical md5s after 200 generated content update and undo-of-undo sequences', async () => {
    for (const seed of Array.from({ length: 200 }, (_value, index) => index + 1)) {
      const random = nextRandom(seed);
      const state = providerCtx();
      const payload = Buffer.from(Array.from({ length: 1 + Math.floor(random() * 128) }, () => Math.floor(random() * 256)));
      const input = { fileId: 'report-md', contentBase64: payload.toString('base64') };
      const originalMd5 = latestRevision(state.drive, 'report-md').md5Checksum;
      const agentMd5 = md5Hex(payload);
      const pre = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, input));
      const result = value(await driveFilesUpdateContentHandlers.execute(state.ctx, input, pre));
      const undoPre = value(await capture(driveFilesUpdateContentHandlers)(state.ctx, input));

      const restored = value(await undo(driveFilesUpdateContentHandlers)(state.ctx, pre, result));
      expect(latestRevision(state.drive, 'report-md').md5Checksum).toBe(originalMd5);

      value(await undo(driveFilesUpdateContentHandlers)(state.ctx, undoPre, restored));
      expect(latestRevision(state.drive, 'report-md').md5Checksum).toBe(agentMd5);
    }
  });

  it('covers create and copy validation, defaults and guarded undo refusal branches', async () => {
    const state = providerCtx();

    expect(driveFilesCreateHandlers.resourceSelector({ name: 'x' })).toEqual([]);
    expect(driveFilesCreateHandlers.resourceSelector({ name: 'x', mimeType: 'text/plain' })).toEqual(['root']);
    expect(driveFilesCopyHandlers.resourceSelector({ fileId: 'report-md' })).toEqual(['report-md', 'root']);
    expect(driveFilesCopyHandlers.resourceSelector({})).toEqual([]);
    await expect(capture(driveFilesCreateHandlers)(state.ctx, { name: 'x' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesCreateHandlers.preview(state.ctx, { name: 'x' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesCreateHandlers.execute(state.ctx, { parentId: 'drafts', name: 'bad.md', mimeType: 'application/pdf', convertTo: 'document' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_source_kind' } },
    });
    await expect(driveFilesCreateHandlers.execute(state.ctx, { name: 'x' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesCreateHandlers.execute(providerCtx(undefined, { maxContentBytes: 3 }).ctx, {
      parentId: 'drafts',
      name: 'big.md',
      mimeType: 'text/markdown',
      content: 'large',
    }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'content_too_large' } },
    });
    await expect(driveFilesCreateHandlers.preview(providerCtx(undefined, { maxContentBytes: 3 }).ctx, {
      parentId: 'drafts',
      name: 'big.md',
      mimeType: 'text/markdown',
      content: 'large',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'content_too_large' } },
    });
    await expect(driveFilesCreateHandlers.preview(providerCtx(new FailingListDriveProvider()).ctx, {
      parentId: 'drafts',
      name: 'x',
      mimeType: 'text/plain',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'list failed' },
    });
    await expect(driveFilesCreateHandlers.preview(providerCtx(new MalformedListDriveProvider()).ctx, {
      parentId: 'drafts',
      name: 'x',
      mimeType: 'text/plain',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesCreateHandlers.preview(state.ctx, {
      parentId: 'missing-file',
      name: 'x',
      mimeType: 'text/plain',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const emptyPre = value(await capture(driveFilesCreateHandlers)(state.ctx, {
      parentId: 'drafts',
      name: 'empty.bin',
      mimeType: 'application/octet-stream',
    }));
    const emptyCreated = value(await driveFilesCreateHandlers.execute(state.ctx, {
      parentId: 'drafts',
      name: 'empty.bin',
      mimeType: 'application/octet-stream',
    }, emptyPre));
    expect(z.object({ size: z.number() }).parse(emptyCreated).size).toBe(0);
    await expect(driveFilesCreateHandlers.preview(state.ctx, {
      parentId: 'drafts',
      name: 'empty-preview.bin',
      mimeType: 'application/octet-stream',
    })).resolves.toMatchObject({
      ok: true,
      value: { untrusted: [{ label: 'Proposed name', value: 'empty-preview.bin' }] },
    });

    const nativeCopyPreview = value(await driveFilesCopyHandlers.preview(state.ctx, { fileId: 'native-doc', parentId: 'drafts' }));
    expect(nativeCopyPreview.untrusted).toEqual([{ label: 'Proposed name', value: 'Copy of Native Doc' }]);
    const copied = value(await driveFilesCopyHandlers.execute(state.ctx, { fileId: 'native-doc', parentId: 'drafts' }, null));
    expect(fileById(state.drive, z.object({ id: z.string() }).parse(copied).id)).toMatchObject({
      name: 'Copy of Native Doc',
      parents: ['drafts'],
    });
    await expect(capture(driveFilesCopyHandlers)(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesCopyHandlers.execute(state.ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesCopyHandlers.preview(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(capture(driveFilesCopyHandlers)(state.ctx, { fileId: 'missing-file', parentId: 'drafts' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(driveFilesCopyHandlers.preview(state.ctx, { fileId: 'report-md', parentId: 'missing-file' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(capture(driveFilesCopyHandlers)(providerCtx(new FailingListDriveProvider()).ctx, { fileId: 'report-md', parentId: 'drafts' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'list failed' },
    });
    await expect(capture(driveFilesCreateHandlers)(providerCtx(new FailingListDriveProvider()).ctx, {
      parentId: 'drafts',
      name: 'x.txt',
      mimeType: 'text/plain',
    })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'list failed' },
    });
    await expect(capture(driveFilesCopyHandlers)(providerCtx(new MalformedListDriveProvider()).ctx, { fileId: 'report-md', parentId: 'drafts' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesCopyHandlers.preview(providerCtx(new FailingListDriveProvider()).ctx, { fileId: 'report-md', parentId: 'drafts' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'list failed' },
    });

    await expect(undo(driveFilesCreateHandlers)(state.ctx, {}, emptyCreated)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(undo(driveFilesCreateHandlers)(state.ctx, emptyPre, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });

    const movedPre = value(await capture(driveFilesCreateHandlers)(state.ctx, {
      parentId: 'drafts',
      name: 'moved.txt',
      mimeType: 'text/plain',
      content: 'move me',
    }));
    const moved = value(await driveFilesCreateHandlers.execute(state.ctx, {
      parentId: 'drafts',
      name: 'moved.txt',
      mimeType: 'text/plain',
      content: 'move me',
    }, movedPre));
    const movedId = z.object({ id: z.string() }).parse(moved).id;
    value(await state.drive.updateMetadata({ fileId: movedId, removeParents: ['drafts'], addParents: ['reports'] }));
    await expect(undo(driveFilesCreateHandlers)(state.ctx, movedPre, moved)).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { guard: 'parent' } },
    });

    const trashedPre = value(await capture(driveFilesCreateHandlers)(state.ctx, {
      parentId: 'drafts',
      name: 'trashed.txt',
      mimeType: 'text/plain',
      content: 'trash me',
    }));
    const trashed = value(await driveFilesCreateHandlers.execute(state.ctx, {
      parentId: 'drafts',
      name: 'trashed.txt',
      mimeType: 'text/plain',
      content: 'trash me',
    }, trashedPre));
    const trashedId = z.object({ id: z.string() }).parse(trashed).id;
    value(await state.drive.updateMetadata({ fileId: trashedId, trashed: true }));
    await expect(undo(driveFilesCreateHandlers)(state.ctx, trashedPre, trashed)).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { guard: 'not_trashed' } },
    });

    const renamedPre = value(await capture(driveFilesCreateHandlers)(state.ctx, {
      parentId: 'drafts',
      name: 'renamed-after-create.txt',
      mimeType: 'text/plain',
      content: 'rename me',
    }));
    const renamed = value(await driveFilesCreateHandlers.execute(state.ctx, {
      parentId: 'drafts',
      name: 'renamed-after-create.txt',
      mimeType: 'text/plain',
      content: 'rename me',
    }, renamedPre));
    const renamedId = z.object({ id: z.string() }).parse(renamed).id;
    value(await state.drive.updateMetadata({ fileId: renamedId, name: 'changed.txt' }));
    await expect(undo(driveFilesCreateHandlers)(state.ctx, renamedPre, { ...z.looseObject({}).parse(renamed), version: 99 })).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { guard: 'version' } },
    });

    const timestampPre = value(await capture(driveFilesCreateHandlers)(state.ctx, {
      parentId: 'drafts',
      name: 'timestamp-guard.txt',
      mimeType: 'text/plain',
      content: 'timestamp',
    }));
    const timestampCreated = value(await driveFilesCreateHandlers.execute(state.ctx, {
      parentId: 'drafts',
      name: 'timestamp-guard.txt',
      mimeType: 'text/plain',
      content: 'timestamp',
    }, timestampPre));
    const timestampGuard = z.object({
      id: z.string(),
      name: z.string(),
      mimeType: z.string(),
      parents: z.string().array(),
      trashed: z.boolean(),
      explicitlyTrashed: z.boolean(),
      shared: z.boolean(),
      modifiedTime: z.string(),
    }).parse(timestampCreated);
    value(await state.drive.updateMetadata({ fileId: timestampGuard.id, name: 'changed-timestamp.txt' }));
    await expect(undo(driveFilesCreateHandlers)(state.ctx, timestampPre, timestampGuard)).resolves.toMatchObject({
      ok: false,
      error: { code: 'undo_failed', details: { guard: 'modifiedTime' } },
    });
    await expect(undo(driveFilesCreateHandlers)(state.ctx, renamedPre, { id: 'missing-file', name: 'x', mimeType: 'text/plain', parents: ['drafts'], trashed: false, explicitlyTrashed: false, shared: false })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
  });

  it('renames, moves, trashes and untrashes through audited metadata updates', async () => {
    const state = providerCtx();

    const renamedPre = value(await capture(driveFilesRenameHandlers)(state.ctx, { fileId: 'report-md', name: 'renamed.md' }));
    value(await driveFilesRenameHandlers.execute(state.ctx, { fileId: 'report-md', name: 'renamed.md' }, renamedPre));
    expect(fileById(state.drive, 'report-md').name).toBe('renamed.md');
    value(await undo(driveFilesRenameHandlers)(state.ctx, renamedPre, {}));
    expect(fileById(state.drive, 'report-md').name).toBe('report.md');

    const movePre = value(await capture(driveFilesMoveHandlers)(state.ctx, { fileId: 'report-md', newParentId: 'drafts' }));
    value(await driveFilesMoveHandlers.execute(state.ctx, { fileId: 'report-md', newParentId: 'drafts' }, movePre));
    expect(fileById(state.drive, 'report-md').parents).toEqual(['drafts']);
    expect(state.drive.callsOf('updateMetadata').at(-1)).toMatchObject({
      args: { fileId: 'report-md', addParents: ['drafts'], removeParents: ['reports'] },
    });
    value(await undo(driveFilesMoveHandlers)(state.ctx, movePre, {}));
    expect(fileById(state.drive, 'report-md').parents).toEqual(['reports']);

    const trashPre = value(await capture(driveFilesTrashHandlers)(state.ctx, { fileId: 'report-md' }));
    value(await driveFilesTrashHandlers.execute(state.ctx, { fileId: 'report-md' }, trashPre));
    expect(fileById(state.drive, 'report-md').trashed).toBe(true);
    value(await undo(driveFilesTrashHandlers)(state.ctx, trashPre, {}));
    expect(fileById(state.drive, 'report-md')).toMatchObject({ parents: ['reports'], trashed: false });

    value(await driveFilesTrashHandlers.execute(state.ctx, { fileId: 'report-md' }, trashPre));
    const untrashPre = value(await capture(driveFilesUntrashHandlers)(state.ctx, { fileId: 'report-md' }));
    value(await driveFilesUntrashHandlers.execute(state.ctx, { fileId: 'report-md' }, untrashPre));
    value(await state.drive.updateMetadata({ fileId: 'report-md', removeParents: ['reports'], addParents: ['drafts'] }));
    expect(fileById(state.drive, 'report-md').trashed).toBe(false);
    value(await undo(driveFilesUntrashHandlers)(state.ctx, untrashPre, {}));
    expect(fileById(state.drive, 'report-md')).toMatchObject({ parents: ['reports'], trashed: true });
  });

  it('surfaces provider refusal when moving a folder into its own descendant', async () => {
    const state = providerCtx();
    const pre = value(await capture(driveFilesMoveHandlers)(state.ctx, { fileId: 'agents', newParentId: 'reports' }));

    await expect(driveFilesMoveHandlers.execute(state.ctx, { fileId: 'agents', newParentId: 'reports' }, pre)).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { reason: 'folder_cycle' } },
    });
  });

  it('refuses implicitly trashed trash and untrash and restores trash undo parents by explicit set after a later move', async () => {
    const state = providerCtx();

    await expect(capture(driveFilesTrashHandlers)(state.ctx, { fileId: 'implicitly-trashed' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(driveFilesTrashHandlers.execute(state.ctx, { fileId: 'implicitly-trashed' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(capture(driveFilesUntrashHandlers)(state.ctx, { fileId: 'implicitly-trashed' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });
    await expect(driveFilesUntrashHandlers.execute(state.ctx, { fileId: 'implicitly-trashed' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'wrong_target_kind' } },
    });

    const pre = value(await capture(driveFilesTrashHandlers)(state.ctx, { fileId: 'report-md' }));
    value(await driveFilesTrashHandlers.execute(state.ctx, { fileId: 'report-md' }, pre));
    value(await state.drive.updateMetadata({ fileId: 'report-md', removeParents: ['reports'], addParents: ['drafts'] }));
    value(await undo(driveFilesTrashHandlers)(state.ctx, pre, {}));

    expect(fileById(state.drive, 'report-md')).toMatchObject({ parents: ['reports'], trashed: false });
  });

  it('renders provider-origin resource previews without provider names in diff or count labels', async () => {
    const state = providerCtx();

    const rename = value(await driveFilesRenameHandlers.preview(state.ctx, { fileId: 'report-md', name: 'Quarterly.md' }));
    expect(rename).toMatchObject({
      block: {
        kind: 'resource',
        id: 'report-md',
        title: 'report.md',
        titleOrigin: 'provider',
        metaOrigin: 'provider',
      },
      untrusted: [{ label: 'Proposed name', value: 'Quarterly.md' }],
    });

    const trash = value(await driveFilesTrashHandlers.preview(state.ctx, { fileId: 'reports' }));
    expect(trash).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', id: 'reports', title: 'Reports', titleOrigin: 'provider', metaOrigin: 'provider' },
          { kind: 'count', label: 'Direct children', value: 3 },
          {
            kind: 'text',
            label: 'Trash retention',
            value: 'Drive empties trash after 30 days; undo is possible only until then',
          },
        ],
      },
    });
    expect(previewLabels(trash.block)).not.toContain('Reports');
    expect(previewLabels(rename.block)).not.toContain('report.md');

    const untrash = value(await driveFilesUntrashHandlers.preview(state.ctx, { fileId: 'trashed-folder' }));
    expect(untrash).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', id: 'trashed-folder', title: 'Trashed Folder', titleOrigin: 'provider', metaOrigin: 'provider' },
          { kind: 'count', label: 'Direct children', value: 1 },
          {
            kind: 'text',
            label: 'Trash retention',
            value: 'Drive empties trash after 30 days; undo is possible only until then',
          },
        ],
      },
    });
    expect(previewLabels(untrash.block)).not.toContain('Trashed Folder');

    value(await state.drive.updateMetadata({ fileId: 'report-md', trashed: true }));
    const fileUntrash = value(await driveFilesUntrashHandlers.preview(state.ctx, { fileId: 'report-md' }));
    expect(fileUntrash).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', id: 'report-md', title: 'report.md', titleOrigin: 'provider', metaOrigin: 'provider' },
          {
            kind: 'text',
            label: 'Trash retention',
            value: 'Drive empties trash after 30 days; undo is possible only until then',
          },
        ],
      },
    });

    await expect(driveFilesUntrashHandlers.preview(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesUntrashHandlers.preview(state.ctx, { fileId: 'missing-file' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(driveFilesUntrashHandlers.preview(providerCtx(new VanishingSecondFolderGetDriveProvider()).ctx, { fileId: 'trashed-folder' })).resolves.toMatchObject({
      ok: true,
    });
    await expect(driveFilesUntrashHandlers.preview(providerCtx(new FailingListDriveProvider()).ctx, { fileId: 'trashed-folder' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'list failed' },
    });
    await expect(driveFilesUntrashHandlers.preview(providerCtx(new MalformedListDriveProvider()).ctx, { fileId: 'trashed-folder' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
  });

  it('paginates folder child and duplicate-name previews past the first Drive page', async () => {
    const state = providerCtx();

    for (const index of Array.from({ length: 101 }, (_value, item) => item)) {
      value(await state.drive.createFile({
        name: `child-${String(index).padStart(3, '0')}`,
        parents: ['reports'],
        mimeType: 'text/plain',
        contentBase64: Buffer.from(String(index), 'utf8').toString('base64'),
      }));
      value(await state.drive.createFile({
        name: 'Same',
        parents: ['drafts'],
        mimeType: 'text/plain',
        contentBase64: Buffer.from(String(index), 'utf8').toString('base64'),
      }));
    }

    const trash = value(await driveFilesTrashHandlers.preview(state.ctx, { fileId: 'reports' }));
    expect(trash.block).toMatchObject({ kind: 'group' });
    if (trash.block.kind !== 'group') throw new Error('expected group preview');
    expect(trash.block.blocks[1]).toEqual({ kind: 'count', label: 'Direct children', value: 104 });

    const create = value(await driveFilesCreateHandlers.preview(state.ctx, {
      parentId: 'drafts',
      name: 'Same',
      mimeType: 'text/plain',
      content: 'new',
    }));
    expect(create.block).toMatchObject({ kind: 'group' });
    if (create.block.kind !== 'group') throw new Error('expected group preview');
    expect(create.block.blocks.find((block) => block.kind === 'count' && block.label === 'Same-name files in destination')).toEqual({
      kind: 'count',
      label: 'Same-name files in destination',
      value: 101,
    });
  });

  it('covers validation, malformed provider shapes and no-op restore branches', async () => {
    const state = providerCtx();

    expect(driveFilesRenameHandlers.resourceSelector({ fileId: 'report-md', name: 'x' })).toEqual(['report-md']);
    expect(driveFilesMoveHandlers.resourceSelector({ fileId: 'report-md', newParentId: 'drafts' })).toEqual(['report-md', 'drafts']);
    expect(driveFilesTrashHandlers.resourceSelector({ fileId: 'report-md' })).toEqual(['report-md']);
    expect(driveFilesUntrashHandlers.resourceSelector({ fileId: 'report-md' })).toEqual(['report-md']);
    expect(driveFilesRenameHandlers.resourceSelector({ fileId: 'report-md' })).toEqual([]);
    expect(driveFilesMoveHandlers.resourceSelector({ fileId: 'report-md' })).toEqual([]);
    expect(driveFilesTrashHandlers.resourceSelector({})).toEqual([]);
    expect(driveFilesUntrashHandlers.resourceSelector({})).toEqual([]);
    await expect(capture(driveFilesRenameHandlers)(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesRenameHandlers.execute(state.ctx, { fileId: 'report-md' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesRenameHandlers.preview(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(capture(driveFilesRenameHandlers)(state.ctx, { fileId: 'missing-file', name: 'x' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(driveFilesRenameHandlers.preview(state.ctx, { fileId: 'missing-file', name: 'x' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(capture(driveFilesMoveHandlers)(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesMoveHandlers.execute(state.ctx, { fileId: 'report-md' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesMoveHandlers.execute(state.ctx, { fileId: 'report-md', newParentId: 'drafts' }, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(driveFilesMoveHandlers.preview(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesMoveHandlers.preview(state.ctx, { fileId: 'missing-file', newParentId: 'drafts' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(driveFilesMoveHandlers.preview(state.ctx, { fileId: 'report-md', newParentId: 'missing-file' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(capture(driveFilesTrashHandlers)(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesTrashHandlers.execute(state.ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesTrashHandlers.preview(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesTrashHandlers.preview(state.ctx, { fileId: 'missing-file' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(capture(driveFilesUntrashHandlers)(state.ctx, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(driveFilesUntrashHandlers.execute(state.ctx, {}, null)).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(undo(driveFilesRenameHandlers)(state.ctx, {}, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(undo(driveFilesMoveHandlers)(state.ctx, {}, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(undo(driveFilesTrashHandlers)(state.ctx, {}, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(undo(driveFilesUntrashHandlers)(state.ctx, {}, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    await expect(
      undo(driveFilesRenameHandlers)(state.ctx, {
        name: 'missing',
        parents: [],
        trashed: false,
        explicitlyTrashed: false,
        leaf: { id: 'missing-file', parents: [], mimeType: 'text/plain', trashed: false, shared: false },
      }, {}),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });

    const pre = value(await capture(driveFilesRenameHandlers)(state.ctx, { fileId: 'report-md', name: 'report.md' }));
    value(await undo(driveFilesRenameHandlers)(state.ctx, pre, {}));
    expect(fileById(state.drive, 'report-md')).toMatchObject({ name: 'report.md', parents: ['reports'], trashed: false });
    value(await capture(driveFilesRenameHandlers)(state.ctx, { fileId: 'shared-drive-item', name: 'x' }));
    const sharedDrivePre = value(await capture(driveFilesRenameHandlers)(state.ctx, { fileId: 'shared-drive-item', name: 'x' }));
    value(await undo(driveFilesRenameHandlers)(state.ctx, sharedDrivePre, {}));

    const malformedGet = providerCtx(new MalformedGetDriveProvider());
    await expect(capture(driveFilesRenameHandlers)(malformedGet.ctx, { fileId: 'report-md', name: 'x' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });

    const malformedList = providerCtx(new MalformedListDriveProvider());
    await expect(driveFilesTrashHandlers.preview(malformedList.ctx, { fileId: 'reports' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', details: { reason: 'provider_shape' } },
    });
    const failingList = providerCtx(new FailingListDriveProvider());
    await expect(driveFilesTrashHandlers.preview(failingList.ctx, { fileId: 'reports' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'list failed' },
    });

    await expect(driveFilesTrashHandlers.preview(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'group', blocks: [{ kind: 'resource' }, { kind: 'text' }] } },
    });
    await expect(driveFilesRenameHandlers.preview(state.ctx, { fileId: 'shared', name: 'Shared 2' })).resolves.toMatchObject({
      ok: true,
      value: { block: { meta: { shared: 'yes' } } },
    });
    await expect(driveFilesTrashHandlers.preview(state.ctx, { fileId: 'trashed-folder' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'group', blocks: [{ meta: { trashed: 'yes' } }, { kind: 'count' }, { kind: 'text' }] } },
    });
    await expect(driveFilesMoveHandlers.preview(state.ctx, { fileId: 'report-md', newParentId: 'drafts' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'group', blocks: [{ id: 'report-md' }, { id: 'reports' }, { id: 'drafts' }] } },
    });

    const noParent = providerCtxUnknown(new NoParentDriveProvider());
    await expect(driveFilesMoveHandlers.preview(noParent.ctx, { fileId: 'drive-root', newParentId: 'agents' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'group', blocks: [{ id: 'drive-root' }, { id: 'agents' }] } },
    });
    const missingParent = providerCtxUnknown(new MissingParentDriveProvider());
    await expect(driveFilesMoveHandlers.preview(missingParent.ctx, { fileId: 'report-md', newParentId: 'drafts' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'parent missing' },
    });

    const failingUndo = providerCtx(new FailingUndoDriveProvider());
    const failingPre = value(await capture(driveFilesRenameHandlers)(failingUndo.ctx, { fileId: 'report-md', name: 'x' }));
    await expect(
      undo(driveFilesRenameHandlers)(failingUndo.ctx, { ...z.looseObject({}).parse(failingPre), name: 'fail' }, {}),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'metadata update failed' },
    });
    const failingTrash = providerCtx(new FailingTrashUpdateDriveProvider());
    const trashPre = value(await capture(driveFilesTrashHandlers)(failingTrash.ctx, { fileId: 'report-md' }));
    await expect(undo(driveFilesTrashHandlers)(failingTrash.ctx, trashPre, {})).resolves.toMatchObject({
      ok: true,
    });
    await expect(undo(driveFilesUntrashHandlers)(failingTrash.ctx, trashPre, {})).resolves.toMatchObject({
      ok: true,
    });
    const vanishing = providerCtx(new VanishingAfterUpdateDriveProvider());
    const vanishingPre = value(await capture(driveFilesRenameHandlers)(vanishing.ctx, { fileId: 'report-md', name: 'x' }));
    await expect(undo(driveFilesRenameHandlers)(vanishing.ctx, vanishingPre, {})).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation', message: 'file vanished' },
    });
  });

  it('restores exact name, parents and trashed state after 200 generated metadata sequences', async () => {
    for (const seed of Array.from({ length: 200 }, (_value, index) => index + 1)) {
      const random = nextRandom(seed);
      const state = providerCtx();
      const before = metadataSnapshot(state.drive);
      const executed: { undo: NonNullable<OperationHandlers['undo']>; pre: JsonValue }[] = [];
      const fileIds = ['report-md', 'draft-x', 'native-doc', 'implicitly-trashed'];
      const parentIds = ['reports', 'drafts', 'shared'];

      for (const step of Array.from({ length: 8 }, (_value, index) => index)) {
        const operation = Math.floor(random() * 4);
        const fileId = pickOne(fileIds, random);
        if (operation === 0) {
          const input = { fileId, name: `generated-${seed}-${step}` };
          const pre = await capture(driveFilesRenameHandlers)(state.ctx, input);
          if (pre.ok) {
            value(await driveFilesRenameHandlers.execute(state.ctx, input, pre.value));
            executed.push({ undo: undo(driveFilesRenameHandlers), pre: pre.value });
          }
        } else if (operation === 1) {
          const input = { fileId, newParentId: pickOne(parentIds, random) };
          const pre = await capture(driveFilesMoveHandlers)(state.ctx, input);
          if (pre.ok) {
            const moved = await driveFilesMoveHandlers.execute(state.ctx, input, pre.value);
            if (moved.ok) executed.push({ undo: undo(driveFilesMoveHandlers), pre: pre.value });
          }
        } else if (operation === 2) {
          const input = { fileId };
          const pre = await capture(driveFilesTrashHandlers)(state.ctx, input);
          if (pre.ok) {
            value(await driveFilesTrashHandlers.execute(state.ctx, input, pre.value));
            executed.push({ undo: undo(driveFilesTrashHandlers), pre: pre.value });
          }
        } else {
          const input = { fileId };
          const pre = await capture(driveFilesUntrashHandlers)(state.ctx, input);
          if (pre.ok) {
            value(await driveFilesUntrashHandlers.execute(state.ctx, input, pre.value));
            executed.push({ undo: undo(driveFilesUntrashHandlers), pre: pre.value });
          }
        }
      }

      for (const item of executed.reverse()) {
        value(await item.undo(state.ctx, item.pre, {}));
      }

      expect(metadataSnapshot(state.drive)).toEqual(before);
    }
  });

  it('keeps folders detectable for direct child previews', () => {
    expect(fileById(createFakeDriveProvider(), 'reports').mimeType).toBe(DRIVE_FOLDER_MIME_TYPE);
  });
});
