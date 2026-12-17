import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { err, ok, validation, type Result } from '#core/domain/index.js';
import type { AppError } from '#core/domain/index.js';
import type { ProviderCtx } from '#core/server/index.js';

import { createFakeDriveProvider } from '../../fake/drive.js';
import {
  DriveApiPort,
  type DriveContent,
  type DriveDownloadRequest,
  type DriveExport,
  type DriveExportRequest,
  type DriveFileList,
  type DriveFileMetadata,
} from '../../drive-api.js';
import {
  driveFilesGetHandlers,
  driveFilesListHandlers,
  driveFilesReadContentHandlers,
} from './files-read.js';

const now = '2026-09-22T08:00:00.000Z';

class ThrowingDriveProvider extends DriveApiPort {
  getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error('boom');
  }
  listFiles(): Promise<Result<DriveFileList, AppError>> {
    throw new Error('unused');
  }
  download(input: DriveDownloadRequest): Promise<Result<DriveContent, AppError>> {
    throw new Error(input.fileId);
  }
  exportFile(input: DriveExportRequest): Promise<Result<DriveExport, AppError>> {
    throw new Error(input.fileId);
  }
  createFile(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  copyFile(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  updateMetadata(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  uploadContent(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  replaceDocContent(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  getRevision(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  downloadRevision(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  pinRevision(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
}

class MalformedMetadataDriveProvider extends ThrowingDriveProvider {
  override getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(ok(z.custom<DriveFileMetadata>().parse({ id: 'broken' })));
  }
}

class RootFailureDriveProvider extends ThrowingDriveProvider {
  override getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(err(validation('root failed')));
  }
}

class MalformedRootDriveProvider extends ThrowingDriveProvider {
  override getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(ok(z.custom<DriveFileMetadata>().parse({ name: 'missing id' })));
  }
}

const listedFile = (id: string, parentId: string): DriveFileMetadata => ({
  id,
  name: id,
  mimeType: 'text/plain',
  parents: [parentId],
  trashed: false,
  explicitlyTrashed: false,
  shared: false,
  modifiedTime: now,
});

class OffParentListDriveProvider extends ThrowingDriveProvider {
  override listFiles(): Promise<Result<DriveFileList, AppError>> {
    return Promise.resolve(ok({ files: [listedFile('in-parent', 'reports'), listedFile('off-parent', 'elsewhere')] }));
  }
}

class ExportableNativeDriveProvider extends ThrowingDriveProvider {
  constructor(
    private readonly mimeType: string,
    private readonly exported?: unknown,
  ) {
    super();
  }
  override getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(
      ok({
        id: 'native',
        name: 'native',
        mimeType: this.mimeType,
        parents: ['reports'],
        trashed: false,
        explicitlyTrashed: false,
        shared: false,
        modifiedTime: now,
      }),
    );
  }
  override exportFile(input: DriveExportRequest): Promise<Result<DriveExport, AppError>> {
    return Promise.resolve(ok(z.custom<DriveExport>().parse(this.exported ?? { content: 'exported\n', mimeType: input.exportMimeType })));
  }
}

class DownloadableDriveProvider extends ThrowingDriveProvider {
  constructor(
    private readonly mimeType: string,
    private readonly downloaded: unknown,
  ) {
    super();
  }
  override getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    return Promise.resolve(
      ok({
        id: 'binary',
        name: 'binary',
        mimeType: this.mimeType,
        parents: ['reports'],
        trashed: false,
        explicitlyTrashed: false,
        shared: false,
        modifiedTime: now,
      }),
    );
  }
  override download(): Promise<Result<DriveContent, AppError>> {
    return Promise.resolve(ok(z.custom<DriveContent>().parse(this.downloaded)));
  }
}

class FailingExportDriveProvider extends ExportableNativeDriveProvider {
  constructor() {
    super('application/vnd.google-apps.document');
  }
  override exportFile(): Promise<Result<DriveExport, AppError>> {
    return Promise.resolve(err(validation('export failed')));
  }
}

class MarkdownFallbackDriveProvider extends ExportableNativeDriveProvider {
  constructor() {
    super('application/vnd.google-apps.document');
  }
  override exportFile(input: DriveExportRequest): Promise<Result<DriveExport, AppError>> {
    return input.exportMimeType === 'text/markdown'
      ? Promise.resolve(err(validation('markdown unavailable')))
      : Promise.resolve(ok({ content: 'plain fallback\n', mimeType: input.exportMimeType }));
  }
}

class FailingDownloadDriveProvider extends DownloadableDriveProvider {
  constructor() {
    super('application/octet-stream', {});
  }
  override download(): Promise<Result<DriveContent, AppError>> {
    return Promise.resolve(err(validation('download failed')));
  }
}

interface ProviderCtxOptions {
  auditFailure?: boolean;
  quotaFailure?: boolean;
  maxContentBytes?: number;
}

const providerCtx = (
  drive: unknown = createFakeDriveProvider(),
  options: ProviderCtxOptions = {},
): { ctx: ProviderCtx; audits: unknown[]; quotas: number[] } => {
  const audits: unknown[] = [];
  const quotas: number[] = [];
  return {
    audits,
    quotas,
    ctx: {
      connection: {
        id: '00000000-0000-4000-8000-000000000001',
        label: 'personal',
        accountEmail: 'owner@example.com',
        providers: ['drive'],
        grantedScopes: ['https://www.googleapis.com/auth/drive.readonly'],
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
          return Promise.resolve(options.auditFailure ? err(validation('audit failed')) : ok(undefined));
        },
      },
      quota: {
        consumeOutboundCall: () => {
          quotas.push(1);
          return Promise.resolve(options.quotaFailure ? err(validation('quota failed')) : ok(undefined));
        },
      },
      ...(options.maxContentBytes === undefined ? {} : { maxContentBytes: options.maxContentBytes }),
    },
  };
};

const value = <Output>(result: Result<Output, AppError>): Output => {
  if (!result.ok) throw new Error(`expected ok, got ${result.error.code}`);
  return result.value;
};

const failure = <Output>(result: Result<Output, AppError>): AppError => {
  if (result.ok) throw new Error('expected failure');
  return result.error;
};

const listedIds = (value: unknown): readonly string[] =>
  z.object({ files: z.object({ id: z.string() }).array() }).parse(value).files.map((file) => file.id);

describe('Drive read handlers', () => {
  it('lists, gets and reads Drive content through audited provider calls', async () => {
    const state = providerCtx();

    const listed = value(await driveFilesListHandlers.execute(state.ctx, { parentId: 'reports', pageSize: 10 }, null));
    expect(listedIds(listed)).toEqual(['legacy-multiparent', 'native-doc', 'report-md']);
    const rootListed = value(await driveFilesListHandlers.execute(state.ctx, { pageSize: 10 }, null));
    expect(listedIds(rootListed)).toEqual(['agents', 'outside']);

    const got = value(await driveFilesGetHandlers.execute(state.ctx, { fileId: 'report-md' }, null));
    expect(got).toMatchObject({ id: 'report-md', mimeType: 'text/markdown' });

    const binary = value(await driveFilesReadContentHandlers.execute(state.ctx, { fileId: 'report-md' }, null));
    expect(binary).toMatchObject({ content: '# Report\n\nInitial report.\n', encoding: 'utf8', mimeType: 'text/markdown' });

    const exported = value(
      await driveFilesReadContentHandlers.execute(state.ctx, {
        fileId: 'native-doc',
        exportMimeType: 'text/plain',
      }, null),
    );
    expect(exported).toMatchObject({ content: 'Native document text\n', encoding: 'utf8', mimeType: 'text/plain' });
    const defaultExport = value(await driveFilesReadContentHandlers.execute(state.ctx, { fileId: 'native-doc' }, null));
    expect(defaultExport).toMatchObject({ encoding: 'utf8', mimeType: 'text/markdown' });

    expect(state.quotas).toHaveLength(10);
    expect(state.audits).toMatchObject([
      { callKind: 'execute', request: { method: 'files.list', parentId: 'reports' } },
      { callKind: 'execute', request: { method: 'files.get', fileId: 'root' } },
      { callKind: 'execute', request: { method: 'files.list', parentId: 'drive-root' } },
      { callKind: 'execute', request: { method: 'files.get', fileId: 'report-md' } },
      { callKind: 'execute', request: { method: 'files.get', fileId: 'report-md' } },
      { callKind: 'execute', request: { method: 'files.get.media', fileId: 'report-md' } },
      { callKind: 'execute', request: { method: 'files.get', fileId: 'native-doc' } },
      { callKind: 'execute', request: { method: 'files.export', fileId: 'native-doc', exportMimeType: 'text/plain' } },
      { callKind: 'execute', request: { method: 'files.get', fileId: 'native-doc' } },
      { callKind: 'execute', request: { method: 'files.export', fileId: 'native-doc', exportMimeType: 'text/markdown' } },
    ]);
  });

  it('validates inputs, previews resources and refuses folder content', async () => {
    const state = providerCtx();
    const invalidList = await driveFilesListHandlers.execute(state.ctx, { pageSize: 200 }, null);
    expect(failure(invalidList).code).toBe('validation');
    const rawQueryList = await driveFilesListHandlers.execute(state.ctx, { parentId: 'reports', q: "fullText contains 'secret'" }, null);
    expect(failure(rawQueryList).code).toBe('validation');
    const invalidGet = await driveFilesGetHandlers.execute(state.ctx, {}, null);
    expect(failure(invalidGet).code).toBe('validation');
    const invalidReadContent = await driveFilesReadContentHandlers.execute(state.ctx, {}, null);
    expect(failure(invalidReadContent).code).toBe('validation');

    const missingContent = await driveFilesReadContentHandlers.execute(state.ctx, { fileId: 'missing-file' }, null);
    expect(failure(missingContent).code).toBe('not_found');

    const folderRead = await driveFilesReadContentHandlers.execute(state.ctx, { fileId: 'reports' }, null);
    expect(failure(folderRead)).toMatchObject({ code: 'validation' });
    const shortcutRead = await driveFilesReadContentHandlers.execute(state.ctx, { fileId: 'shortcut-to-report' }, null);
    expect(failure(shortcutRead)).toMatchObject({ code: 'validation', details: { reason: 'wrong_target_kind' } });

    const oversize = await driveFilesReadContentHandlers.execute(providerCtx(createFakeDriveProvider(), { maxContentBytes: 3 }).ctx, {
      fileId: 'report-md',
    }, null);
    expect(failure(oversize)).toMatchObject({ code: 'validation', details: { reason: 'content_too_large' } });

    const malformedMetadata = await driveFilesReadContentHandlers.execute(providerCtx(new MalformedMetadataDriveProvider()).ctx, {
      fileId: 'broken',
    }, null);
    expect(failure(malformedMetadata).message).toBe('Drive file metadata is invalid');

    await expect(driveFilesListHandlers.preview(state.ctx, {})).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'unavailable' } },
    });
    await expect(driveFilesGetHandlers.preview(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'resource', provider: 'drive', id: 'report-md' } },
    });
    await expect(driveFilesReadContentHandlers.preview(state.ctx, { fileId: 'report-md' })).resolves.toMatchObject({
      ok: true,
      value: { block: { kind: 'resource', provider: 'drive', id: 'report-md' } },
    });
    await expect(driveFilesGetHandlers.preview(state.ctx, {})).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(driveFilesReadContentHandlers.preview(state.ctx, {})).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(driveFilesGetHandlers.resourceSelector({ fileId: 'report-md' })).toEqual(['report-md']);
    expect(driveFilesReadContentHandlers.resourceSelector({ fileId: 'report-md' })).toEqual(['report-md']);
    expect(driveFilesGetHandlers.resourceSelector({})).toEqual([]);
    expect(driveFilesReadContentHandlers.resourceSelector({})).toEqual([]);
  });

  it('audits the raw provider page and filters off-parent items only out of the agent result', async () => {
    const offParent = new OffParentListDriveProvider();
    const state = providerCtx(offParent);

    const listed = value(await driveFilesListHandlers.execute(state.ctx, { parentId: 'reports' }, null));

    expect(listedIds(listed)).toEqual(['in-parent']);
    expect(state.audits).toMatchObject([
      {
        callKind: 'execute',
        request: { method: 'files.list', parentId: 'reports' },
        response: { files: [{ id: 'in-parent' }, { id: 'off-parent' }] },
      },
    ]);
  });

  it('fails closed when canonical root lookup for list cannot be used', async () => {
    const rootFailure = await driveFilesListHandlers.execute(providerCtx(new RootFailureDriveProvider()).ctx, {}, null);
    expect(failure(rootFailure)).toMatchObject({ code: 'validation', message: 'root failed' });

    const malformedRoot = await driveFilesListHandlers.execute(providerCtx(new MalformedRootDriveProvider()).ctx, {}, null);
    expect(failure(malformedRoot)).toMatchObject({ code: 'validation', message: 'Drive root response is invalid' });
  });

  it('uses native export defaults for supported Google file types', async () => {
    await expect(
      driveFilesReadContentHandlers.execute(
        providerCtx(new ExportableNativeDriveProvider('application/vnd.google-apps.spreadsheet')).ctx,
        { fileId: 'native' },
        null,
      ),
    ).resolves.toMatchObject({ ok: true, value: { mimeType: 'text/csv' } });
    await expect(
      driveFilesReadContentHandlers.execute(
        providerCtx(new ExportableNativeDriveProvider('application/vnd.google-apps.presentation')).ctx,
        { fileId: 'native' },
        null,
      ),
    ).resolves.toMatchObject({ ok: true, value: { mimeType: 'text/plain' } });
    await expect(
      driveFilesReadContentHandlers.execute(providerCtx(new MarkdownFallbackDriveProvider()).ctx, { fileId: 'native' }, null),
    ).resolves.toMatchObject({ ok: true, value: { content: 'plain fallback\n', mimeType: 'text/plain' } });
  });

  it('refuses unsupported native files and malformed content responses', async () => {
    await expect(
      driveFilesReadContentHandlers.execute(
        providerCtx(new ExportableNativeDriveProvider('application/vnd.google-apps.form')).ctx,
        { fileId: 'native' },
        null,
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'wrong_target_kind' } } });
    await expect(
      driveFilesReadContentHandlers.execute(
        providerCtx(new ExportableNativeDriveProvider('application/vnd.google-apps.document', { unexpected: true })).ctx,
        { fileId: 'native' },
        null,
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', message: 'Drive export response is invalid' } });
    await expect(
      driveFilesReadContentHandlers.execute(
        providerCtx(new DownloadableDriveProvider('application/octet-stream', { unexpected: true })).ctx,
        { fileId: 'binary' },
        null,
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', message: 'Drive content response is invalid' } });
  });

  it('returns base64 for non-text binary content and applies the cap to exports', async () => {
    const binary = await driveFilesReadContentHandlers.execute(
      providerCtx(
        new DownloadableDriveProvider('application/octet-stream', {
          contentBase64: Buffer.from([0, 1, 2]).toString('base64'),
          mimeType: 'application/octet-stream',
          md5Checksum: 'b95f67f61ebb03619622d798f45fc2d3',
          size: 3,
        }),
      ).ctx,
      { fileId: 'binary' },
      null,
    );
    expect(binary).toMatchObject({
      ok: true,
      value: { contentBase64: 'AAEC', encoding: 'base64', mimeType: 'application/octet-stream', size: 3 },
    });
    await expect(
      driveFilesReadContentHandlers.execute(
        providerCtx(new ExportableNativeDriveProvider('application/vnd.google-apps.document'), { maxContentBytes: 3 }).ctx,
        { fileId: 'native' },
        null,
      ),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'content_too_large' } } });
  });

  it('propagates export and download provider failures after metadata lookup', async () => {
    await expect(
      driveFilesReadContentHandlers.execute(providerCtx(new FailingExportDriveProvider()).ctx, { fileId: 'native' }, null),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', message: 'export failed' } });
    await expect(
      driveFilesReadContentHandlers.execute(providerCtx(new FailingDownloadDriveProvider()).ctx, { fileId: 'binary' }, null),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', message: 'download failed' } });
  });

  it('maps thrown provider failures through the audited Drive call wrapper', async () => {
    const state = providerCtx(new ThrowingDriveProvider());

    const failed = await driveFilesGetHandlers.execute(state.ctx, { fileId: 'report-md' }, null);

    expect(failure(failed).code).toBe('provider_error');
    expect(state.audits).toMatchObject([{ response: { error: { code: 'provider_error' } } }]);
  });

  it('propagates Drive client, quota, provider-result and audit failures without leaking tokens', async () => {
    const missingClient = providerCtx({});
    const missingClientFailure = await driveFilesGetHandlers.execute(missingClient.ctx, { fileId: 'report-md' }, null);
    expect(failure(missingClientFailure).message).toBe('Drive client is not connected');
    expect(missingClient.quotas).toHaveLength(0);
    expect(missingClient.audits).toHaveLength(0);

    const quotaFailure = providerCtx(createFakeDriveProvider(), { quotaFailure: true });
    const quotaResult = await driveFilesGetHandlers.execute(quotaFailure.ctx, { fileId: 'report-md' }, null);
    expect(failure(quotaResult).message).toBe('quota failed');
    expect(quotaFailure.audits).toHaveLength(0);

    const missingFile = providerCtx();
    const providerResult = await driveFilesGetHandlers.execute(missingFile.ctx, { fileId: 'missing-file' }, null);
    expect(failure(providerResult).code).toBe('not_found');
    expect(missingFile.audits).toMatchObject([{ response: { error: { code: 'not_found' } } }]);

    const auditFailure = providerCtx(createFakeDriveProvider(), { auditFailure: true });
    const auditResult = await driveFilesGetHandlers.execute(auditFailure.ctx, { fileId: 'report-md' }, null);
    expect(failure(auditResult).message).toBe('audit failed');
    expect(auditFailure.audits).toHaveLength(1);
  });
});
