import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';

import { OAuth2Client } from 'google-auth-library';
import { drive } from 'googleapis/build/src/apis/drive/index.js';
import type { drive_v3 } from 'googleapis/build/src/apis/drive/v3.js';
import { z } from 'zod';

import { err, ok, providerError, validation, type AppError, type Result } from '#core/domain/index.js';

import {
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
} from './drive-api.js';
import { asUncertainOutcome, isRetryableFailure, isUncertainFailure, mapGoogleFailure } from './errors.js';
import type { GmailRetryPolicy } from './gmail-api.js';

const DEFAULT_TIMEOUT_MS = 30_000;
const FILE_FIELDS = 'id,name,mimeType,parents,trashed,explicitlyTrashed,shared,modifiedTime,driveId,shortcutDetails,md5Checksum,size,headRevisionId,version';
const REVISION_FIELDS = 'id,mimeType,md5Checksum,size,keepForever,modifiedTime';

export interface DriveClientConfig {
  accessToken: string;
  retry: GmailRetryPolicy;
  rootUrl?: string;
  timeoutMs?: number;
}

interface CallOptions {
  rootUrl?: string;
  timeout: number;
  retry: boolean;
  responseType?: 'arraybuffer' | 'text';
  maxContentLength?: number;
  maxBodyLength?: number;
}

type ApiResponse = { data: unknown };

type Parsed<Output> = { success: true; data: Output } | { success: false; error: { issues: unknown } };

const parsedOr = <Output>(parsed: Parsed<Output>, message: string): Result<Output, AppError> =>
  parsed.success ? ok(parsed.data) : err(validation(message, parsed.error.issues));

const unexpectedShape = (what: string): AppError =>
  providerError(`Drive returned an unexpected ${what}`, { status: null });

const stringArray = z.string().array().nullish();
const optionalNumber = z.union([z.number(), z.string()]).nullish();

const apiFileSchema = z.object({
  id: z.string(),
  name: z.string().nullish(),
  mimeType: z.string().nullish(),
  parents: stringArray,
  trashed: z.boolean().nullish(),
  explicitlyTrashed: z.boolean().nullish(),
  shared: z.boolean().nullish(),
  modifiedTime: z.string().nullish(),
  driveId: z.string().nullish(),
  shortcutDetails: z
    .object({
      targetId: z.string().nullish(),
      targetMimeType: z.string().nullish(),
    })
    .nullish(),
  md5Checksum: z.string().nullish(),
  size: optionalNumber,
  headRevisionId: z.string().nullish(),
  version: optionalNumber,
});

const apiFileListSchema = z.object({
  files: apiFileSchema.array().nullish(),
  nextPageToken: z.string().nullish(),
});

const apiRevisionSchema = z.object({
  id: z.string(),
  mimeType: z.string().nullish(),
  md5Checksum: z.string().nullish(),
  size: optionalNumber,
  keepForever: z.boolean().nullish(),
  modifiedTime: z.string().nullish(),
});

const getFileRequestSchema = z.strictObject({ fileId: z.string().min(1) });
const listFilesRequestSchema = z.strictObject({
  parentId: z.string().min(1),
  nameContains: z.string().min(1).optional(),
  mimeType: z.string().min(1).optional(),
  modifiedAfter: z.string().min(1).optional(),
  pageSize: z.number().int().min(1).max(100).optional(),
  pageToken: z.string().min(1).optional(),
  includeTrashed: z.boolean().optional(),
});
const downloadRequestSchema = z.strictObject({ fileId: z.string().min(1), maxBytes: z.number().int().positive().optional() });
const exportRequestSchema = z.strictObject({
  fileId: z.string().min(1),
  exportMimeType: z.string().min(1),
  maxBytes: z.number().int().positive().optional(),
});
const createFileRequestSchema = z.strictObject({
  name: z.string().min(1),
  parents: z.string().min(1).array(),
  mimeType: z.string().min(1),
  sourceMimeType: z.string().min(1).optional(),
  contentBase64: z.base64().optional(),
});
const copyFileRequestSchema = z.strictObject({
  fileId: z.string().min(1),
  parents: z.string().min(1).array(),
  name: z.string().min(1).optional(),
});
const updateMetadataRequestSchema = z.strictObject({
  fileId: z.string().min(1),
  name: z.string().min(1).optional(),
  addParents: z.string().min(1).array().optional(),
  removeParents: z.string().min(1).array().optional(),
  trashed: z.boolean().optional(),
});
const uploadContentRequestSchema = z.strictObject({
  fileId: z.string().min(1),
  mimeType: z.string().min(1),
  contentBase64: z.base64(),
});
const replaceDocContentRequestSchema = z.strictObject({
  fileId: z.string().min(1),
  sourceMimeType: z.enum(['text/markdown', 'text/html', 'text/plain']),
  content: z.string(),
});
const revisionRequestSchema = z.strictObject({ fileId: z.string().min(1), revisionId: z.string().min(1) });
const revisionDownloadRequestSchema = revisionRequestSchema.extend({ maxBytes: z.number().int().positive().optional() });

const numberFrom = (value: string | number | null | undefined): number | undefined => {
  if (value === null || value === undefined) return undefined;
  const number = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(number) ? number : undefined;
};

const metadataOf = (data: unknown): Result<DriveFileMetadata, AppError> => {
  const parsed = apiFileSchema.safeParse(data);
  if (!parsed.success) return err(unexpectedShape('file'));
  const size = numberFrom(parsed.data.size);
  const version = numberFrom(parsed.data.version);
  const targetId = parsed.data.shortcutDetails?.targetId;
  const targetMimeType = parsed.data.shortcutDetails?.targetMimeType;
  const shortcutDetails =
    targetId === undefined || targetId === null || targetMimeType === undefined || targetMimeType === null
      ? undefined
      : {
          targetId,
          targetMimeType,
        };
  return ok({
    id: parsed.data.id,
    name: parsed.data.name ?? '',
    mimeType: parsed.data.mimeType ?? '',
    parents: [...(parsed.data.parents ?? [])],
    trashed: parsed.data.trashed ?? false,
    explicitlyTrashed: parsed.data.explicitlyTrashed ?? false,
    shared: parsed.data.shared ?? false,
    modifiedTime: parsed.data.modifiedTime ?? '',
    ...(parsed.data.driveId === null || parsed.data.driveId === undefined ? {} : { driveId: parsed.data.driveId }),
    ...(shortcutDetails === undefined ? {} : { shortcutDetails }),
    ...(parsed.data.md5Checksum === null || parsed.data.md5Checksum === undefined
      ? {}
      : { md5Checksum: parsed.data.md5Checksum }),
    ...(size === undefined ? {} : { size }),
    ...(parsed.data.headRevisionId === null || parsed.data.headRevisionId === undefined
      ? {}
      : { headRevisionId: parsed.data.headRevisionId }),
    ...(version === undefined ? {} : { version }),
  });
};

const revisionOf = (data: unknown): Result<DriveRevision, AppError> => {
  const parsed = apiRevisionSchema.safeParse(data);
  if (!parsed.success) return err(unexpectedShape('revision'));
  return ok({
    id: parsed.data.id,
    mimeType: parsed.data.mimeType ?? '',
    md5Checksum: parsed.data.md5Checksum ?? '',
    size: numberFrom(parsed.data.size) ?? 0,
    keepForever: parsed.data.keepForever ?? false,
    modifiedTime: parsed.data.modifiedTime ?? '',
  });
};

export const driveQueryLiteral = (value: string): string => value.replaceAll('\\', '\\\\').replaceAll("'", "\\'");

const listQuery = (input: z.output<typeof listFilesRequestSchema>): string => {
  const clauses = [`'${driveQueryLiteral(input.parentId)}' in parents`];
  if (input.includeTrashed !== true) clauses.push('trashed = false');
  if (input.nameContains !== undefined) clauses.push(`name contains '${driveQueryLiteral(input.nameContains)}'`);
  if (input.mimeType !== undefined) clauses.push(`mimeType = '${driveQueryLiteral(input.mimeType)}'`);
  if (input.modifiedAfter !== undefined) clauses.push(`modifiedTime > '${driveQueryLiteral(input.modifiedAfter)}'`);
  return clauses.join(' and ');
};

const md5Hex = (content: Buffer): string => createHash('md5').update(content).digest('hex');

const bufferOf = (data: unknown): Result<Buffer, AppError> => {
  if (Buffer.isBuffer(data)) return ok(data);
  if (typeof data === 'string') return ok(Buffer.from(data, 'utf8'));
  if (data instanceof ArrayBuffer) return ok(Buffer.from(data));
  if (data instanceof Uint8Array) return ok(Buffer.from(data));
  return err(unexpectedShape('media response'));
};

const contentOf = (data: unknown, mimeType: string): Result<DriveContent, AppError> => {
  const content = bufferOf(data);
  if (!content.ok) return content;
  return ok({
    contentBase64: content.value.toString('base64'),
    mimeType,
    md5Checksum: md5Hex(content.value),
    size: content.value.byteLength,
  });
};

class DriveClient extends DriveApiPort {
  private readonly api: drive_v3.Drive;
  private readonly options: CallOptions;
  private readonly retry: GmailRetryPolicy;

  constructor(api: drive_v3.Drive, config: DriveClientConfig) {
    super();
    this.api = api;
    this.retry = config.retry;
    this.options = {
      ...(config.rootUrl === undefined ? {} : { rootUrl: config.rootUrl }),
      timeout: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      retry: false,
    };
  }

  private async send<Output>(
    run: (api: drive_v3.Drive, options: CallOptions) => Promise<ApiResponse>,
    shape: (data: unknown) => Result<Output, AppError>,
    method: string,
    idempotent: boolean,
  ): Promise<Result<Output, AppError>> {
    const maxAttempts = idempotent ? Math.max(this.retry.attempts, 1) : 1;
    for (let round = 1; ; round += 1) {
      const outcome = await this.attempt(run, shape, method, idempotent);
      if (outcome.ok || round >= maxAttempts || !isRetryableFailure(outcome.error)) return outcome;
      await this.retry.waitBeforeRetry(round);
    }
  }

  private async attempt<Output>(
    run: (api: drive_v3.Drive, options: CallOptions) => Promise<ApiResponse>,
    shape: (data: unknown) => Result<Output, AppError>,
    method: string,
    idempotent: boolean,
  ): Promise<Result<Output, AppError>> {
    try {
      const response = await run(this.api, this.options);
      const shaped = shape(response.data);
      if (shaped.ok || idempotent || !isUncertainFailure(shaped.error)) return shaped;
      return err(asUncertainOutcome(shaped.error, method));
    } catch (cause) {
      const mapped = mapGoogleFailure(cause);
      return idempotent || !isUncertainFailure(mapped) ? err(mapped) : err(asUncertainOutcome(mapped, method));
    }
  }

  getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = parsedOr(getFileRequestSchema.safeParse(input), 'Invalid Drive file id');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) => api.files.get({ fileId: parsed.value.fileId, fields: FILE_FIELDS }, options),
      metadataOf,
      'files.get',
      true,
    );
  }

  listFiles(input: DriveListFilesRequest): Promise<Result<DriveFileList, AppError>> {
    const parsed = parsedOr(listFilesRequestSchema.safeParse(input), 'Invalid Drive file list input');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.files.list(
          {
            q: listQuery(parsed.value),
            fields: `nextPageToken,incompleteSearch,files(${FILE_FIELDS})`,
            ...(parsed.value.pageSize === undefined ? {} : { pageSize: parsed.value.pageSize }),
            ...(parsed.value.pageToken === undefined ? {} : { pageToken: parsed.value.pageToken }),
          },
          options,
        ),
      (data) => {
        const parsedList = apiFileListSchema.safeParse(data);
        if (!parsedList.success) return err(unexpectedShape('file list'));
        const files: DriveFileMetadata[] = [];
        for (const file of parsedList.data.files ?? []) {
          const metadata = metadataOf(file);
          if (!metadata.ok) return metadata;
          files.push(metadata.value);
        }
        return ok({
          files,
          ...(parsedList.data.nextPageToken === null || parsedList.data.nextPageToken === undefined
            ? {}
            : { nextPageToken: parsedList.data.nextPageToken }),
        });
      },
      'files.list',
      true,
    );
  }

  download(input: DriveDownloadRequest): Promise<Result<DriveContent, AppError>> {
    const parsed = parsedOr(downloadRequestSchema.safeParse(input), 'Invalid Drive file id');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.files.get(
          { fileId: parsed.value.fileId, alt: 'media' },
          {
            ...options,
            responseType: 'arraybuffer',
            ...(parsed.value.maxBytes === undefined
              ? {}
              : { maxContentLength: parsed.value.maxBytes + 1, maxBodyLength: parsed.value.maxBytes + 1 }),
          },
        ),
      (data) => contentOf(data, 'application/octet-stream'),
      'files.get',
      true,
    );
  }

  exportFile(input: DriveExportRequest): Promise<Result<DriveExport, AppError>> {
    const parsed = parsedOr(exportRequestSchema.safeParse(input), 'Invalid Drive export input');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.files.export(
          { fileId: parsed.value.fileId, mimeType: parsed.value.exportMimeType },
          {
            ...options,
            responseType: 'text',
            ...(parsed.value.maxBytes === undefined
              ? {}
              : { maxContentLength: parsed.value.maxBytes + 1, maxBodyLength: parsed.value.maxBytes + 1 }),
          },
        ),
      (data) => (typeof data === 'string' ? ok({ content: data, mimeType: parsed.value.exportMimeType }) : err(unexpectedShape('export'))),
      'files.export',
      true,
    );
  }

  createFile(input: DriveCreateFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = parsedOr(createFileRequestSchema.safeParse(input), 'Invalid Drive file creation input');
    if (!parsed.ok) return Promise.resolve(parsed);
    const requestBody = {
      name: parsed.value.name,
      parents: [...parsed.value.parents],
      mimeType: parsed.value.mimeType,
    };
    return this.send(
      (api, options) =>
        api.files.create(
          {
            fields: FILE_FIELDS,
            requestBody,
            ...(parsed.value.contentBase64 === undefined
              ? {}
              : { media: { mimeType: parsed.value.sourceMimeType ?? parsed.value.mimeType, body: Readable.from(Buffer.from(parsed.value.contentBase64, 'base64')) } }),
          },
          options,
        ),
      metadataOf,
      'files.create',
      false,
    );
  }

  copyFile(input: DriveCopyFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = parsedOr(copyFileRequestSchema.safeParse(input), 'Invalid Drive file copy input');
    if (!parsed.ok) return Promise.resolve(parsed);
    const requestBody = {
      parents: [...parsed.value.parents],
      ...(parsed.value.name === undefined ? {} : { name: parsed.value.name }),
    };
    return this.send(
      (api, options) =>
        api.files.copy(
          {
            fileId: parsed.value.fileId,
            fields: FILE_FIELDS,
            requestBody,
          },
          options,
        ),
      metadataOf,
      'files.copy',
      false,
    );
  }

  updateMetadata(input: DriveUpdateMetadataRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = parsedOr(updateMetadataRequestSchema.safeParse(input), 'Invalid Drive metadata update input');
    if (!parsed.ok) return Promise.resolve(parsed);
    const requestBody = {
      ...(parsed.value.name === undefined ? {} : { name: parsed.value.name }),
      ...(parsed.value.trashed === undefined ? {} : { trashed: parsed.value.trashed }),
    };
    return this.send(
      (api, options) =>
        api.files.update(
          {
            fileId: parsed.value.fileId,
            fields: FILE_FIELDS,
            ...(parsed.value.addParents === undefined ? {} : { addParents: parsed.value.addParents.join(',') }),
            ...(parsed.value.removeParents === undefined ? {} : { removeParents: parsed.value.removeParents.join(',') }),
            requestBody,
          },
          options,
        ),
      metadataOf,
      'files.update',
      true,
    );
  }

  uploadContent(input: DriveUploadContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = parsedOr(uploadContentRequestSchema.safeParse(input), 'Invalid Drive content upload input');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.files.update(
          {
            fileId: parsed.value.fileId,
            fields: FILE_FIELDS,
            media: { mimeType: parsed.value.mimeType, body: Buffer.from(parsed.value.contentBase64, 'base64') },
          },
          options,
        ),
      metadataOf,
      'files.update',
      false,
    );
  }

  replaceDocContent(input: DriveReplaceDocContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = parsedOr(replaceDocContentRequestSchema.safeParse(input), 'Invalid Drive Doc replacement input');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.files.update(
          {
            fileId: parsed.value.fileId,
            fields: FILE_FIELDS,
            media: { mimeType: parsed.value.sourceMimeType, body: parsed.value.content },
          },
          options,
        ),
      metadataOf,
      'files.update',
      false,
    );
  }

  getRevision(input: DriveGetRevisionRequest): Promise<Result<DriveRevision, AppError>> {
    const parsed = parsedOr(revisionRequestSchema.safeParse(input), 'Invalid Drive revision input');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.revisions.get(
          { fileId: parsed.value.fileId, revisionId: parsed.value.revisionId, fields: REVISION_FIELDS },
          options,
        ),
      revisionOf,
      'revisions.get',
      true,
    );
  }

  downloadRevision(input: DriveDownloadRevisionRequest): Promise<Result<DriveContent, AppError>> {
    const parsed = parsedOr(revisionDownloadRequestSchema.safeParse(input), 'Invalid Drive revision input');
    if (!parsed.ok) return Promise.resolve(parsed);
    return this.send(
      (api, options) =>
        api.revisions.get(
          { fileId: parsed.value.fileId, revisionId: parsed.value.revisionId, alt: 'media' },
          {
            ...options,
            responseType: 'arraybuffer',
            ...(parsed.value.maxBytes === undefined
              ? {}
              : { maxContentLength: parsed.value.maxBytes + 1, maxBodyLength: parsed.value.maxBytes + 1 }),
          },
        ),
      (data) => contentOf(data, 'application/octet-stream'),
      'revisions.get',
      true,
    );
  }

  pinRevision(input: DrivePinRevisionRequest): Promise<Result<DriveRevision, AppError>> {
    const parsed = parsedOr(revisionRequestSchema.safeParse(input), 'Invalid Drive revision input');
    if (!parsed.ok) return Promise.resolve(parsed);
    const requestBody = { keepForever: true };
    return this.send(
      (api, options) =>
        api.revisions.update(
          {
            fileId: parsed.value.fileId,
            revisionId: parsed.value.revisionId,
            fields: REVISION_FIELDS,
            requestBody,
          },
          options,
        ),
      revisionOf,
      'revisions.update',
      true,
    );
  }
}

export const createDriveClient = (config: DriveClientConfig): DriveApiPort => {
  const auth = new OAuth2Client();
  auth.setCredentials({ access_token: config.accessToken });
  return new DriveClient(drive({ version: 'v3', auth }), config);
};
