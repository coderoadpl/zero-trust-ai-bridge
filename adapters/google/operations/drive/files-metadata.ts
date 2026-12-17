import { createHash } from 'node:crypto';

import { z } from 'zod';

import { DEFAULT_DRIVE_MAX_CONTENT_BYTES, DEFAULT_DRIVE_PREVIEW_MAX_CHARS } from '#core/contract/index.js';
import {
  err,
  ok,
  providerError,
  undoFailed,
  validation,
  type AppError,
  type JsonObject,
  type JsonValue,
  type OperationPreview,
  type PreviewBlock,
  type Result,
} from '#core/domain/index.js';
import {
  driveFilesCopyMeta,
  driveFilesCreateMeta,
  driveFilesMoveMeta,
  driveFilesRenameMeta,
  driveFilesReplaceDocContentMeta,
  driveFilesTrashMeta,
  driveFilesUntrashMeta,
  driveFilesUpdateContentMeta,
} from '#core/domain/operations/drive/index.js';
import type { OperationHandlers, ProviderCtx } from '#core/server/index.js';

import { DRIVE_DOC_MIME_TYPE, DRIVE_FOLDER_MIME_TYPE } from '../../drive-api.js';
import { canonicalFolderId, childrenOf, driveJsonCall, parsedOrValidation, previewOf } from './common.js';

const driveLeafSchema = z.object({
  id: z.string(),
  parents: z.string().array(),
  driveId: z.string().optional(),
  mimeType: z.string(),
  trashed: z.boolean(),
  shared: z.boolean(),
});

const driveFileMetadataSchema = driveLeafSchema.extend({
  name: z.string(),
  explicitlyTrashed: z.boolean(),
  modifiedTime: z.string().optional(),
  md5Checksum: z.string().optional(),
  size: z.number().int().nonnegative().optional(),
  headRevisionId: z.string().optional(),
  version: z.number().optional(),
});

const driveFileListSchema = z.strictObject({
  files: driveFileMetadataSchema.array(),
  nextPageToken: z.string().optional(),
});

const copySourceSchema = z.strictObject({
  id: z.string(),
  name: z.string(),
  mimeType: z.string(),
  md5Checksum: z.string().optional(),
  version: z.number().optional(),
  modifiedTime: z.string().optional(),
});

const createOrCopyPreStateSchema = z.strictObject({
  parentId: z.string(),
  sameNameIds: z.string().array(),
  leaf: driveLeafSchema.optional(),
  source: copySourceSchema.optional(),
});

const createOrCopyResultSchema = driveFileMetadataSchema.extend({
  id: z.string(),
});

const driveMetadataPreStateSchema = z.strictObject({
  name: z.string(),
  parents: z.string().array(),
  trashed: z.boolean(),
  explicitlyTrashed: z.boolean(),
  leaf: driveLeafSchema,
});

const driveContentPreStateSchema = z.strictObject({
  headRevisionId: z.string(),
  md5Checksum: z.string(),
  size: z.number().int().nonnegative(),
  mimeType: z.string(),
  parents: z.string().array(),
  trashed: z.boolean(),
  leaf: driveLeafSchema,
});

const driveDocPreStateSchema = z.strictObject({
  version: z.number(),
  modifiedTime: z.string(),
  parents: z.string().array(),
  trashed: z.boolean(),
  mimeType: z.string(),
  leaf: driveLeafSchema,
});

const driveContentResultSchema = z.strictObject({
  pinnedRevisionId: z.string(),
  headRevisionId: z.string(),
  md5Checksum: z.string(),
});

const driveContentSchema = z.strictObject({
  contentBase64: z.base64(),
  mimeType: z.string(),
  md5Checksum: z.string(),
  size: z.number().int().nonnegative(),
});

const driveRevisionSchema = z.strictObject({
  id: z.string(),
  mimeType: z.string(),
  md5Checksum: z.string(),
  size: z.number().int().nonnegative(),
  keepForever: z.boolean(),
  modifiedTime: z.string(),
});

type DriveFileMetadata = z.output<typeof driveFileMetadataSchema>;
type DriveMetadataPreState = z.output<typeof driveMetadataPreStateSchema>;
type DriveContentPreState = z.output<typeof driveContentPreStateSchema>;
type DriveDocPreState = z.output<typeof driveDocPreStateSchema>;
type DriveContentResult = z.output<typeof driveContentResultSchema>;
type CreateOrCopyPreState = z.output<typeof createOrCopyPreStateSchema>;
type CreateOrCopyResult = z.output<typeof createOrCopyResultSchema>;
type ResourcePreviewBlock = Extract<PreviewBlock, { kind: 'resource' }>;
type DriveRuntimeLimits = {
  maxContentBytes?: number | undefined;
  maxPreviewChars?: number | undefined;
};
export interface DriveOperationLimits {
  maxContentBytes: number;
  maxPreviewChars: number;
}

const invalidProviderShape = (message: string): AppError => validation(message, { reason: 'provider_shape' });

const parsedRename = (input: JsonObject) =>
  parsedOrValidation(driveFilesRenameMeta.input.safeParse(input), 'Invalid drive.files.rename input');

const parsedCreate = (input: JsonObject) =>
  parsedOrValidation(driveFilesCreateMeta.input.safeParse(input), 'Invalid drive.files.create input');

const parsedCopy = (input: JsonObject) =>
  parsedOrValidation(driveFilesCopyMeta.input.safeParse(input), 'Invalid drive.files.copy input');

const parsedUpdateContent = (input: JsonObject) =>
  parsedOrValidation(driveFilesUpdateContentMeta.input.safeParse(input), 'Invalid drive.files.updateContent input');

const parsedReplaceDocContent = (input: JsonObject) =>
  parsedOrValidation(driveFilesReplaceDocContentMeta.input.safeParse(input), 'Invalid drive.files.replaceDocContent input');

const parsedMove = (input: JsonObject) =>
  parsedOrValidation(driveFilesMoveMeta.input.safeParse(input), 'Invalid drive.files.move input');

const parsedTrash = (input: JsonObject) =>
  parsedOrValidation(driveFilesTrashMeta.input.safeParse(input), 'Invalid drive.files.trash input');

const parsedUntrash = (input: JsonObject) =>
  parsedOrValidation(driveFilesUntrashMeta.input.safeParse(input), 'Invalid drive.files.untrash input');

const fileMetadata = async (
  ctx: ProviderCtx,
  callKind: 'capture' | 'preview' | 'undo',
  fileId: string,
): Promise<Result<DriveFileMetadata, AppError>> => {
  const file = await driveJsonCall(
    ctx,
    { callKind, method: 'files.get' },
    { fileId },
    (api) => api.getFile({ fileId }),
  );
  if (!file.ok) return file;
  const parsed = driveFileMetadataSchema.safeParse(file.value);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Drive file metadata is invalid'));
};

const leafOf = (file: DriveFileMetadata): JsonObject => ({
  id: file.id,
  parents: [...file.parents],
  ...(file.driveId === undefined ? {} : { driveId: file.driveId }),
  mimeType: file.mimeType,
  trashed: file.trashed,
  shared: file.shared,
});

const captureMetadataState = async (
  ctx: ProviderCtx,
  fileId: string,
  options: { refuseImplicitTrash: boolean },
): Promise<Result<JsonValue, AppError>> => {
  const file = await fileMetadata(ctx, 'capture', fileId);
  if (!file.ok) return file;
  if (options.refuseImplicitTrash && file.value.trashed && !file.value.explicitlyTrashed) {
    return err(validation('Drive item is only implicitly trashed; untrash the trashed ancestor', { reason: 'wrong_target_kind' }));
  }
  return ok({
    name: file.value.name,
    parents: [...file.value.parents],
    trashed: file.value.trashed,
    explicitlyTrashed: file.value.explicitlyTrashed,
    leaf: leafOf(file.value),
  });
};

const parsedPreState = (pre: JsonValue): Result<DriveMetadataPreState, AppError> => {
  const parsed = driveMetadataPreStateSchema.safeParse(pre);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Stored Drive pre-state is invalid'));
};

const parsedContentPreState = (pre: JsonValue): Result<DriveContentPreState, AppError> => {
  const parsed = driveContentPreStateSchema.safeParse(pre);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Stored Drive content pre-state is invalid'));
};

const parsedDocPreState = (pre: JsonValue): Result<DriveDocPreState, AppError> => {
  const parsed = driveDocPreStateSchema.safeParse(pre);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Stored Drive Doc pre-state is invalid'));
};

const parsedContentResult = (result: JsonValue): Result<DriveContentResult, AppError> => {
  const parsed = driveContentResultSchema.safeParse(result);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Stored Drive content result is invalid'));
};

const parentDelta = (currentParents: readonly string[], targetParents: readonly string[]) => {
  const current = new Set(currentParents);
  const target = new Set(targetParents);
  return {
    addParents: targetParents.filter((parent) => !current.has(parent)),
    removeParents: currentParents.filter((parent) => !target.has(parent)),
  };
};

const restoreParents = async (
  ctx: ProviderCtx,
  fileId: string,
  targetParents: readonly string[],
): Promise<Result<JsonValue, AppError>> => {
  const current = await fileMetadata(ctx, 'undo', fileId);
  if (!current.ok) return current;
  const delta = parentDelta(current.value.parents, targetParents);
  if (delta.addParents.length === 0 && delta.removeParents.length === 0) {
    return ok({
      id: current.value.id,
      name: current.value.name,
      mimeType: current.value.mimeType,
      parents: [...current.value.parents],
      trashed: current.value.trashed,
      explicitlyTrashed: current.value.explicitlyTrashed,
      shared: current.value.shared,
      ...(current.value.driveId === undefined ? {} : { driveId: current.value.driveId }),
    });
  }
  return driveJsonCall(
    ctx,
    { callKind: 'undo', method: 'files.updateMetadata' },
    { fileId, addParents: delta.addParents, removeParents: delta.removeParents },
    (api) => api.updateMetadata({ fileId, addParents: delta.addParents, removeParents: delta.removeParents }),
  );
};

const restoreMetadata = async (
  ctx: ProviderCtx,
  pre: DriveMetadataPreState,
): Promise<Result<JsonValue, AppError>> => {
  const current = await fileMetadata(ctx, 'undo', pre.leaf.id);
  if (!current.ok) return current;
  const trashedPatch = current.value.trashed === pre.trashed || (pre.trashed && !pre.explicitlyTrashed)
    ? {}
    : { trashed: pre.trashed };
  const renamed = await driveJsonCall(
    ctx,
    { callKind: 'undo', method: 'files.updateMetadata' },
    { fileId: pre.leaf.id, name: pre.name, ...trashedPatch },
    (api) => api.updateMetadata({ fileId: pre.leaf.id, name: pre.name, ...trashedPatch }),
  );
  if (!renamed.ok) return renamed;
  return restoreParents(ctx, pre.leaf.id, pre.parents);
};

const resourceBlock = (ctx: ProviderCtx, file: DriveFileMetadata, role?: string): ResourcePreviewBlock => ({
  kind: 'resource',
  ...(role === undefined ? {} : { role }),
  provider: 'drive',
  id: file.id,
  title: file.name,
  titleOrigin: 'provider',
  subtitle: ctx.connection.label,
  meta: {
    mimeType: file.mimeType,
    parents: file.parents.length === 0 ? '(root)' : file.parents.join('/'),
    trashed: file.trashed ? 'yes' : 'no',
    shared: file.shared ? 'yes' : 'no',
  },
  metaOrigin: 'provider',
});

const directChildCount = async (ctx: ProviderCtx, folder: DriveFileMetadata): Promise<Result<number, AppError>> => {
  if (folder.mimeType !== DRIVE_FOLDER_MIME_TYPE) return ok(0);
  let pageToken: string | undefined;
  let count = 0;
  for (let page = 0; page < 10; page += 1) {
    const listed = await driveJsonCall(
      ctx,
      { callKind: 'preview', method: 'files.list' },
      { parentId: folder.id, includeTrashed: true, pageSize: 100, ...(pageToken === undefined ? {} : { pageToken }) },
      (api) => api.listFiles({ parentId: folder.id, includeTrashed: true, pageSize: 100, ...(pageToken === undefined ? {} : { pageToken }) }),
    );
    if (!listed.ok) return listed;
    const parsed = driveFileListSchema.safeParse(listed.value);
    if (!parsed.success) return err(invalidProviderShape('Drive child listing is invalid'));
    count += childrenOf(parsed.data.files, folder.id).length;
    pageToken = parsed.data.nextPageToken;
    if (pageToken === undefined) return ok(count);
  }
  return ok(count);
};

const metadataPreview = (block: PreviewBlock, untrusted: OperationPreview['untrusted'] = []) => previewOf(block, untrusted);

const maxContentBytes = (ctx: ProviderCtx & DriveRuntimeLimits): number => ctx.maxContentBytes ?? DEFAULT_DRIVE_MAX_CONTENT_BYTES;

const maxPreviewChars = (ctx: ProviderCtx & DriveRuntimeLimits): number => ctx.maxPreviewChars ?? DEFAULT_DRIVE_PREVIEW_MAX_CHARS;

const contentTooLarge = (maxBytes: number) =>
  validation(`Drive content exceeds ${String(maxBytes)} bytes`, { reason: 'content_too_large', maxBytes });

const sha256Hex = (content: Buffer | string): string => createHash('sha256').update(content).digest('hex');

const md5Hex = (contentBase64: string): string => createHash('md5').update(Buffer.from(contentBase64, 'base64')).digest('hex');

const encodedContent = (input: {
  content?: string | undefined;
  contentBase64?: string | undefined;
}): { contentBase64: string | undefined; bytes: number; preview: string | null; capPreview: boolean } => {
  if (input.content !== undefined) {
    const bytes = Buffer.byteLength(input.content, 'utf8');
    return { contentBase64: Buffer.from(input.content, 'utf8').toString('base64'), bytes, preview: input.content, capPreview: true };
  }
  if (input.contentBase64 !== undefined) {
    const buffer = Buffer.from(input.contentBase64, 'base64');
    return {
      contentBase64: input.contentBase64,
      bytes: buffer.byteLength,
      preview: `binary content: ${String(buffer.byteLength)} bytes, sha256 ${sha256Hex(buffer)}`,
      capPreview: false,
    };
  }
  return { contentBase64: undefined, bytes: 0, preview: null, capPreview: false };
};

const cappedText = (value: string, maxChars: number): string => {
  if (value.length <= maxChars) return value;
  return `${value.slice(0, maxChars)}\n[truncated: showing ${String(maxChars)} of ${String(value.length)} characters, sha256 ${sha256Hex(value)}]`;
};

const textMimeType = (mimeType: string): boolean =>
  mimeType.startsWith('text/') ||
  mimeType === 'application/json' ||
  mimeType === 'application/xml' ||
  mimeType.endsWith('+json') ||
  mimeType.endsWith('+xml');

const textFromBase64 = (contentBase64: string): string => Buffer.from(contentBase64, 'base64').toString('utf8');

const previewContent = (mimeType: string, contentBase64: string, maxCharsValue: number): string =>
  textMimeType(mimeType)
    ? cappedText(textFromBase64(contentBase64), maxCharsValue)
    : `binary content: ${String(Buffer.from(contentBase64, 'base64').byteLength)} bytes, sha256 ${sha256Hex(Buffer.from(contentBase64, 'base64'))}`;

const proposedContent = (
  input: { content?: string | undefined; contentBase64?: string | undefined },
): { contentBase64: string; bytes: number } => {
  if (input.content !== undefined) {
    const buffer = Buffer.from(input.content, 'utf8');
    return { contentBase64: buffer.toString('base64'), bytes: buffer.byteLength };
  }
  if (input.contentBase64 !== undefined) {
    const buffer = Buffer.from(input.contentBase64, 'base64');
    return { contentBase64: input.contentBase64, bytes: buffer.byteLength };
  }
  throw new Error('drive.files.updateContent content source was not validated');
};

const lineDelta = (before: string, after: string): { added: number; removed: number } => {
  const beforeLines = before.split(/\r?\n/u);
  const afterLines = after.split(/\r?\n/u);
  const lengths = Array.from({ length: beforeLines.length + 1 }, () => Array.from({ length: afterLines.length + 1 }, () => 0));
  for (const beforeIndex of beforeLines.keys()) {
    for (const afterIndex of afterLines.keys()) {
      const same = beforeLines[beforeIndex] === afterLines[afterIndex];
      const diagonal = lengths[beforeIndex]?.[afterIndex] ?? 0;
      const previousBefore = lengths[beforeIndex]?.[afterIndex + 1] ?? 0;
      const previousAfter = lengths[beforeIndex + 1]?.[afterIndex] ?? 0;
      const row = lengths[beforeIndex + 1];
      if (row !== undefined) row[afterIndex + 1] = same ? diagonal + 1 : Math.max(previousBefore, previousAfter);
    }
  }
  const common = lengths[beforeLines.length]?.[afterLines.length] ?? 0;
  return { added: afterLines.length - common, removed: beforeLines.length - common };
};

const lineCounts = (
  mimeType: string,
  beforeBase64: string,
  afterBase64: string,
): { added: number; removed: number } => textMimeType(mimeType) ? lineDelta(textFromBase64(beforeBase64), textFromBase64(afterBase64)) : { added: 0, removed: 0 };

const nativeDriveMimeType = (mimeType: string): boolean => mimeType.startsWith('application/vnd.google-apps.');

const wrongContentTarget = () =>
  validation('Drive native files cannot receive binary content; use drive.files.replaceDocContent', {
    reason: 'wrong_target_kind',
    remedy: 'use drive.files.replaceDocContent',
  });

const wrongDocTarget = () =>
  validation('Drive Doc replacement requires a Google Doc target', { reason: 'wrong_target_kind' });

const createMimeType = (input: z.output<typeof driveFilesCreateMeta.input>): Result<string, AppError> => {
  if (input.convertTo !== 'document') return ok(input.mimeType);
  if (input.mimeType !== 'text/markdown' && input.mimeType !== 'text/html' && input.mimeType !== 'text/plain') {
    return err(validation('Drive document conversion requires text/markdown, text/html or text/plain', { reason: 'wrong_source_kind' }));
  }
  return ok(DRIVE_DOC_MIME_TYPE);
};

const destinationParentId = (parentId: string | undefined): string => parentId ?? 'root';

const sameNameFiles = async (
  ctx: ProviderCtx,
  parentId: string,
  name: string,
  callKind: 'capture' | 'preview',
): Promise<Result<readonly DriveFileMetadata[], AppError>> => {
  const matches: DriveFileMetadata[] = [];
  let pageToken: string | undefined;
  for (let page = 0; page < 10; page += 1) {
    const request = { parentId, nameContains: name, includeTrashed: false, pageSize: 100, ...(pageToken === undefined ? {} : { pageToken }) };
    const listed = await driveJsonCall(
      ctx,
      { callKind, method: 'files.list' },
      request,
      (api) => api.listFiles(request),
    );
    if (!listed.ok) return listed;
    const parsed = driveFileListSchema.safeParse(listed.value);
    if (!parsed.success) return err(invalidProviderShape('Drive same-name listing is invalid'));
    matches.push(...childrenOf(parsed.data.files, parentId).filter((file) => file.name === name));
    pageToken = parsed.data.nextPageToken;
    if (pageToken === undefined) return ok(matches);
  }
  return err(validation('Drive same-name listing was incomplete', { reason: 'listing_incomplete' }));
};

const executionParentId = async (
  ctx: ProviderCtx,
  parentId: string | undefined,
  pre: JsonValue | null | undefined,
): Promise<Result<string, AppError>> => {
  const captured = createOrCopyPreStateSchema.safeParse(pre);
  return captured.success ? ok(captured.data.parentId) : canonicalFolderId(ctx, 'execute', parentId);
};

const createOrCopyPre = (pre: JsonValue): Result<CreateOrCopyPreState, AppError> => {
  const parsed = createOrCopyPreStateSchema.safeParse(pre);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Stored Drive create/copy pre-state is invalid'));
};

const createOrCopyResult = (result: JsonValue): Result<CreateOrCopyResult, AppError> => {
  const parsed = createOrCopyResultSchema.safeParse(result);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Stored Drive create/copy result is invalid'));
};

const guardFailure = <Output>(guard: string): Result<Output, AppError> =>
  err(undoFailed('Drive create/copy compensation refused by guard', { guard }));

const guardsCreatedFile = (
  pre: CreateOrCopyPreState,
  result: CreateOrCopyResult,
  current: DriveFileMetadata,
): Result<void, AppError> => {
  if (current.trashed) return guardFailure('not_trashed');
  if (!current.parents.includes(pre.parentId)) return guardFailure('parent');
  if (result.version !== undefined && current.version !== result.version) return guardFailure('version');
  if (result.md5Checksum !== undefined && current.md5Checksum !== result.md5Checksum) return guardFailure('md5Checksum');
  if (result.md5Checksum === undefined && result.modifiedTime !== undefined && current.modifiedTime !== result.modifiedTime) {
    return guardFailure('modifiedTime');
  }
  return ok(undefined);
};

const trashCreatedFile = async (
  ctx: ProviderCtx,
  pre: JsonValue,
  result: JsonValue,
): Promise<Result<JsonValue, AppError>> => {
  const parsedPre = createOrCopyPre(pre);
  if (!parsedPre.ok) return parsedPre;
  const parsedResult = createOrCopyResult(result);
  if (!parsedResult.ok) return parsedResult;
  const current = await fileMetadata(ctx, 'undo', parsedResult.value.id);
  if (!current.ok) return current;
  const guarded = guardsCreatedFile(parsedPre.value, parsedResult.value, current.value);
  if (!guarded.ok) return guarded;
  return driveJsonCall(
    ctx,
    { callKind: 'undo', method: 'files.updateMetadata' },
    { fileId: parsedResult.value.id, trashed: true },
    (api) => api.updateMetadata({ fileId: parsedResult.value.id, trashed: true }),
  );
};

const sharedDestinationWarning = (folder: DriveFileMetadata, subject: string): readonly PreviewBlock[] =>
  folder.shared
    ? [{ kind: 'text', label: 'Warning', value: `${subject} becomes visible to everyone the destination folder is shared with` }]
    : [];

const createPreview = async (
  ctx: ProviderCtx,
  input: z.output<typeof driveFilesCreateMeta.input>,
): Promise<Result<OperationPreview, AppError>> => {
  const canonical = await canonicalFolderId(ctx, 'preview', input.parentId);
  if (!canonical.ok) return canonical;
  const parentId = canonical.value;
  const folder = await fileMetadata(ctx, 'preview', parentId);
  if (!folder.ok) return folder;
  const encoded = encodedContent(input);
  const maxBytes = maxContentBytes(ctx);
  if (encoded.bytes > maxBytes) return err(contentTooLarge(maxBytes));
  const sameNames = await sameNameFiles(ctx, parentId, input.name, 'preview');
  if (!sameNames.ok) return sameNames;
  return metadataPreview(
    {
      kind: 'group',
      blocks: [
        resourceBlock(ctx, folder.value, 'Create in'),
        { kind: 'count', label: 'Bytes', value: encoded.bytes },
        { kind: 'count', label: 'Same-name files in destination', value: sameNames.value.length },
        ...sharedDestinationWarning(folder.value, 'The new file'),
      ],
    },
    [
      { label: 'Proposed name', value: input.name },
      ...(encoded.preview === null
        ? []
        : [{
            label: 'Proposed content',
            value: encoded.capPreview ? cappedText(encoded.preview, maxPreviewChars(ctx)) : encoded.preview,
          }]),
    ],
  );
};

const copyPreview = async (
  ctx: ProviderCtx,
  input: z.output<typeof driveFilesCopyMeta.input>,
): Promise<Result<OperationPreview, AppError>> => {
  const source = await fileMetadata(ctx, 'preview', input.fileId);
  if (!source.ok) return source;
  if (source.value.mimeType === DRIVE_FOLDER_MIME_TYPE) {
    return err(validation('Drive folders cannot be copied', { reason: 'wrong_target_kind' }));
  }
  const canonical = await canonicalFolderId(ctx, 'preview', input.parentId);
  if (!canonical.ok) return canonical;
  const parentId = canonical.value;
  const folder = await fileMetadata(ctx, 'preview', parentId);
  if (!folder.ok) return folder;
  const name = input.name ?? `Copy of ${source.value.name}`;
  const sameNames = await sameNameFiles(ctx, parentId, name, 'preview');
  if (!sameNames.ok) return sameNames;
  const bytes = source.value.size ?? 0;
  return metadataPreview(
    {
      kind: 'group',
      blocks: [
        resourceBlock(ctx, source.value, 'Copy from'),
        resourceBlock(ctx, folder.value, 'Copy into'),
        { kind: 'count', label: 'Bytes', value: bytes },
        { kind: 'count', label: 'Same-name files in destination', value: sameNames.value.length },
        ...sharedDestinationWarning(folder.value, 'The copy'),
      ],
    },
    [{ label: 'Proposed name', value: name }],
  );
};

const captureContentState = async (ctx: ProviderCtx, fileId: string): Promise<Result<JsonValue, AppError>> => {
  const file = await fileMetadata(ctx, 'capture', fileId);
  if (!file.ok) return file;
  if (nativeDriveMimeType(file.value.mimeType) || file.value.headRevisionId === undefined || file.value.md5Checksum === undefined || file.value.size === undefined) {
    return err(wrongContentTarget());
  }
  const maxBytes = maxContentBytes(ctx);
  if (file.value.size > maxBytes) return err(contentTooLarge(maxBytes));
  return ok({
    headRevisionId: file.value.headRevisionId,
    md5Checksum: file.value.md5Checksum,
    size: file.value.size,
    mimeType: file.value.mimeType,
    parents: [...file.value.parents],
    trashed: file.value.trashed,
    leaf: leafOf(file.value),
  });
};

const getContentPre = async (
  ctx: ProviderCtx,
  input: z.output<typeof driveFilesUpdateContentMeta.input>,
  pre: JsonValue | null | undefined,
): Promise<Result<DriveContentPreState, AppError>> => {
  if (pre !== null && pre !== undefined) return parsedContentPreState(pre);
  const captured = await captureContentState(ctx, input.fileId);
  return captured.ok ? parsedContentPreState(captured.value) : captured;
};

const parsedDriveRevision = (value: JsonValue): Result<z.output<typeof driveRevisionSchema>, AppError> => {
  const parsed = driveRevisionSchema.safeParse(value);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Drive revision is invalid'));
};

const parsedDriveContent = (value: JsonValue): Result<z.output<typeof driveContentSchema>, AppError> => {
  const parsed = driveContentSchema.safeParse(value);
  return parsed.success ? ok(parsed.data) : err(invalidProviderShape('Drive content is invalid'));
};

const pinRevision = async (
  ctx: ProviderCtx,
  fileId: string,
  revisionId: string,
  callKind: 'execute' | 'undo',
): Promise<Result<z.output<typeof driveRevisionSchema>, AppError>> => {
  const pinned = await driveJsonCall(
    ctx,
    { callKind, method: 'revisions.update' },
    { fileId, revisionId, keepForever: true },
    (api) => api.pinRevision({ fileId, revisionId }),
  );
  if (!pinned.ok) return err(providerError('Drive revision pin failed', { reason: 'pin_failed' }));
  return parsedDriveRevision(pinned.value);
};

const uploadContentRevision = async (
  ctx: ProviderCtx,
  callKind: 'execute' | 'undo',
  fileId: string,
  mimeType: string,
  contentBase64: string,
): Promise<Result<{ headRevisionId: string; md5Checksum: string }, AppError>> => {
  const uploaded = await driveJsonCall(
    ctx,
    { callKind, method: 'files.update' },
    { fileId, mimeType },
    (api) => api.uploadContent({ fileId, mimeType, contentBase64 }),
  );
  if (!uploaded.ok) return uploaded;
  const parsed = driveFileMetadataSchema.safeParse(uploaded.value);
  if (!parsed.success) return err(invalidProviderShape('Drive upload response is invalid'));
  if (parsed.data.mimeType !== mimeType) {
    return err(providerError('Drive upload changed the file mime type', { reason: 'mime_type_changed' }));
  }
  if (parsed.data.headRevisionId === undefined || parsed.data.md5Checksum === undefined) {
    return err(invalidProviderShape('Drive upload response is missing revision metadata'));
  }
  return ok({ headRevisionId: parsed.data.headRevisionId, md5Checksum: parsed.data.md5Checksum });
};

const updateContentPreview = async (
  ctx: ProviderCtx,
  input: z.output<typeof driveFilesUpdateContentMeta.input>,
): Promise<Result<OperationPreview, AppError>> => {
  const file = await fileMetadata(ctx, 'preview', input.fileId);
  if (!file.ok) return file;
  if (nativeDriveMimeType(file.value.mimeType) || file.value.headRevisionId === undefined || file.value.md5Checksum === undefined || file.value.size === undefined) {
    return previewOf({ kind: 'unavailable', reason: 'Native Google files cannot be byte-restored; use drive.files.replaceDocContent' });
  }
  const maxBytes = maxContentBytes(ctx);
  if (file.value.size > maxBytes) {
    return previewOf({ kind: 'unavailable', reason: `Drive content exceeds ${String(maxBytes)} bytes` });
  }
  const proposed = proposedContent(input);
  if (proposed.bytes > maxBytes) return err(contentTooLarge(maxBytes));
  const downloaded = await driveJsonCall(
    ctx,
    { callKind: 'preview', method: 'files.get' },
    { fileId: input.fileId, alt: 'media', maxBytes },
    (api) => api.download({ fileId: input.fileId, maxBytes }),
  );
  if (!downloaded.ok) return downloaded;
  const current = parsedDriveContent(downloaded.value);
  if (!current.ok) return current;
  const lines = lineCounts(file.value.mimeType, current.value.contentBase64, proposed.contentBase64);
  return metadataPreview(
    {
      kind: 'group',
      blocks: [
        resourceBlock(ctx, file.value),
        { kind: 'count', label: 'Current bytes', value: file.value.size },
        { kind: 'count', label: 'Proposed bytes', value: proposed.bytes },
        { kind: 'count', label: 'Lines added', value: lines.added },
        { kind: 'count', label: 'Lines removed', value: lines.removed },
      ],
    },
    [
      { label: 'Current content', value: previewContent(file.value.mimeType, current.value.contentBase64, maxPreviewChars(ctx)) },
      { label: 'Proposed content', value: previewContent(file.value.mimeType, proposed.contentBase64, maxPreviewChars(ctx)) },
    ],
  );
};

const captureDocState = async (ctx: ProviderCtx, fileId: string): Promise<Result<JsonValue, AppError>> => {
  const file = await fileMetadata(ctx, 'capture', fileId);
  if (!file.ok) return file;
  if (file.value.mimeType !== DRIVE_DOC_MIME_TYPE || file.value.version === undefined) return err(wrongDocTarget());
  if (file.value.modifiedTime === undefined) return err(invalidProviderShape('Drive Doc metadata is missing modifiedTime'));
  return ok({
    version: file.value.version,
    modifiedTime: file.value.modifiedTime,
    parents: [...file.value.parents],
    trashed: file.value.trashed,
    mimeType: file.value.mimeType,
    leaf: leafOf(file.value),
  });
};

const getDocPre = async (
  ctx: ProviderCtx,
  input: z.output<typeof driveFilesReplaceDocContentMeta.input>,
  pre: JsonValue | null | undefined,
): Promise<Result<DriveDocPreState, AppError>> => {
  if (pre !== null && pre !== undefined) return parsedDocPreState(pre);
  const captured = await captureDocState(ctx, input.fileId);
  return captured.ok ? parsedDocPreState(captured.value) : captured;
};

const replaceDocPreview = async (
  ctx: ProviderCtx,
  input: z.output<typeof driveFilesReplaceDocContentMeta.input>,
): Promise<Result<OperationPreview, AppError>> => {
  const file = await fileMetadata(ctx, 'preview', input.fileId);
  if (!file.ok) return file;
  if (file.value.mimeType !== DRIVE_DOC_MIME_TYPE || file.value.version === undefined) return err(wrongDocTarget());
  if (file.value.modifiedTime === undefined) return err(invalidProviderShape('Drive Doc metadata is missing modifiedTime'));
  const exported = await driveJsonCall(
    ctx,
    { callKind: 'preview', method: 'files.export' },
    { fileId: input.fileId, exportMimeType: 'text/plain' },
    (api) => api.exportFile({ fileId: input.fileId, exportMimeType: 'text/plain', maxBytes: maxContentBytes(ctx) }),
  );
  if (!exported.ok) return exported;
  const parsedExport = z.strictObject({ content: z.string(), mimeType: z.string() }).safeParse(exported.value);
  if (!parsedExport.success) return err(invalidProviderShape('Drive Doc export is invalid'));
  const resource = resourceBlock(ctx, file.value);
  return metadataPreview(
    {
      kind: 'group',
      blocks: [
        {
          ...resource,
          meta: {
            ...resource.meta,
            version: String(file.value.version),
            modifiedTime: file.value.modifiedTime,
          },
        },
        { kind: 'count', label: 'Proposed characters', value: input.content.length },
        {
          kind: 'text',
          label: 'Irreversible',
          value: "Cannot be undone by the bridge; recovery is Docs' File → Version history",
        },
      ],
    },
    [
      { label: 'Current exported text', value: cappedText(parsedExport.data.content, maxPreviewChars(ctx)) },
      { label: 'Proposed content', value: cappedText(input.content, maxPreviewChars(ctx)) },
    ],
  );
};

const undoUpdatedContent = async (
  ctx: ProviderCtx,
  pre: JsonValue,
  result: JsonValue,
): Promise<Result<JsonValue, AppError>> => {
  const parsedPre = parsedContentPreState(pre);
  if (!parsedPre.ok) return parsedPre;
  const parsedResult = parsedContentResult(result);
  if (!parsedResult.ok) return parsedResult;
  const current = await fileMetadata(ctx, 'undo', parsedPre.value.leaf.id);
  if (!current.ok) return current;
  if (current.value.headRevisionId !== parsedResult.value.headRevisionId) {
    return err(undoFailed('Drive content changed since execution', { reason: 'modified_since' }));
  }
  const currentHead = current.value.headRevisionId;
  const pinnedCurrent = await pinRevision(ctx, parsedPre.value.leaf.id, currentHead, 'undo');
  if (!pinnedCurrent.ok) return pinnedCurrent;
  const downloaded = await driveJsonCall(
    ctx,
    { callKind: 'undo', method: 'revisions.get' },
    { fileId: parsedPre.value.leaf.id, revisionId: parsedPre.value.headRevisionId, alt: 'media' },
    (api) => api.downloadRevision({ fileId: parsedPre.value.leaf.id, revisionId: parsedPre.value.headRevisionId, maxBytes: maxContentBytes(ctx) }),
  );
  if (!downloaded.ok) {
    return downloaded.error.code === 'not_found'
      ? err(undoFailed('Drive pinned revision is missing', { reason: 'revision_missing' }))
      : downloaded;
  }
  const content = parsedDriveContent(downloaded.value);
  if (!content.ok) return content;
  if (md5Hex(content.value.contentBase64) !== parsedPre.value.md5Checksum) {
    return err(undoFailed('Drive pinned revision checksum did not match pre-state', { reason: 'revision_md5_mismatch' }));
  }
  const restored = await uploadContentRevision(ctx, 'undo', parsedPre.value.leaf.id, parsedPre.value.mimeType, content.value.contentBase64);
  if (!restored.ok) return restored;
  return ok({
    pinnedRevisionId: pinnedCurrent.value.id,
    headRevisionId: restored.value.headRevisionId,
    md5Checksum: restored.value.md5Checksum,
  });
};

export const driveFilesCreateHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesCreateMeta.input.safeParse(input);
    return parsed.success ? [destinationParentId(parsed.data.parentId)] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parsedCreate(input);
    if (!parsed.ok) return parsed;
    const parentId = await canonicalFolderId(ctx, 'capture', parsed.value.parentId);
    if (!parentId.ok) return parentId;
    const sameNames = await sameNameFiles(ctx, parentId.value, parsed.value.name, 'capture');
    return sameNames.ok ? ok({ parentId: parentId.value, sameNameIds: sameNames.value.map((file) => file.id) }) : sameNames;
  },
  execute: async (ctx, input, pre) => {
    const parsed = parsedCreate(input);
    if (!parsed.ok) return parsed;
    const mimeType = createMimeType(parsed.value);
    if (!mimeType.ok) return mimeType;
    const encoded = encodedContent(parsed.value);
    const maxBytes = maxContentBytes(ctx);
    if (encoded.bytes > maxBytes) return err(contentTooLarge(maxBytes));
    const parentId = await executionParentId(ctx, parsed.value.parentId, pre);
    if (!parentId.ok) return parentId;
    return driveJsonCall(
      ctx,
      { callKind: 'execute', method: 'files.create' },
      {
        name: parsed.value.name,
        parents: [parentId.value],
        mimeType: mimeType.value,
        ...(parsed.value.convertTo === 'document' ? { sourceMimeType: parsed.value.mimeType } : {}),
      },
      (api) =>
        api.createFile({
          name: parsed.value.name,
          parents: [parentId.value],
          mimeType: mimeType.value,
          ...(parsed.value.convertTo === 'document' ? { sourceMimeType: parsed.value.mimeType } : {}),
          ...(encoded.contentBase64 === undefined ? {} : { contentBase64: encoded.contentBase64 }),
        }),
    );
  },
  undo: trashCreatedFile,
  preview: async (ctx, input) => {
    const parsed = parsedCreate(input);
    return parsed.ok ? createPreview(ctx, parsed.value) : parsed;
  },
};

export const driveFilesCopyHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesCopyMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId, destinationParentId(parsed.data.parentId)] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parsedCopy(input);
    if (!parsed.ok) return parsed;
    const source = await fileMetadata(ctx, 'capture', parsed.value.fileId);
    if (!source.ok) return source;
    if (source.value.mimeType === DRIVE_FOLDER_MIME_TYPE) {
      return err(validation('Drive folders cannot be copied', { reason: 'wrong_target_kind' }));
    }
    const parentId = await canonicalFolderId(ctx, 'capture', parsed.value.parentId);
    if (!parentId.ok) return parentId;
    const name = parsed.value.name ?? `Copy of ${source.value.name}`;
    const sameNames = await sameNameFiles(ctx, parentId.value, name, 'capture');
    if (!sameNames.ok) return sameNames;
    return ok({
      parentId: parentId.value,
      sameNameIds: sameNames.value.map((file) => file.id),
      leaf: leafOf(source.value),
      source: {
        id: source.value.id,
        name: source.value.name,
        mimeType: source.value.mimeType,
        ...(source.value.md5Checksum === undefined ? {} : { md5Checksum: source.value.md5Checksum }),
        ...(source.value.version === undefined ? {} : { version: source.value.version }),
        ...(source.value.modifiedTime === undefined ? {} : { modifiedTime: source.value.modifiedTime }),
      },
    });
  },
  execute: async (ctx, input, pre) => {
    const parsed = parsedCopy(input);
    if (!parsed.ok) return parsed;
    const parentId = await executionParentId(ctx, parsed.value.parentId, pre);
    if (!parentId.ok) return parentId;
    const request = {
      fileId: parsed.value.fileId,
      parents: [parentId.value],
      ...(parsed.value.name === undefined ? {} : { name: parsed.value.name }),
    };
    return driveJsonCall(ctx, { callKind: 'execute', method: 'files.copy' }, request, (api) => api.copyFile(request));
  },
  undo: trashCreatedFile,
  preview: async (ctx, input) => {
    const parsed = parsedCopy(input);
    return parsed.ok ? copyPreview(ctx, parsed.value) : parsed;
  },
};

export const driveFilesUpdateContentHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesUpdateContentMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parsedUpdateContent(input);
    return parsed.ok ? captureContentState(ctx, parsed.value.fileId) : parsed;
  },
  execute: async (ctx, input, pre) => {
    const parsed = parsedUpdateContent(input);
    if (!parsed.ok) return parsed;
    const parsedPre = await getContentPre(ctx, parsed.value, pre);
    if (!parsedPre.ok) return parsedPre;
    const maxBytes = maxContentBytes(ctx);
    if (parsedPre.value.size > maxBytes) return err(contentTooLarge(maxBytes));
    if (nativeDriveMimeType(parsedPre.value.mimeType)) return err(wrongContentTarget());
    const proposed = proposedContent(parsed.value);
    if (proposed.bytes > maxBytes) return err(contentTooLarge(maxBytes));
    const pinned = await pinRevision(ctx, parsed.value.fileId, parsedPre.value.headRevisionId, 'execute');
    if (!pinned.ok) return pinned;
    const uploaded = await uploadContentRevision(ctx, 'execute', parsed.value.fileId, parsedPre.value.mimeType, proposed.contentBase64);
    if (!uploaded.ok) return uploaded;
    return ok({
      pinnedRevisionId: pinned.value.id,
      headRevisionId: uploaded.value.headRevisionId,
      md5Checksum: uploaded.value.md5Checksum,
    });
  },
  undo: undoUpdatedContent,
  preview: async (ctx, input) => {
    const parsed = parsedUpdateContent(input);
    return parsed.ok ? updateContentPreview(ctx, parsed.value) : parsed;
  },
};

export const driveFilesReplaceDocContentHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesReplaceDocContentMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId] : [];
  },
  captureState: async (ctx, input) => {
    const parsed = parsedReplaceDocContent(input);
    return parsed.ok ? captureDocState(ctx, parsed.value.fileId) : parsed;
  },
  execute: async (ctx, input, pre) => {
    const parsed = parsedReplaceDocContent(input);
    if (!parsed.ok) return parsed;
    const parsedPre = await getDocPre(ctx, parsed.value, pre);
    if (!parsedPre.ok) return parsedPre;
    if (parsedPre.value.mimeType !== DRIVE_DOC_MIME_TYPE) return err(wrongDocTarget());
    const updated = await driveJsonCall(
      ctx,
      { callKind: 'execute', method: 'files.update' },
      { fileId: parsed.value.fileId, sourceMimeType: parsed.value.sourceMimeType },
      (api) => api.replaceDocContent(parsed.value),
    );
    if (!updated.ok) return updated;
    const parsedFile = driveFileMetadataSchema.safeParse(updated.value);
    if (!parsedFile.success || parsedFile.data.version === undefined || parsedFile.data.modifiedTime === undefined) {
      return err(invalidProviderShape('Drive Doc replacement response is invalid'));
    }
    if (parsedFile.data.mimeType !== DRIVE_DOC_MIME_TYPE) return err(providerError('Drive Doc replacement changed the file mime type', { reason: 'mime_type_changed' }));
    return ok({
      before: {
        version: parsedPre.value.version,
        modifiedTime: parsedPre.value.modifiedTime,
      },
      after: {
        version: parsedFile.data.version,
        modifiedTime: parsedFile.data.modifiedTime,
      },
    });
  },
  preview: async (ctx, input) => {
    const parsed = parsedReplaceDocContent(input);
    return parsed.ok ? replaceDocPreview(ctx, parsed.value) : parsed;
  },
};

export const driveFilesRenameHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesRenameMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId] : [];
  },
  captureState: (ctx, input) => {
    const parsed = parsedRename(input);
    return parsed.ok ? captureMetadataState(ctx, parsed.value.fileId, { refuseImplicitTrash: false }) : Promise.resolve(parsed);
  },
  execute: (ctx, input) => {
    const parsed = parsedRename(input);
    if (!parsed.ok) return Promise.resolve(parsed);
    const request = { fileId: parsed.value.fileId, name: parsed.value.name };
    return driveJsonCall(ctx, { callKind: 'execute', method: 'files.updateMetadata' }, request, (api) =>
      api.updateMetadata(request),
    );
  },
  undo: async (ctx, pre) => {
    const parsed = parsedPreState(pre);
    return parsed.ok ? restoreMetadata(ctx, parsed.value) : parsed;
  },
  preview: async (ctx, input) => {
    const parsed = parsedRename(input);
    if (!parsed.ok) return parsed;
    const file = await fileMetadata(ctx, 'preview', parsed.value.fileId);
    return file.ok
      ? metadataPreview(resourceBlock(ctx, file.value), [{ label: 'Proposed name', value: parsed.value.name }])
      : file;
  },
};

export const driveFilesMoveHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesMoveMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId, parsed.data.newParentId] : [];
  },
  captureState: (ctx, input) => {
    const parsed = parsedMove(input);
    return parsed.ok ? captureMetadataState(ctx, parsed.value.fileId, { refuseImplicitTrash: false }) : Promise.resolve(parsed);
  },
  execute: (ctx, input, pre?: JsonValue | null) => {
    const parsed = parsedMove(input);
    if (!parsed.ok) return Promise.resolve(parsed);
    const parsedPre = pre == null ? err(invalidProviderShape('Drive pre-state is required')) : parsedPreState(pre);
    if (!parsedPre.ok) return Promise.resolve(parsedPre);
    const removeParents = parsedPre.value.parents.filter((parent) => parent !== parsed.value.newParentId);
    return driveJsonCall(
      ctx,
      { callKind: 'execute', method: 'files.updateMetadata' },
      { fileId: parsed.value.fileId, addParents: [parsed.value.newParentId], removeParents },
      (api) => api.updateMetadata({ fileId: parsed.value.fileId, addParents: [parsed.value.newParentId], removeParents }),
    );
  },
  undo: async (ctx, pre) => {
    const parsed = parsedPreState(pre);
    return parsed.ok ? restoreMetadata(ctx, parsed.value) : parsed;
  },
  preview: async (ctx, input) => {
    const parsed = parsedMove(input);
    if (!parsed.ok) return parsed;
    const file = await fileMetadata(ctx, 'preview', parsed.value.fileId);
    if (!file.ok) return file;
    const fromParentId = file.value.parents[0];
    const fromParent = fromParentId === undefined ? null : await fileMetadata(ctx, 'preview', fromParentId);
    if (fromParent !== null && !fromParent.ok) return fromParent;
    const toParent = await fileMetadata(ctx, 'preview', parsed.value.newParentId);
    if (!toParent.ok) return toParent;
    return metadataPreview({
      kind: 'group',
      blocks: [
        resourceBlock(ctx, file.value, 'Moving'),
        ...(fromParent === null ? [] : [resourceBlock(ctx, fromParent.value, 'From')]),
        resourceBlock(ctx, toParent.value, 'To'),
      ],
    });
  },
};

export const driveFilesTrashHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesTrashMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId] : [];
  },
  captureState: (ctx, input) => {
    const parsed = parsedTrash(input);
    return parsed.ok ? captureMetadataState(ctx, parsed.value.fileId, { refuseImplicitTrash: true }) : Promise.resolve(parsed);
  },
  execute: async (ctx, input, pre) => {
    const parsed = parsedTrash(input);
    if (!parsed.ok) return parsed;
    const state = pre == null ? await captureMetadataState(ctx, parsed.value.fileId, { refuseImplicitTrash: true }) : ok(pre);
    if (!state.ok) return state;
    return driveJsonCall(
      ctx,
      { callKind: 'execute', method: 'files.updateMetadata' },
      { fileId: parsed.value.fileId, trashed: true },
      (api) => api.updateMetadata({ fileId: parsed.value.fileId, trashed: true }),
    );
  },
  undo: async (ctx, pre) => {
    const parsed = parsedPreState(pre);
    return parsed.ok ? restoreMetadata(ctx, parsed.value) : parsed;
  },
  preview: async (ctx, input) => {
    const parsed = parsedTrash(input);
    if (!parsed.ok) return parsed;
    const file = await fileMetadata(ctx, 'preview', parsed.value.fileId);
    if (!file.ok) return file;
    const children = await directChildCount(ctx, file.value);
    if (!children.ok) return children;
    const countBlock: PreviewBlock = { kind: 'count', label: 'Direct children', value: children.value };
    const blocks = file.value.mimeType === DRIVE_FOLDER_MIME_TYPE
      ? [resourceBlock(ctx, file.value), countBlock, trashWindowBlock()]
      : [resourceBlock(ctx, file.value), trashWindowBlock()];
    return metadataPreview({ kind: 'group', blocks });
  },
};

export const driveFilesUntrashHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesUntrashMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId] : [];
  },
  captureState: (ctx, input) => {
    const parsed = parsedUntrash(input);
    return parsed.ok ? captureMetadataState(ctx, parsed.value.fileId, { refuseImplicitTrash: true }) : Promise.resolve(parsed);
  },
  execute: async (ctx, input, pre) => {
    const parsed = parsedUntrash(input);
    if (!parsed.ok) return parsed;
    const state = pre == null ? await captureMetadataState(ctx, parsed.value.fileId, { refuseImplicitTrash: true }) : ok(pre);
    if (!state.ok) return state;
    const parsedState = parsedPreState(state.value);
    if (!parsedState.ok) return parsedState;
    if (parsedState.value.trashed && !parsedState.value.explicitlyTrashed) {
      return err(validation('Drive item is only implicitly trashed; untrash the trashed ancestor', { reason: 'wrong_target_kind' }));
    }
    return driveJsonCall(
      ctx,
      { callKind: 'execute', method: 'files.updateMetadata' },
      { fileId: parsed.value.fileId, trashed: false },
      (api) => api.updateMetadata({ fileId: parsed.value.fileId, trashed: false }),
    );
  },
  undo: async (ctx, pre) => {
    const parsed = parsedPreState(pre);
    return parsed.ok ? restoreMetadata(ctx, parsed.value) : parsed;
  },
  preview: async (ctx, input) => {
    const parsed = parsedUntrash(input);
    if (!parsed.ok) return parsed;
    const file = await fileMetadata(ctx, 'preview', parsed.value.fileId);
    if (!file.ok) return file;
    if (file.value.trashed && !file.value.explicitlyTrashed) {
      return err(validation('Drive item is only implicitly trashed; untrash the trashed ancestor', { reason: 'wrong_target_kind' }));
    }
    const children = await directChildCount(ctx, file.value);
    if (!children.ok) return children;
    const countBlock: PreviewBlock = { kind: 'count', label: 'Direct children', value: children.value };
    const blocks = file.value.mimeType === DRIVE_FOLDER_MIME_TYPE
      ? [resourceBlock(ctx, file.value), countBlock, trashWindowBlock()]
      : [resourceBlock(ctx, file.value), trashWindowBlock()];
    return metadataPreview({ kind: 'group', blocks });
  },
};

const trashWindowBlock = (): PreviewBlock => ({
  kind: 'text',
  label: 'Trash retention',
  value: 'Drive empties trash after 30 days; undo is possible only until then',
});

const ctxWithLimits = (ctx: ProviderCtx, limits: DriveOperationLimits): ProviderCtx & DriveRuntimeLimits => ({
  ...ctx,
  maxContentBytes: limits.maxContentBytes,
  maxPreviewChars: limits.maxPreviewChars,
});

const bindLimits = (handlers: OperationHandlers, limits: DriveOperationLimits): OperationHandlers => {
  const bound: OperationHandlers = {
    resourceSelector: handlers.resourceSelector,
    execute: (ctx, input, pre) => handlers.execute(ctxWithLimits(ctx, limits), input, pre),
    preview: (ctx, input) => handlers.preview(ctxWithLimits(ctx, limits), input),
  };
  if (handlers.captureState !== undefined) {
    const capture = handlers.captureState;
    bound.captureState = (ctx, input) => capture(ctxWithLimits(ctx, limits), input);
  }
  if (handlers.undo !== undefined) {
    const undoHandler = handlers.undo;
    bound.undo = (ctx, pre, result) => undoHandler(ctxWithLimits(ctx, limits), pre, result);
  }
  return bound;
};

export const createDriveFileMetadataHandlers = (limits: DriveOperationLimits) => ({
  driveFilesCreateHandlers: bindLimits(driveFilesCreateHandlers, limits),
  driveFilesCopyHandlers: bindLimits(driveFilesCopyHandlers, limits),
  driveFilesUpdateContentHandlers: bindLimits(driveFilesUpdateContentHandlers, limits),
  driveFilesReplaceDocContentHandlers: bindLimits(driveFilesReplaceDocContentHandlers, limits),
  driveFilesRenameHandlers: bindLimits(driveFilesRenameHandlers, limits),
  driveFilesMoveHandlers: bindLimits(driveFilesMoveHandlers, limits),
  driveFilesTrashHandlers: bindLimits(driveFilesTrashHandlers, limits),
  driveFilesUntrashHandlers: bindLimits(driveFilesUntrashHandlers, limits),
});
