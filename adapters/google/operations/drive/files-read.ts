import { z } from 'zod';

import { DEFAULT_DRIVE_MAX_CONTENT_BYTES } from '#core/contract/index.js';
import { err, jsonValueSchema, ok, validation, type AppError, type JsonObject, type JsonValue, type PreviewBlock, type Result } from '#core/domain/index.js';
import {
  driveFilesGetMeta,
  driveFilesListMeta,
  driveFilesReadContentMeta,
} from '#core/domain/operations/drive/index.js';
import type { OperationHandlers, ProviderCtx } from '#core/server/index.js';

import {
  DRIVE_DOC_MIME_TYPE,
  DRIVE_FOLDER_MIME_TYPE,
  DRIVE_SHEETS_MIME_TYPE,
  DRIVE_SHORTCUT_MIME_TYPE,
  DRIVE_SLIDES_MIME_TYPE,
} from '../../drive-api.js';
import {
  canonicalFolderId,
  childrenOf,
  driveJsonCall,
  jsonInput,
  parsedOrValidation,
  previewOf,
  READ_PREVIEW_REASON,
  unavailablePreview,
} from './common.js';

const driveMetadataShape = z.object({ mimeType: z.string(), size: z.number().int().nonnegative().optional() });
const driveListPageShape = z
  .object({ files: z.object({ parents: z.string().array() }).catchall(jsonValueSchema).array() })
  .catchall(jsonValueSchema);
const driveContentShape = z.object({
  contentBase64: z.string(),
  mimeType: z.string(),
  md5Checksum: z.string(),
  size: z.number().int().nonnegative(),
});
const driveExportShape = z.object({
  content: z.string(),
  mimeType: z.string(),
});
const nativeExportDefaults = new Map([
  [DRIVE_DOC_MIME_TYPE, 'text/markdown'],
  [DRIVE_SHEETS_MIME_TYPE, 'text/csv'],
  [DRIVE_SLIDES_MIME_TYPE, 'text/plain'],
]);
const textMimeType = (mimeType: string): boolean => mimeType.startsWith('text/');
const contentTooLarge = (maxContentBytes: number) =>
  validation(`Drive content exceeds ${String(maxContentBytes)} bytes`, { reason: 'content_too_large', maxBytes: maxContentBytes });
type DriveReadRuntimeLimits = { maxContentBytes?: number | undefined };
export interface DriveReadOperationLimits {
  maxContentBytes: number;
}
const maxContentBytes = (ctx: ProviderCtx & DriveReadRuntimeLimits): number => ctx.maxContentBytes ?? DEFAULT_DRIVE_MAX_CONTENT_BYTES;
const ensureWithinCap = (size: number, maxBytes: number) =>
  size > maxBytes ? err(contentTooLarge(maxBytes)) : null;
const binaryOutput = (content: z.output<typeof driveContentShape>, maxBytes: number): Result<JsonValue, AppError> => {
  const capped = ensureWithinCap(content.size, maxBytes);
  if (capped !== null) return capped;
  if (textMimeType(content.mimeType)) {
    return {
      ok: true,
      value: {
        content: Buffer.from(content.contentBase64, 'base64').toString('utf8'),
        encoding: 'utf8',
        mimeType: content.mimeType,
        md5Checksum: content.md5Checksum,
        size: content.size,
      },
    };
  }
  return ok({
    contentBase64: content.contentBase64,
    encoding: 'base64',
    mimeType: content.mimeType,
    md5Checksum: content.md5Checksum,
    size: content.size,
  });
};
const exportedOutput = (content: z.output<typeof driveExportShape>, maxBytes: number): Result<JsonValue, AppError> => {
  const size = Buffer.byteLength(content.content, 'utf8');
  const capped = ensureWithinCap(size, maxBytes);
  if (capped !== null) return capped;
  return ok({ content: content.content, encoding: 'utf8', mimeType: content.mimeType, size });
};

const listInput = (input: JsonObject) =>
  parsedOrValidation(driveFilesListMeta.input.safeParse(input), 'Invalid drive.files.list input');

const getInput = (input: JsonObject) =>
  parsedOrValidation(driveFilesGetMeta.input.safeParse(input), 'Invalid drive.files.get input');

const readContentInput = (input: JsonObject) =>
  parsedOrValidation(driveFilesReadContentMeta.input.safeParse(input), 'Invalid drive.files.readContent input');

const readResource = (ctx: ProviderCtx, id: string): PreviewBlock => ({
  kind: 'resource',
  provider: 'drive',
  id,
  title: id,
  subtitle: ctx.connection.label,
  meta: {},
});

export const driveFilesListHandlers: OperationHandlers = {
  resourceSelector: () => [],
  execute: async (ctx, input) => {
    const parsed = listInput(input);
    if (!parsed.ok) return parsed;
    const parentId = await canonicalFolderId(ctx, 'execute', parsed.value.parentId);
    if (!parentId.ok) return parentId;
    const request = jsonInput({ ...parsed.value, parentId: parentId.value });
    const listed = await driveJsonCall(ctx, { callKind: 'execute', method: 'files.list' }, request, (api) =>
      api.listFiles({ ...parsed.value, parentId: parentId.value }),
    );
    if (!listed.ok) return listed;
    const page = driveListPageShape.safeParse(listed.value);
    if (!page.success) return err(validation('Drive file list response is invalid', page.error.issues));
    return ok({ ...page.data, files: childrenOf(page.data.files, parentId.value) });
  },
  preview: () => unavailablePreview(READ_PREVIEW_REASON),
};

export const driveFilesGetHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesGetMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId] : [];
  },
  execute: async (ctx, input) => {
    const parsed = getInput(input);
    if (!parsed.ok) return parsed;
    const request = jsonInput(parsed.value);
    return driveJsonCall(ctx, { callKind: 'execute', method: 'files.get' }, request, (api) =>
      api.getFile({ fileId: parsed.value.fileId }),
    );
  },
  preview: (ctx, input) => {
    const parsed = getInput(input);
    return Promise.resolve(parsed.ok ? previewOf(readResource(ctx, parsed.value.fileId)) : parsed);
  },
};

export const driveFilesReadContentHandlers: OperationHandlers = {
  resourceSelector: (input) => {
    const parsed = driveFilesReadContentMeta.input.safeParse(input);
    return parsed.success ? [parsed.data.fileId] : [];
  },
  execute: async (ctx, input) => {
    const parsed = readContentInput(input);
    if (!parsed.ok) return parsed;
    const file = await driveJsonCall(
      ctx,
      { callKind: 'execute', method: 'files.get' },
      { fileId: parsed.value.fileId },
      (api) => api.getFile({ fileId: parsed.value.fileId }),
    );
    if (!file.ok) return file;
    const metadata = driveMetadataShape.safeParse(file.value);
    if (!metadata.success) return err(validation('Drive file metadata is invalid', metadata.error.issues));
    if (metadata.data.mimeType === DRIVE_FOLDER_MIME_TYPE) {
      return err(validation('Drive folders do not have readable content', { reason: 'wrong_target_kind' }));
    }
    if (metadata.data.mimeType === DRIVE_SHORTCUT_MIME_TYPE) {
      return err(validation('Drive shortcuts do not have readable content', { reason: 'wrong_target_kind' }));
    }
    const defaultExportMimeType = nativeExportDefaults.get(metadata.data.mimeType);
    if (defaultExportMimeType !== undefined) {
      const exportMimeType = parsed.value.exportMimeType ?? defaultExportMimeType;
      const maxBytes = maxContentBytes(ctx);
      let exported = await driveJsonCall(
        ctx,
        { callKind: 'execute', method: 'files.export' },
        { fileId: parsed.value.fileId, exportMimeType },
        (api) => api.exportFile({ fileId: parsed.value.fileId, exportMimeType, maxBytes }),
      );
      if (!exported.ok && parsed.value.exportMimeType === undefined && exportMimeType === 'text/markdown') {
        exported = await driveJsonCall(
          ctx,
          { callKind: 'execute', method: 'files.export' },
          { fileId: parsed.value.fileId, exportMimeType: 'text/plain' },
          (api) => api.exportFile({ fileId: parsed.value.fileId, exportMimeType: 'text/plain', maxBytes }),
        );
      }
      if (!exported.ok) return exported;
      const shapedExport = driveExportShape.safeParse(exported.value);
      return shapedExport.success
        ? exportedOutput(shapedExport.data, maxBytes)
        : err(validation('Drive export response is invalid', shapedExport.error.issues));
    }
    if (metadata.data.mimeType.startsWith('application/vnd.google-apps.')) {
      return err(validation('Drive native file type is not readable as content', { reason: 'wrong_target_kind' }));
    }
    const maxBytes = maxContentBytes(ctx);
    if (metadata.data.size !== undefined) {
      const capped = ensureWithinCap(metadata.data.size, maxBytes);
      if (capped !== null) return capped;
    }
    const downloaded = await driveJsonCall(
      ctx,
      { callKind: 'execute', method: 'files.get.media' },
      { fileId: parsed.value.fileId },
      (api) => api.download({ fileId: parsed.value.fileId, maxBytes }),
    );
    if (!downloaded.ok) return downloaded;
    const shapedContent = driveContentShape.safeParse(downloaded.value);
    return shapedContent.success
      ? binaryOutput({ ...shapedContent.data, mimeType: metadata.data.mimeType }, maxBytes)
      : err(validation('Drive content response is invalid', shapedContent.error.issues));
  },
  preview: (ctx, input) => {
    const parsed = readContentInput(input);
    return Promise.resolve(parsed.ok ? previewOf(readResource(ctx, parsed.value.fileId)) : parsed);
  },
};

const readCtxWithLimits = (ctx: ProviderCtx, limits: DriveReadOperationLimits): ProviderCtx & DriveReadRuntimeLimits => ({
  ...ctx,
  maxContentBytes: limits.maxContentBytes,
});

export const createDriveFilesReadContentHandlers = (
  limits: DriveReadOperationLimits = { maxContentBytes: DEFAULT_DRIVE_MAX_CONTENT_BYTES },
): OperationHandlers => ({
  ...driveFilesReadContentHandlers,
  execute: (ctx, input, pre) => driveFilesReadContentHandlers.execute(readCtxWithLimits(ctx, limits), input, pre),
  preview: (ctx, input) => driveFilesReadContentHandlers.preview(readCtxWithLimits(ctx, limits), input),
});
