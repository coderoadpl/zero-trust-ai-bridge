import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';

import { z } from 'zod';

import {
  err,
  notFound,
  ok,
  providerError,
  validation,
  type AppError,
  type Result,
} from '#core/domain/index.js';

import {
  DRIVE_DOC_MIME_TYPE,
  DRIVE_FOLDER_MIME_TYPE,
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
} from '../drive-api.js';
import {
  fakeDriveStateSchema,
  seededFakeDriveState,
  type FakeDriveFile,
  type FakeDriveRevision,
  type FakeDriveState,
  type FakeDriveTrigger,
} from './drive-fixtures.js';

export interface FakeDriveCall {
  kind: string;
  args: unknown;
}

export type FakeDriveCallSink = (call: FakeDriveCall) => void;

export interface FakeDriveProviderOptions {
  stateFile?: string | undefined;
  onCall?: FakeDriveCallSink | undefined;
}

const getFileRequestSchema = z.strictObject({ fileId: z.string() });
const listFilesRequestSchema = z.strictObject({
  parentId: z.string(),
  nameContains: z.string().optional(),
  mimeType: z.string().optional(),
  modifiedAfter: z.string().optional(),
  pageSize: z.number().int().positive().optional(),
  pageToken: z.string().optional(),
  includeTrashed: z.boolean().optional(),
});
const downloadRequestSchema = z.strictObject({ fileId: z.string(), maxBytes: z.number().int().positive().optional() });
const exportRequestSchema = z.strictObject({
  fileId: z.string(),
  exportMimeType: z.string(),
  maxBytes: z.number().int().positive().optional(),
});
const createFileRequestSchema = z.strictObject({
  name: z.string(),
  parents: z.string().array(),
  mimeType: z.string(),
  sourceMimeType: z.string().optional(),
  contentBase64: z.base64().optional(),
});
const copyFileRequestSchema = z.strictObject({
  fileId: z.string(),
  parents: z.string().array(),
  name: z.string().optional(),
});
const updateMetadataRequestSchema = z.strictObject({
  fileId: z.string(),
  name: z.string().optional(),
  addParents: z.string().array().optional(),
  removeParents: z.string().array().optional(),
  trashed: z.boolean().optional(),
});
const uploadContentRequestSchema = z.strictObject({
  fileId: z.string(),
  mimeType: z.string(),
  contentBase64: z.base64(),
});
const replaceDocContentRequestSchema = z.strictObject({
  fileId: z.string(),
  sourceMimeType: z.enum(['text/markdown', 'text/html', 'text/plain']),
  content: z.string(),
});
const revisionRequestSchema = z.strictObject({ fileId: z.string(), revisionId: z.string() });
const revisionDownloadRequestSchema = revisionRequestSchema.extend({ maxBytes: z.number().int().positive().optional() });

const md5Base64 = (contentBase64: string): string =>
  createHash('md5').update(Buffer.from(contentBase64, 'base64')).digest('hex');

const byteSize = (contentBase64: string): number => Buffer.from(contentBase64, 'base64').byteLength;

const latestRevision = (file: FakeDriveFile): FakeDriveRevision | null => file.revisions?.at(-1) ?? null;

const metadataOf = (file: FakeDriveFile): DriveFileMetadata => {
  const revision = latestRevision(file);
  return {
    id: file.id,
    name: file.name,
    mimeType: file.mimeType,
    parents: [...file.parents],
    trashed: file.trashed,
    explicitlyTrashed: file.explicitlyTrashed,
    shared: file.shared,
    modifiedTime: file.modifiedTime,
    ...(file.driveId === undefined ? {} : { driveId: file.driveId }),
    ...(file.shortcutDetails === undefined ? {} : { shortcutDetails: { ...file.shortcutDetails } }),
    ...(revision === null
      ? {}
      : {
          md5Checksum: revision.md5Checksum,
          size: revision.size,
          headRevisionId: revision.id,
        }),
    ...(file.version === undefined ? {} : { version: file.version }),
  };
};

const revisionOf = (revision: FakeDriveRevision): DriveRevision => ({
  id: revision.id,
  mimeType: revision.mimeType,
  md5Checksum: revision.md5Checksum,
  size: revision.size,
  keepForever: revision.keepForever,
  modifiedTime: revision.modifiedTime,
});

const contentOf = (revision: FakeDriveRevision): DriveContent => ({
  contentBase64: revision.contentBase64,
  mimeType: revision.mimeType,
  md5Checksum: revision.md5Checksum,
  size: revision.size,
});

const sortedFiles = (files: readonly FakeDriveFile[]): readonly FakeDriveFile[] =>
  [...files].sort((left, right) => left.name.localeCompare(right.name) || left.id.localeCompare(right.id));

const nameContains = (name: string, query: string): boolean => {
  const starts = [0, ...Array.from(name.matchAll(/[^\p{L}\p{N}]+/gu), (match) => match.index + match[0].length)];
  const lower = name.toLocaleLowerCase();
  const term = query.toLocaleLowerCase();
  return starts.some((index) => lower.slice(index).startsWith(term));
};

export class FakeDriveProvider extends DriveApiPort {
  readonly calls: FakeDriveCall[] = [];
  private state: FakeDriveState;
  private readonly stateFile: string | undefined;
  private readonly onCall: FakeDriveCallSink | undefined;

  constructor(options: FakeDriveProviderOptions = {}) {
    super();
    this.state = seededFakeDriveState();
    this.stateFile = options.stateFile;
    this.onCall = options.onCall;
  }

  stateSnapshot(): FakeDriveState {
    return fakeDriveStateSchema.parse(this.state);
  }

  async setShared(id: string, shared: boolean): Promise<void> {
    await this.loadState();
    this.state = {
      ...this.state,
      files: this.state.files.map((file) => file.id === id ? { ...file, shared } : file),
    };
    await this.saveState();
  }

  callsOf(kind: string): readonly FakeDriveCall[] {
    return this.calls.filter((call) => call.kind === kind);
  }

  private async loadState(): Promise<void> {
    if (this.stateFile === undefined || !existsSync(this.stateFile)) return;
    this.state = fakeDriveStateSchema.parse(JSON.parse(await readFile(this.stateFile, 'utf8')));
  }

  private async saveState(): Promise<void> {
    if (this.stateFile === undefined) return;
    await writeFile(this.stateFile, `${JSON.stringify(fakeDriveStateSchema.parse(this.state), null, 2)}\n`, { mode: 0o600 });
  }

  private record(kind: string, args: unknown): void {
    const call = { kind, args };
    this.calls.push(call);
    this.onCall?.(call);
  }

  private findFile(id: string): FakeDriveFile | null {
    const lookupId = id === 'root' || id === 'my-drive' ? 'drive-root' : id;
    return this.state.files.find((file) => file.id === lookupId) ?? null;
  }

  private canonicalIds(ids: readonly string[]): string[] {
    return ids.map((id) => this.findFile(id)?.id ?? id);
  }

  private requireFile(id: string): Result<FakeDriveFile, AppError> {
    const file = this.findFile(id);
    return file === null ? err(notFound('Drive file not found')) : ok(file);
  }

  private replaceFile(next: FakeDriveFile): void {
    this.state = {
      ...this.state,
      files: this.state.files.map((file) => (file.id === next.id ? next : file)),
    };
  }

  private appendFile(file: FakeDriveFile): void {
    this.state = {
      ...this.state,
      files: [...this.state.files.map((existing) => file.parents.includes(existing.id)
        ? { ...existing, modifiedTime: file.modifiedTime, ...(existing.version === undefined ? {} : { version: existing.version + 1 }) }
        : existing), file],
    };
  }

  private generatedFileId(): string {
    const id = `fake-drive-file-${String(this.state.nextId)}`;
    this.state = { ...this.state, nextId: this.state.nextId + 1 };
    return id;
  }

  private generatedRevisionId(): string {
    const id = `fake-drive-revision-${String(this.state.nextRevisionId)}`;
    this.state = { ...this.state, nextRevisionId: this.state.nextRevisionId + 1 };
    return id;
  }

  private nextModifiedTime(): string {
    const next = new Date(Date.parse(this.state.now) + 1000).toISOString();
    this.state = { ...this.state, now: next };
    return next;
  }

  private appendRevision(file: FakeDriveFile, contentBase64: string, mimeType: string): FakeDriveFile {
    const revision: FakeDriveRevision = {
      id: this.generatedRevisionId(),
      mimeType,
      contentBase64,
      md5Checksum: md5Base64(contentBase64),
      size: byteSize(contentBase64),
      keepForever: false,
      modifiedTime: this.nextModifiedTime(),
    };
    return {
      ...file,
      mimeType,
      modifiedTime: revision.modifiedTime,
      revisions: [...(file.revisions ?? []), revision],
    };
  }

  private isDescendant(candidateId: string, ancestorId: string): boolean {
    let current = this.findFile(candidateId);
    const seen = new Set<string>();
    while (current !== null) {
      if (current.id === ancestorId) return true;
      if (seen.has(current.id)) return false;
      seen.add(current.id);
      const parentId = current.parents[0];
      current = parentId === undefined ? null : this.findFile(parentId);
    }
    return false;
  }

  private triggerMatches(trigger: FakeDriveTrigger, method: string, fileId: string | null): boolean {
    return trigger.after.method === method && (trigger.after.fileId === undefined || trigger.after.fileId === fileId);
  }

  private applyTrigger(trigger: FakeDriveTrigger): void {
    if ('move' in trigger.then) {
      const move = trigger.then.move;
      const file = this.findFile(move.id);
      if (file !== null) this.replaceFile({ ...file, parents: [move.to], modifiedTime: this.nextModifiedTime() });
      return;
    }
    if ('edit' in trigger.then) {
      const edit = trigger.then.edit;
      const file = this.findFile(edit.id);
      if (file !== null && file.mimeType !== DRIVE_FOLDER_MIME_TYPE) {
        const contentBase64 = Buffer.from(edit.content, 'utf8').toString('base64');
        this.replaceFile(this.appendRevision(file, contentBase64, edit.mimeType ?? file.mimeType));
      }
      return;
    }
    const file = this.findFile(trigger.then.trash.id);
    if (file !== null) {
      this.replaceFile({
        ...file,
        trashed: true,
        explicitlyTrashed: true,
        modifiedTime: this.nextModifiedTime(),
      });
    }
  }

  private applyMatchingTrigger(method: string, fileId: string | null): boolean {
    const index = this.state.triggers.findIndex((trigger) => this.triggerMatches(trigger, method, fileId));
    const trigger = this.state.triggers[index];
    if (trigger === undefined) return false;
    this.state = {
      ...this.state,
      triggers: this.state.triggers.filter((_, itemIndex) => itemIndex !== index),
    };
    this.applyTrigger(trigger);
    return true;
  }

  private async run<Output>(
    method: string,
    args: unknown,
    fileId: string | null,
    mutates: boolean,
    action: () => Result<Output, AppError>,
  ): Promise<Result<Output, AppError>> {
    await this.loadState();
    this.record(method, args);
    const result = action();
    const triggered = this.applyMatchingTrigger(method, fileId);
    if (mutates || triggered) await this.saveState();
    return result;
  }

  getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = getFileRequestSchema.parse(input);
    return this.run('getFile', parsed, parsed.fileId, false, () => {
      const file = this.requireFile(parsed.fileId);
      return file.ok ? ok(metadataOf(file.value)) : file;
    });
  }

  listFiles(input: DriveListFilesRequest): Promise<Result<DriveFileList, AppError>> {
    const parsed = listFilesRequestSchema.parse(input);
    return this.run('listFiles', parsed, parsed.parentId, false, () => {
      const includeTrashed = parsed.includeTrashed ?? false;
      const pageSize = parsed.pageSize ?? 100;
      const start = parsed.pageToken === undefined ? 0 : Number(parsed.pageToken);
      const filtered = sortedFiles(this.state.files)
        .filter((file) => file.parents.includes(parsed.parentId))
        .filter((file) => includeTrashed || !file.trashed)
        .filter((file) => parsed.nameContains === undefined || nameContains(file.name, parsed.nameContains))
        .filter((file) => parsed.mimeType === undefined || file.mimeType === parsed.mimeType)
        .filter((file) => parsed.modifiedAfter === undefined || file.modifiedTime > parsed.modifiedAfter);
      const page = filtered.slice(start, start + pageSize);
      return ok({
        files: page.map(metadataOf),
        ...(start + pageSize >= filtered.length ? {} : { nextPageToken: String(start + pageSize) }),
      });
    });
  }

  download(input: DriveDownloadRequest): Promise<Result<DriveContent, AppError>> {
    const parsed = downloadRequestSchema.parse(input);
    return this.run('download', parsed, parsed.fileId, false, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      if (file.value.mimeType === DRIVE_DOC_MIME_TYPE || file.value.mimeType === DRIVE_FOLDER_MIME_TYPE) {
        return err(validation('Drive file is not downloadable'));
      }
      const revision = latestRevision(file.value);
      return revision === null
        ? err(providerError('Drive binary file has no revision'))
        : ok({ ...contentOf(revision), mimeType: 'application/octet-stream' });
    });
  }

  exportFile(input: DriveExportRequest): Promise<Result<DriveExport, AppError>> {
    const parsed = exportRequestSchema.parse(input);
    return this.run('exportFile', parsed, parsed.fileId, false, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      if (file.value.mimeType !== DRIVE_DOC_MIME_TYPE || file.value.docText === undefined) {
        return err(validation('Drive file is not exportable'));
      }
      return ok({ content: file.value.docText, mimeType: parsed.exportMimeType });
    });
  }

  createFile(input: DriveCreateFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = createFileRequestSchema.parse(input);
    return this.run('createFile', parsed, null, true, () => {
      if (parsed.mimeType === DRIVE_DOC_MIME_TYPE && parsed.contentBase64 !== undefined && parsed.sourceMimeType?.startsWith('text/') !== true) {
        return err(validation('Drive document conversion requires a text source MIME type'));
      }
      const modifiedTime = this.nextModifiedTime();
      const file: FakeDriveFile = {
        id: this.generatedFileId(),
        name: parsed.name,
        mimeType: parsed.mimeType,
        parents: this.canonicalIds(parsed.parents),
        trashed: false,
        explicitlyTrashed: false,
        shared: false,
        modifiedTime,
        ...(parsed.mimeType === DRIVE_FOLDER_MIME_TYPE
          ? { version: 1 }
          : parsed.mimeType === DRIVE_DOC_MIME_TYPE
          ? {
              docText: Buffer.from(parsed.contentBase64 ?? '', 'base64').toString('utf8'),
              version: 1,
            }
          : {
              revisions: [
                {
                  id: this.generatedRevisionId(),
                  mimeType: parsed.mimeType,
                  contentBase64: parsed.contentBase64 ?? '',
                  md5Checksum: md5Base64(parsed.contentBase64 ?? ''),
                  size: byteSize(parsed.contentBase64 ?? ''),
                  keepForever: false,
                  modifiedTime,
                },
              ],
            }),
      };
      this.appendFile(file);
      return ok(metadataOf(file));
    });
  }

  copyFile(input: DriveCopyFileRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = copyFileRequestSchema.parse(input);
    return this.run('copyFile', parsed, parsed.fileId, true, () => {
      const source = this.requireFile(parsed.fileId);
      if (!source.ok) return source;
      if (source.value.mimeType === DRIVE_FOLDER_MIME_TYPE) return err(validation('Drive folders cannot be copied'));
      const modifiedTime = this.nextModifiedTime();
      const copiedRevisions = source.value.revisions?.map((revision) => ({
        ...revision,
        id: this.generatedRevisionId(),
        keepForever: false,
        modifiedTime,
      }));
      const file: FakeDriveFile = {
        ...source.value,
        id: this.generatedFileId(),
        name: parsed.name ?? `Copy of ${source.value.name}`,
        parents: this.canonicalIds(parsed.parents),
        trashed: false,
        explicitlyTrashed: false,
        shared: false,
        modifiedTime,
        ...(copiedRevisions === undefined ? {} : { revisions: copiedRevisions }),
        ...(source.value.version === undefined ? {} : { version: source.value.version + 1 }),
      };
      this.appendFile(file);
      return ok(metadataOf(file));
    });
  }

  updateMetadata(input: DriveUpdateMetadataRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = updateMetadataRequestSchema.parse(input);
    return this.run('updateMetadata', parsed, parsed.fileId, true, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      if (
        file.value.mimeType === DRIVE_FOLDER_MIME_TYPE &&
        (parsed.addParents ?? []).some((parentId) => this.isDescendant(parentId, file.value.id))
      ) {
        return err(providerError('Drive refused to move a folder into its own descendant', { reason: 'folder_cycle' }));
      }
      const removed = new Set(this.canonicalIds(parsed.removeParents ?? []));
      const keptParents = file.value.parents.filter((parent) => !removed.has(parent));
      const nextParents = [...new Set([...keptParents, ...this.canonicalIds(parsed.addParents ?? [])])];
      const next: FakeDriveFile = {
        ...file.value,
        ...(parsed.name === undefined ? {} : { name: parsed.name }),
        ...(parsed.trashed === undefined
          ? {}
          : {
              trashed: parsed.trashed,
              explicitlyTrashed: parsed.trashed,
            }),
        parents: nextParents,
        modifiedTime: this.nextModifiedTime(),
      };
      this.replaceFile(next);
      return ok(metadataOf(next));
    });
  }

  uploadContent(input: DriveUploadContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = uploadContentRequestSchema.parse(input);
    return this.run('uploadContent', parsed, parsed.fileId, true, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      if (file.value.mimeType === DRIVE_DOC_MIME_TYPE || file.value.mimeType === DRIVE_FOLDER_MIME_TYPE) {
        return err(validation('Drive file cannot receive binary content'));
      }
      const next = this.appendRevision(file.value, parsed.contentBase64, parsed.mimeType);
      this.replaceFile(next);
      return ok(metadataOf(next));
    });
  }

  replaceDocContent(input: DriveReplaceDocContentRequest): Promise<Result<DriveFileMetadata, AppError>> {
    const parsed = replaceDocContentRequestSchema.parse(input);
    return this.run('replaceDocContent', parsed, parsed.fileId, true, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      if (file.value.mimeType !== DRIVE_DOC_MIME_TYPE) return err(validation('Drive file is not a Google Doc', { reason: 'wrong_target_kind' }));
      const next: FakeDriveFile = {
        ...file.value,
        docText: parsed.content,
        version: (file.value.version ?? 0) + 1,
        modifiedTime: this.nextModifiedTime(),
      };
      this.replaceFile(next);
      return ok(metadataOf(next));
    });
  }

  getRevision(input: DriveGetRevisionRequest): Promise<Result<DriveRevision, AppError>> {
    const parsed = revisionRequestSchema.parse(input);
    return this.run('getRevision', parsed, parsed.fileId, false, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      const revision = file.value.revisions?.find((item) => item.id === parsed.revisionId);
      return revision === undefined ? err(notFound('Drive revision not found')) : ok(revisionOf(revision));
    });
  }

  downloadRevision(input: DriveDownloadRevisionRequest): Promise<Result<DriveContent, AppError>> {
    const parsed = revisionDownloadRequestSchema.parse(input);
    return this.run('downloadRevision', parsed, parsed.fileId, false, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      if (file.value.mimeType === DRIVE_DOC_MIME_TYPE) return err(validation('Native Drive revisions are not downloadable'));
      const revision = file.value.revisions?.find((item) => item.id === parsed.revisionId);
      return revision === undefined ? err(notFound('Drive revision not found')) : ok(contentOf(revision));
    });
  }

  pinRevision(input: DrivePinRevisionRequest): Promise<Result<DriveRevision, AppError>> {
    const parsed = revisionRequestSchema.parse(input);
    return this.run('pinRevision', parsed, parsed.fileId, true, () => {
      const file = this.requireFile(parsed.fileId);
      if (!file.ok) return file;
      const revisions = file.value.revisions ?? [];
      const revision = revisions.find((item) => item.id === parsed.revisionId);
      if (revision === undefined) return err(notFound('Drive revision not found'));
      if (revisions.filter((item) => item.keepForever).length >= 200 && !revision.keepForever) {
        return err(providerError('Drive keepForever revision limit reached', { reason: 'pin_limit' }));
      }
      const pinned = { ...revision, keepForever: true };
      const nextRevisions = revisions.map((item) =>
        item.id === parsed.revisionId ? pinned : item,
      );
      const next = { ...file.value, revisions: nextRevisions };
      this.replaceFile(next);
      return ok(revisionOf(pinned));
    });
  }
}

export const createFakeDriveProvider = (options: FakeDriveProviderOptions = {}): FakeDriveProvider =>
  new FakeDriveProvider(options);
