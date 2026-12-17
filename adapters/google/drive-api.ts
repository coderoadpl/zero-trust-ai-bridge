import type { AppError, Result } from '#core/domain/index.js';

export const DRIVE_FOLDER_MIME_TYPE = 'application/vnd.google-apps.folder';
export const DRIVE_DOC_MIME_TYPE = 'application/vnd.google-apps.document';
export const DRIVE_SHEETS_MIME_TYPE = 'application/vnd.google-apps.spreadsheet';
export const DRIVE_SLIDES_MIME_TYPE = 'application/vnd.google-apps.presentation';
export const DRIVE_SHORTCUT_MIME_TYPE = 'application/vnd.google-apps.shortcut';

export interface DriveFileMetadata {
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
  md5Checksum?: string | undefined;
  size?: number | undefined;
  headRevisionId?: string | undefined;
  version?: number | undefined;
}

export interface DriveRevision {
  id: string;
  mimeType: string;
  md5Checksum: string;
  size: number;
  keepForever: boolean;
  modifiedTime: string;
}

export interface DriveContent {
  contentBase64: string;
  mimeType: string;
  md5Checksum: string;
  size: number;
}

export interface DriveExport {
  content: string;
  mimeType: string;
}

export interface DriveFileList {
  files: readonly DriveFileMetadata[];
  nextPageToken?: string | undefined;
}

export interface DriveGetFileRequest {
  fileId: string;
}

export interface DriveListFilesRequest {
  parentId: string;
  nameContains?: string | undefined;
  mimeType?: string | undefined;
  modifiedAfter?: string | undefined;
  pageSize?: number | undefined;
  pageToken?: string | undefined;
  includeTrashed?: boolean | undefined;
}

export interface DriveDownloadRequest {
  fileId: string;
  maxBytes?: number | undefined;
}

export interface DriveExportRequest {
  fileId: string;
  exportMimeType: string;
  maxBytes?: number | undefined;
}

export interface DriveCreateFileRequest {
  name: string;
  parents: readonly string[];
  mimeType: string;
  sourceMimeType?: string | undefined;
  contentBase64?: string | undefined;
}

export interface DriveCopyFileRequest {
  fileId: string;
  parents: readonly string[];
  name?: string | undefined;
}

export interface DriveUpdateMetadataRequest {
  fileId: string;
  name?: string | undefined;
  addParents?: readonly string[] | undefined;
  removeParents?: readonly string[] | undefined;
  trashed?: boolean | undefined;
}

export interface DriveUploadContentRequest {
  fileId: string;
  mimeType: string;
  contentBase64: string;
}

export interface DriveReplaceDocContentRequest {
  fileId: string;
  sourceMimeType: 'text/markdown' | 'text/html' | 'text/plain';
  content: string;
}

export interface DriveGetRevisionRequest {
  fileId: string;
  revisionId: string;
}

export interface DriveDownloadRevisionRequest {
  fileId: string;
  revisionId: string;
  maxBytes?: number | undefined;
}

export interface DrivePinRevisionRequest {
  fileId: string;
  revisionId: string;
}

export abstract class DriveApiPort {
  abstract getFile(input: DriveGetFileRequest): Promise<Result<DriveFileMetadata, AppError>>;
  abstract listFiles(input: DriveListFilesRequest): Promise<Result<DriveFileList, AppError>>;
  abstract download(input: DriveDownloadRequest): Promise<Result<DriveContent, AppError>>;
  abstract exportFile(input: DriveExportRequest): Promise<Result<DriveExport, AppError>>;
  abstract createFile(input: DriveCreateFileRequest): Promise<Result<DriveFileMetadata, AppError>>;
  abstract copyFile(input: DriveCopyFileRequest): Promise<Result<DriveFileMetadata, AppError>>;
  abstract updateMetadata(input: DriveUpdateMetadataRequest): Promise<Result<DriveFileMetadata, AppError>>;
  abstract uploadContent(input: DriveUploadContentRequest): Promise<Result<DriveFileMetadata, AppError>>;
  abstract replaceDocContent(input: DriveReplaceDocContentRequest): Promise<Result<DriveFileMetadata, AppError>>;
  abstract getRevision(input: DriveGetRevisionRequest): Promise<Result<DriveRevision, AppError>>;
  abstract downloadRevision(input: DriveDownloadRevisionRequest): Promise<Result<DriveContent, AppError>>;
  abstract pinRevision(input: DrivePinRevisionRequest): Promise<Result<DriveRevision, AppError>>;
}

export const driveApiFromUnknown = (client: unknown): Result<DriveApiPort, AppError> =>
  client instanceof DriveApiPort
    ? { ok: true, value: client }
    : { ok: false, error: { code: 'provider_error', message: 'Drive client is not connected' } };
