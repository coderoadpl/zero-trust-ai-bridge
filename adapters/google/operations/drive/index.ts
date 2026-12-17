import type { OperationDescriptor } from '#core/server/index.js';
import {
  driveFilesCopyMeta,
  driveFilesCreateMeta,
  driveFilesGetMeta,
  driveFilesListMeta,
  driveFilesMoveMeta,
  driveFilesReadContentMeta,
  driveFilesRenameMeta,
  driveFilesReplaceDocContentMeta,
  driveFilesTrashMeta,
  driveFilesUntrashMeta,
  driveFilesUpdateContentMeta,
} from '#core/domain/operations/drive/index.js';

import {
  createDriveFileMetadataHandlers,
  type DriveOperationLimits,
} from './files-metadata.js';
import {
  createDriveFilesReadContentHandlers,
  driveFilesGetHandlers,
  driveFilesListHandlers,
} from './files-read.js';

export const createDriveOperationDescriptors = (limits: DriveOperationLimits): readonly OperationDescriptor[] => {
  const handlers = createDriveFileMetadataHandlers(limits);
  const readContentHandlers = createDriveFilesReadContentHandlers({ maxContentBytes: limits.maxContentBytes });
  return [
    { meta: driveFilesListMeta, handlers: driveFilesListHandlers },
    { meta: driveFilesGetMeta, handlers: driveFilesGetHandlers },
    { meta: driveFilesReadContentMeta, handlers: readContentHandlers },
    { meta: driveFilesCreateMeta, handlers: handlers.driveFilesCreateHandlers },
    { meta: driveFilesCopyMeta, handlers: handlers.driveFilesCopyHandlers },
    { meta: driveFilesUpdateContentMeta, handlers: handlers.driveFilesUpdateContentHandlers },
    { meta: driveFilesReplaceDocContentMeta, handlers: handlers.driveFilesReplaceDocContentHandlers },
    { meta: driveFilesRenameMeta, handlers: handlers.driveFilesRenameHandlers },
    { meta: driveFilesMoveMeta, handlers: handlers.driveFilesMoveHandlers },
    { meta: driveFilesTrashMeta, handlers: handlers.driveFilesTrashHandlers },
    { meta: driveFilesUntrashMeta, handlers: handlers.driveFilesUntrashHandlers },
  ];
};
