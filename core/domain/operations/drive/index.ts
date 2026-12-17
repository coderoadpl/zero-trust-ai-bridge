import { withCustody } from '../../operation.js';
import {
  driveFilesCopyMeta as filesCopyMeta,
  driveFilesCreateMeta as filesCreateMeta,
  driveFilesMoveMeta as filesMoveMeta,
  driveFilesRenameMeta as filesRenameMeta,
  driveFilesReplaceDocContentMeta as filesReplaceDocContentMeta,
  driveFilesTrashMeta as filesTrashMeta,
  driveFilesUntrashMeta as filesUntrashMeta,
  driveFilesUpdateContentMeta as filesUpdateContentMeta,
} from './files-metadata.meta.js';
import {
  driveFilesGetMeta as filesGetMeta,
  driveFilesListMeta as filesListMeta,
  driveFilesReadContentMeta as filesReadContentMeta,
} from './files-read.meta.js';

export const DRIVE_OPERATION_PROVIDER_ID = 'drive';

const custodied = withCustody('google');

export const driveFilesGetMeta = custodied(filesGetMeta);
export const driveFilesListMeta = custodied(filesListMeta);
export const driveFilesReadContentMeta = custodied(filesReadContentMeta);
export const driveFilesCopyMeta = custodied(filesCopyMeta);
export const driveFilesCreateMeta = custodied(filesCreateMeta);
export const driveFilesReplaceDocContentMeta = custodied(filesReplaceDocContentMeta);
export const driveFilesUpdateContentMeta = custodied(filesUpdateContentMeta);
export const driveFilesMoveMeta = custodied(filesMoveMeta);
export const driveFilesRenameMeta = custodied(filesRenameMeta);
export const driveFilesTrashMeta = custodied(filesTrashMeta);
export const driveFilesUntrashMeta = custodied(filesUntrashMeta);
