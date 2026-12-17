import { brokerCallMeta } from './broker/index.js';
import { DRIVE_OPERATION_PROVIDER_ID, driveFilesGetMeta, driveFilesListMeta, driveFilesReadContentMeta } from './drive/index.js';
import { gmailLabelsListMeta, gmailMessagesModifyMeta, gmailMessagesSendMeta } from './gmail/index.js';
import { httpRequestMeta } from './http/index.js';

const operationMetas = [
  gmailLabelsListMeta,
  gmailMessagesModifyMeta,
  gmailMessagesSendMeta,
  driveFilesListMeta,
  driveFilesGetMeta,
  driveFilesReadContentMeta,
  httpRequestMeta,
  brokerCallMeta,
] as const;

export const OPERATION_PROVIDER_IDS = new Set([
  ...operationMetas.map((meta) => meta.provider),
  DRIVE_OPERATION_PROVIDER_ID,
]);

const CONNECTION_PROVIDER_IDS: ReadonlySet<string> = new Set([
  ...operationMetas.filter((meta) => meta.custody === 'google').map((meta) => meta.provider),
  DRIVE_OPERATION_PROVIDER_ID,
]);

export const operationProviderId = (value: string): boolean => CONNECTION_PROVIDER_IDS.has(value);
