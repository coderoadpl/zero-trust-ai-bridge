import { err, ok, notFound, type AppError, type JsonValue, type OperationMeta, type Result } from '#core/domain/index.js';
import {
  gmailDraftsCreateMeta,
  gmailLabelsCreateMeta,
  gmailLabelsListMeta,
  gmailMessagesGetMeta,
  gmailMessagesListMeta,
  gmailMessagesModifyMeta,
  gmailMessagesSendMeta,
  gmailMessagesTrashMeta,
  gmailMessagesUntrashMeta,
  gmailThreadsGetMeta,
  gmailThreadsModifyMeta,
} from '#core/domain/operations/gmail/index.js';
import type { ProbeOutcome, ProviderCtx, ProviderProbePort, ProviderProbeResult } from '#core/server/index.js';

import { providerCallStatus } from './errors.js';
import { googleCall, type GmailRun } from './operations/gmail/common.js';
import { driveProbePort } from './operations/drive/probe.js';

const ABSENT_MESSAGE_ID = '0000000000000000';
const ABSENT_THREAD_ID = '0000000000000001';
const SYSTEM_LABEL_NAME = 'INBOX';

type ProbeCall = (ctx: ProviderCtx) => Promise<Result<JsonValue, AppError>>;

const probeCall = (
  meta: OperationMeta,
  method: string,
  request: JsonValue,
  run: GmailRun,
): readonly [string, ProbeCall] => [
  meta.id,
  (ctx) => googleCall(ctx, { callKind: 'probe', method, idempotent: meta.idempotent }, { probe: request }, run),
];

export const GMAIL_PROBE_CALLS: Readonly<Record<string, ProbeCall>> = Object.fromEntries([
  probeCall(gmailLabelsListMeta, 'labels.list', {}, (api) => api.listLabels({})),
  probeCall(gmailMessagesListMeta, 'messages.list', { maxResults: 1 }, (api) => api.listMessages({ maxResults: 1 })),
  probeCall(gmailMessagesGetMeta, 'messages.get', { id: ABSENT_MESSAGE_ID }, (api) =>
    api.getMessage({ id: ABSENT_MESSAGE_ID, format: 'metadata' }),
  ),
  probeCall(gmailThreadsGetMeta, 'threads.get', { id: ABSENT_THREAD_ID }, (api) =>
    api.getThread({ id: ABSENT_THREAD_ID, format: 'metadata' }),
  ),
  probeCall(gmailMessagesModifyMeta, 'messages.modify', { id: ABSENT_MESSAGE_ID }, (api) =>
    api.modifyMessage({ id: ABSENT_MESSAGE_ID, addLabelIds: [], removeLabelIds: [] }),
  ),
  probeCall(gmailThreadsModifyMeta, 'threads.modify', { id: ABSENT_THREAD_ID }, (api) =>
    api.modifyThread({ id: ABSENT_THREAD_ID, addLabelIds: [], removeLabelIds: [] }),
  ),
  probeCall(gmailLabelsCreateMeta, 'labels.create', { name: SYSTEM_LABEL_NAME }, (api) =>
    api.createLabel({ name: SYSTEM_LABEL_NAME }),
  ),
  probeCall(gmailDraftsCreateMeta, 'drafts.create', { threadId: ABSENT_THREAD_ID }, (api) =>
    api.createDraft({ to: [], subject: '', body: '', threadId: ABSENT_THREAD_ID }),
  ),
  probeCall(gmailMessagesSendMeta, 'messages.send', { to: [] }, (api) =>
    api.sendMessage({ to: [], subject: '', body: '' }),
  ),
  probeCall(gmailMessagesTrashMeta, 'messages.trash', { id: ABSENT_MESSAGE_ID }, (api) =>
    api.trashMessage({ id: ABSENT_MESSAGE_ID }),
  ),
  probeCall(gmailMessagesUntrashMeta, 'messages.untrash', { id: ABSENT_MESSAGE_ID }, (api) =>
    api.untrashMessage({ id: ABSENT_MESSAGE_ID }),
  ),
]);

const REJECTED_BUT_AUTHORISED: ReadonlySet<string> = new Set(['not_found', 'validation', 'conflict']);

const outcomeOf = (error: AppError, status: number | null): ProbeOutcome => {
  if (error.code === 'scope_missing') return 'scope_missing';
  if (REJECTED_BUT_AUTHORISED.has(error.code)) return 'granted';
  if (error.code === 'provider_error' && status !== null && status >= 400 && status < 500) return 'granted';
  return 'inconclusive';
};

export const gmailProbePort: ProviderProbePort = {
  probe: async (ctx, operationId): Promise<Result<ProviderProbeResult, AppError>> => {
    const call = Object.hasOwn(GMAIL_PROBE_CALLS, operationId) ? GMAIL_PROBE_CALLS[operationId] : undefined;
    if (call === undefined) return err(notFound('No probe is defined for this operation'));
    const outcome = await call(ctx);
    if (outcome.ok) return ok({ outcome: 'granted', status: 200, errorCode: null });
    const status = providerCallStatus(outcome.error) ?? null;
    return ok({ outcome: outcomeOf(outcome.error, status), status, errorCode: outcome.error.code });
  },
};

export const googleProbePort: ProviderProbePort = {
  probe: async (ctx, operationId) => {
    if (operationId.startsWith('drive.')) return driveProbePort.probe(ctx, operationId);
    return gmailProbePort.probe(ctx, operationId);
  },
};
