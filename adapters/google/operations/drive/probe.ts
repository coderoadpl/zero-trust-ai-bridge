import { err, ok, notFound, type AppError, type JsonObject, type Result } from '#core/domain/index.js';
import type { ProbeOutcome, ProviderCtx, ProviderProbePort, ProviderProbeResult } from '#core/server/index.js';

import { driveApiFromUnknown, type DriveApiPort } from '../../drive-api.js';
import { providerCallStatus } from '../../errors.js';

const ABSENT_FILE_ID = 'ztab-absent-drive-file';
const ABSENT_PARENT_ID = 'ztab-absent-drive-parent';

type DriveProbeRun = (api: DriveApiPort) => Promise<Result<unknown, AppError>>;

interface DriveProbeCall {
  method: string;
  request: JsonObject;
  run: DriveProbeRun;
}

export const DRIVE_PROBE_CALLS: Readonly<Record<string, DriveProbeCall>> = {
  'drive.files.list': {
    method: 'files.list',
    request: { pageSize: 1, parentId: ABSENT_PARENT_ID },
    run: (api) => api.listFiles({ parentId: ABSENT_PARENT_ID, pageSize: 1 }),
  },
  'drive.files.get': {
    method: 'files.get',
    request: { fileId: ABSENT_FILE_ID },
    run: (api) => api.getFile({ fileId: ABSENT_FILE_ID }),
  },
  'drive.files.readContent': {
    method: 'files.get',
    request: { fileId: ABSENT_FILE_ID, alt: 'media' },
    run: (api) => api.getFile({ fileId: ABSENT_FILE_ID }),
  },
  'drive.files.create': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' }),
  },
  'drive.files.copy': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' }),
  },
  'drive.files.updateContent': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' }),
  },
  'drive.files.replaceDocContent': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' }),
  },
  'drive.files.rename': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, name: 'ztab-scope-probe.txt' }),
  },
  'drive.files.move': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, addParents: ABSENT_PARENT_ID },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, addParents: [ABSENT_PARENT_ID] }),
  },
  'drive.files.trash': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, trashed: true },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, trashed: true }),
  },
  'drive.files.untrash': {
    method: 'files.update',
    request: { fileId: ABSENT_FILE_ID, trashed: false },
    run: (api) => api.updateMetadata({ fileId: ABSENT_FILE_ID, trashed: false }),
  },
};

const REJECTED_BUT_AUTHORISED: ReadonlySet<string> = new Set(['not_found', 'validation', 'conflict']);

const outcomeOf = (error: AppError, status: number | null): ProbeOutcome => {
  if (error.code === 'scope_missing') return 'scope_missing';
  if (REJECTED_BUT_AUTHORISED.has(error.code)) return 'granted';
  if (error.code === 'provider_error' && status !== null && status >= 400 && status < 500) return 'granted';
  return 'inconclusive';
};

const runDriveProbe = async (
  ctx: ProviderCtx,
  call: DriveProbeCall,
): Promise<Result<ProviderProbeResult, AppError>> => {
  return ctx.tokenSupplier.withProviderClient<ProviderProbeResult>('drive', async (client) => {
    const api = driveApiFromUnknown(client);
    if (!api.ok) return err(api.error);
    const quota = await ctx.quota.consumeOutboundCall();
    if (!quota.ok) return quota;
    const outcome = await call.run(api.value);
    const audited = await ctx.audit.providerCall({
      callKind: 'probe',
      request: { method: call.method, probe: call.request },
      response: outcome.ok ? { ok: true } : { error: { code: outcome.error.code, message: outcome.error.message } },
    });
    if (!audited.ok) return audited;
    if (outcome.ok) return ok({ outcome: 'granted', status: 200, errorCode: null });
    const status = providerCallStatus(outcome.error) ?? null;
    return ok({ outcome: outcomeOf(outcome.error, status), status, errorCode: outcome.error.code });
  });
};

export const driveProbePort: ProviderProbePort = {
  probe: (ctx, operationId) => {
    const call = Object.hasOwn(DRIVE_PROBE_CALLS, operationId) ? DRIVE_PROBE_CALLS[operationId] : undefined;
    return call === undefined ? Promise.resolve(err(notFound('No probe is defined for this operation'))) : runDriveProbe(ctx, call);
  },
};
