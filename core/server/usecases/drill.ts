import type { AuditCheckpoint, AuditVerifyOutput, CheckpointExportInput, DrillControlInput, DrillControlOutput } from '#core/contract/index.js';
import { conflict, err, internal, ok, type AppError, type Result } from '#core/domain/index.js';

import { authorizeOwner, type UseCaseContext } from '../authorize.js';
import type { LedgerRepositories, RestoreDrillPort } from '../ports.js';

interface DrillDeps {
  restoreDrill?: RestoreDrillPort;
  auditEvents: LedgerRepositories['auditEvents'];
}

const drillPort = (deps: DrillDeps): Result<RestoreDrillPort, AppError> =>
  deps.restoreDrill === undefined ? err(internal('Restore drill support is not available')) : ok(deps.restoreDrill);

export const exportCheckpoint = async (deps: DrillDeps, ctx: UseCaseContext, input: CheckpointExportInput): Promise<Result<AuditCheckpoint, AppError>> => {
  const allowed = authorizeOwner(ctx, 'ops:manage');
  if (!allowed.ok) return allowed;
  const port = drillPort(deps);
  if (!port.ok) return port;
  const backup = await port.value.readVerifiedBackup(input.directory);
  if (!backup.ok) return backup;
  const { auditHead, createdAt, masterKeyKid } = backup.value.manifest;
  return ok({ anchor: auditHead, createdAt, masterKeyKid });
};

export const checkDrillControl = async (deps: DrillDeps, ctx: UseCaseContext, input: DrillControlInput): Promise<Result<DrillControlOutput, AppError>> => {
  const allowed = authorizeOwner(ctx, 'ops:manage');
  if (!allowed.ok) return allowed;
  const port = drillPort(deps);
  if (!port.ok) return port;
  return (await port.value.matchesControl(input.sha256)) ? ok({ matched: true }) : err(conflict('Restore control does not match'));
};

export const verifyCheckpoint = async (deps: DrillDeps, ctx: UseCaseContext, checkpoint: AuditCheckpoint): Promise<Result<AuditVerifyOutput, AppError>> => {
  const allowed = authorizeOwner(ctx, 'ops:manage');
  if (!allowed.ok) return allowed;
  const port = drillPort(deps);
  if (!port.ok) return port;
  const keyMismatch = () => err(conflict('Checkpoint key id does not match the restored key'));
  if (port.value.masterKeyKid() !== checkpoint.masterKeyKid) return keyMismatch();
  const head = await deps.auditEvents.verifyChain();
  if (!head.ok) return head;
  const mismatch = () => err(conflict('Restored audit chain does not match the checkpoint'));
  if (checkpoint.anchor.seq > head.value.seq) return mismatch();
  const row = await deps.auditEvents.findBySeq(checkpoint.anchor.seq);
  const backups = await deps.auditEvents.list({
    action: 'backup.created',
    throughSeq: checkpoint.anchor.seq,
    newestFirst: true,
    limit: 1,
    omitPayloads: true,
  });
  const [backup] = backups
    .filter((event) => event.seq <= checkpoint.anchor.seq && event.action === 'backup.created')
    .toSorted((left, right) => right.seq - left.seq);
  const recorded = backup !== undefined && Date.parse(backup.at) === Date.parse(checkpoint.createdAt);
  if (port.value.masterKeyKid() !== checkpoint.masterKeyKid) return keyMismatch();
  return row?.hash === checkpoint.anchor.hash && recorded ? head : mismatch();
};
