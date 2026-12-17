import type { BackupCreateOutput, BackupListOutput } from '#core/contract/index.js';
import type { AppError, Result } from '#core/domain/index.js';

import { authorizeOwner, type UseCaseContext } from '../authorize.js';
import type { BackupPort, Clock } from '../ports.js';

interface BackupDeps {
  backups: BackupPort;
  clock: Clock;
}

export const createBackup = async (
  deps: BackupDeps,
  ctx: UseCaseContext,
): Promise<Result<BackupCreateOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'ops:manage');
  if (!owner.ok) return owner;
  return deps.backups.create({ actor: owner.value, nowIso: deps.clock.nowIso() });
};

export const listBackups = async (
  deps: Pick<BackupDeps, 'backups'>,
  ctx: UseCaseContext,
): Promise<Result<BackupListOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'ops:manage');
  if (!owner.ok) return owner;
  return deps.backups.list();
};
