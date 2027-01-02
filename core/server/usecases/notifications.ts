import type { NotificationCounts, NotificationEvent, NotificationTestOutput } from '#core/contract/index.js';
import { err, internal, isProjectExpiredAt, ok, validation, type AppError, type Project, type Result } from '#core/domain/index.js';

import { authorizeOwner, type UseCaseContext } from '../authorize.js';
import type { Clock, LedgerRepositories, NotifierPort, OperationRecordPlaintext } from '../ports.js';

type CountedOperation = Pick<OperationRecordPlaintext, 'kind' | 'status'>;

const notificationCounts = (operations: readonly CountedOperation[]): NotificationCounts => {
  const writes = operations.filter((operation) => operation.kind === 'write');
  return {
    items: writes.length,
    awaitingApproval: writes.filter((operation) => operation.status === 'proposed').length,
    failed: writes.filter((operation) => operation.status === 'failed').length,
  };
};

export const awaitingApprovalEvent = (
  project: Pick<Project, 'id' | 'connectionId' | 'status'>,
  operations: readonly CountedOperation[],
): NotificationEvent | null => {
  const counts = notificationCounts(operations);
  if (project.status !== 'submitted' || counts.awaitingApproval === 0) return null;
  return { event: 'project.awaiting_approval', projectId: project.id, connectionId: project.connectionId, counts, status: 'submitted' };
};

export const executionFailedEvent = (
  project: Pick<Project, 'id' | 'connectionId' | 'status'>,
  operations: readonly CountedOperation[],
): NotificationEvent | null =>
  project.status === 'failed' || project.status === 'partially_failed'
    ? {
        event: 'project.execution_failed',
        projectId: project.id,
        connectionId: project.connectionId,
        counts: notificationCounts(operations),
        status: project.status,
      }
    : null;

export const sendTestNotification = async (
  deps: { notifier: NotifierPort },
  ctx: UseCaseContext,
): Promise<Result<NotificationTestOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'ops:manage');
  if (!owner.ok) return owner;
  if (!deps.notifier.enabled) {
    return err(validation('Notifications are off: set ZTAB_NOTIFY_WEBHOOK_URL', { reason: 'notifications_off' }));
  }
  const queued = await deps.notifier.enqueue({ event: 'test' });
  if (queued === null) return err(internal('Test notification could not be enqueued'));
  return ok({ deliveryId: queued.deliveryId, event: 'test' });
};

export const reconcileAwaitingApprovalNotifications = async (deps: {
  clock: Clock;
  notifier: NotifierPort;
  projects: Pick<LedgerRepositories['projects'], 'list'>;
  operationRecords: Pick<LedgerRepositories['operationRecords'], 'listByProjectId'>;
}): Promise<number> => {
  if (!deps.notifier.enabled) return 0;
  let enqueued = 0;
  for (const project of await deps.projects.list()) {
    if (project.status !== 'submitted' || isProjectExpiredAt(project.expiresAt, deps.clock.nowIso())) continue;
    const event = awaitingApprovalEvent(project, await deps.operationRecords.listByProjectId(project.id));
    if (event !== null && (await deps.notifier.enqueue(event)) !== null) enqueued += 1;
  }
  return enqueued;
};
