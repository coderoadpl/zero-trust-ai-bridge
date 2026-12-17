import { isTransientReadError, liveWait, type createApiClient } from '#core/client/index.js';
import type { ProjectGetOutput } from '#core/contract/index.js';
import { appError, conflict, err, interrupted, ok, type AppError, type Result } from '#core/domain/index.js';

type ApiClient = ReturnType<typeof createApiClient>;

export type StreamPrincipal = 'agent' | 'owner';

export interface ProjectWaitIo {
  principal: StreamPrincipal;
  msPerSecond?: number | undefined;
  signal?: AbortSignal | undefined;
}

const terminalProjectStatuses: ReadonlySet<string> = new Set([
  'executed',
  'partially_failed',
  'failed',
  'undone',
  'partially_undone',
  'cancelled',
  'expired',
  'rejected',
]);

const projectPollDelayMs = (attempt: number): number => Math.min(5000, Math.ceil(1000 * 1.5 ** attempt));

export const ownerWaitLine = (kind: 'project' | 'release', id: string): string => `ztab: waiting for the owner to approve ${kind} ${id}`;

export const eventsOf =
  (api: ApiClient, principal: StreamPrincipal) =>
  (signal: AbortSignal): ReturnType<ApiClient['agentEvents']> =>
    principal === 'owner' ? api.ownerEvents(signal) : api.agentEvents(signal);

export const followEvents = async (
  open: ReturnType<typeof eventsOf>,
  signal: AbortSignal,
  write: (line: string) => void,
): Promise<Result<void, AppError>> => {
  const opened = await open(signal);
  if (!opened.ok) return signal.aborted ? ok(undefined) : opened;
  for await (const event of opened.value) {
    write(JSON.stringify({ name: event.name, data: event.data }));
    if (event.name === 'end') return ok(undefined);
  }
  return signal.aborted ? ok(undefined) : err(appError('internal', 'The event stream ended without an end frame', { reason: 'stream_dropped' }));
};

export const waitForProject = async (api: ApiClient, id: string, timeoutSeconds: number, io: ProjectWaitIo): Promise<Result<ProjectGetOutput, AppError>> => {
  const outcome = await liveWait({
    open: eventsOf(api, io.principal),
    read: () => api.projectGet(id),
    settled: (read) => (read.ok ? terminalProjectStatuses.has(read.value.project.status) : !isTransientReadError(read.error)),
    concerns: (event) => event.name === 'project.status' && event.data.projectId === id,
    timeoutMs: timeoutSeconds * 1000,
    pollDelayMs: projectPollDelayMs,
    msPerSecond: io.msPerSecond,
    signal: io.signal,
  });
  if (outcome.kind === 'aborted') return err(interrupted('Interrupted while waiting for the project', { projectId: id }));
  if (outcome.kind === 'settled' || !outcome.read.ok) return outcome.read;
  const { status } = outcome.read.value.project;
  return err(
    conflict('Timed out waiting for project to reach a terminal status', {
      projectId: id,
      status,
      awaiting: status === 'submitted' ? 'owner' : null,
    }),
  );
};
