import {
  HOME_ASSISTANT_WEBSOCKET_OPERATION,
  approvalInvalid,
  approvalRequired,
  canonicalize,
  conflict,
  err,
  forbidden,
  jsonObjectSchema,
  ok,
  rateLimited,
  type Actor,
  type AppError,
  type Result,
} from '#core/domain/index.js';
import { websocketPendingSchema, websocketReceiptSchema, type WebsocketUpgradeInput } from '#core/contract/index.js';
import { cancelProject, createProject, getProject, proposeOperation, stopsAgentWrites, submitProject } from '#core/server/index.js';
import type { createWebsocketEgress, WebsocketEnd, WebsocketUpgrade } from '#adapters/http/websocket-egress.js';
import type { createWebsocketPermits } from '#adapters/http/operations/websocket.js';

import { logError } from './logger.js';

type Agent = Extract<Actor, { kind: 'agent' }>;

type SessionDeps = Parameters<typeof createProject>[0] & { releaseEnabled?: boolean | undefined };

const operationId = HOME_ASSISTANT_WEBSOCKET_OPERATION;

const readSubmission = async (
  deps: SessionDeps,
  actor: Agent,
  input: WebsocketUpgradeInput,
): Promise<Result<{ receipt: string; projectId: string; recordId: string; approvedAt: string; approvalId: string | null }, AppError>> => {
  const { projectId: previous, ...destination } = input;
  const ctx = { actor };
  let projectId: string;
  if (previous === undefined) {
    const created = await createProject(deps, ctx, { name: 'Home Assistant WebSocket session' });
    if (!created.ok) return created;
    projectId = created.value.project.id;
    const proposed = await proposeOperation(deps, ctx, projectId, { operationId, input: destination });
    if (!proposed.ok) {
      await cancelProject(deps, ctx, projectId);
      return proposed;
    }
    const submitted = await submitProject(deps, ctx, projectId);
    if (!submitted.ok) {
      await cancelProject(deps, ctx, projectId);
      return submitted;
    }
    if (submitted.value.awaiting === 'owner') return err(approvalRequired('WebSocket session awaits owner approval', { projectId, awaiting: 'owner' }));
  } else {
    projectId = previous;
  }
  const current = await getProject(deps, ctx, projectId);
  if (!current.ok) return current;
  const { project, operations } = current.value;
  const [record] = operations;
  if (operations.length !== 1 || record === undefined || record.operationId !== operationId || canonicalize(jsonObjectSchema.parse(record.input)) !== canonicalize(destination)) {
    return err(approvalInvalid('Project does not authorize this WebSocket destination'));
  }
  if (project.status === 'submitted') return err(approvalRequired('WebSocket session awaits owner approval', { projectId, awaiting: 'owner' }));
  if (project.status === 'executing' && record.status !== 'executed') {
    return err(conflict('WebSocket authorization is still executing', { projectId, awaiting: 'execution' }));
  }
  if (record.status !== 'executed') return err(record.error ?? approvalInvalid('Project did not authorize a WebSocket session'));
  const permit = websocketReceiptSchema.safeParse(record.result);
  if (!permit.success) return err(approvalInvalid('Project has no WebSocket authorization'));
  const approval = project.boundExecutionMode === 'auto' ? null : await deps.approvals.findByOperationRecordId(record.id);
  const approvedAt = project.boundExecutionMode === 'auto' ? project.submittedAt : approval?.decidedAt ?? null;
  if (approvedAt === null) return err(approvalInvalid('WebSocket authorization has no decision time'));
  return ok({ ...permit.data, projectId, recordId: record.id, approvedAt, approvalId: approval?.id ?? null });
};

const enabled = (deps: SessionDeps): boolean => deps.releaseEnabled === true && !stopsAgentWrites(deps.killSwitch);

const defaultEnd = (started: number, reason: string, code = 1011): WebsocketEnd => ({
  code, reason, durationMs: Date.now() - started, client: { frames: 0, bytes: 0, types: {} }, upstream: { frames: 0, bytes: 0, types: {} },
});

export const createWebsocketSessions = (options: {
  permits: ReturnType<typeof createWebsocketPermits>;
  connect: ReturnType<typeof createWebsocketEgress>;
  perCredential: number;
  total: number;
}) => {
  const counts = new Map<string, number>();
  const active = new Set<() => void>();
  const finalizers = new Set<Promise<void>>();
  const shutdown = new AbortController();
  let total = 0;
  let shuttingDown = false;

  const open = async (deps: SessionDeps, actor: Agent, input: WebsocketUpgradeInput, upgrade: WebsocketUpgrade): Promise<Result<void, AppError>> => {
    const disabled = (): boolean => !enabled(deps) || shuttingDown;
    const signal = AbortSignal.any([upgrade.signal, shutdown.signal]);
    const abandoned = (): boolean => signal.aborted || disabled();
    if (disabled()) return err(forbidden('WebSocket sessions are disabled'));
    const credentialId = actor.credential.id;
    if (total >= options.total || (counts.get(credentialId) ?? 0) >= options.perCredential) return err(rateLimited('WebSocket session limit exceeded'));
    total++;
    counts.set(credentialId, (counts.get(credentialId) ?? 0) + 1);
    let finalizedSession = (): void => {};
    const finalized = new Promise<void>((resolve) => { finalizedSession = resolve; });
    finalizers.add(finalized);
    void finalized.then(() => finalizers.delete(finalized));
    let cleanup = (): void => {};
    let done = false;
    let handedOff = false;
    const stop = (): void => { cleanup(); };
    const release = (): boolean => {
      if (done) return false;
      done = true;
      active.delete(stop);
      total--;
      const remaining = (counts.get(credentialId) ?? 1) - 1;
      if (remaining === 0) counts.delete(credentialId);
      else counts.set(credentialId, remaining);
      return true;
    };
    try {
      const grant = actor.credential.grants.find((item) => item.operationId === operationId);
      if (grant === undefined) return err(forbidden('WebSocket operation is not granted'));
      let submitted = await readSubmission(deps, actor, input);
      for (let attempt = 0; attempt < 20 && !submitted.ok && submitted.error.code === 'conflict' && !abandoned(); attempt++) {
        const pending = websocketPendingSchema.safeParse(submitted.error.details);
        if (!pending.success || pending.data.awaiting !== 'execution') break;
        await new Promise((resolve) => setTimeout(resolve, 25));
        submitted = await readSubmission(deps, actor, { ...input, projectId: pending.data.projectId });
      }
      if (!submitted.ok) return submitted;
      if (abandoned()) return err(conflict('WebSocket upgrade ended'));
      const permit = options.permits.claim(submitted.value.receipt);
      if (!permit.ok) return permit;
      const { secretId, configVersion, origin, path } = permit.value;
      const { projectId, recordId, approvedAt, approvalId } = submitted.value;
      const sessionId = deps.ids.nextId();
      const started = Date.now();
      const subject = { credentialId, secretId, projectId, operationRecordId: recordId };
      const authorized = async (version?: number): Promise<boolean> => {
        if (disabled()) return false;
        const [credential, state] = await Promise.all([deps.credentials.findById(credentialId), deps.secrets.findById(secretId)]);
        const now = Date.parse(deps.clock.nowIso());
        if (credential === null || credential.revokedAt !== null || (credential.expiresAt !== null && Date.parse(credential.expiresAt) <= now) ||
          state === null || state.secret.revokedAt !== null || state.secret.configVersion !== configVersion) return false;
        if (version === undefined) return true;
        const selected = state.versions.find((entry) => entry.version === version);
        return selected !== undefined && selected.destroyedAt === null && (selected.usableUntil === null || Date.parse(selected.usableUntil) > now);
      };
      const audit = async (action: 'websocket.opened' | 'websocket.closed', payload: unknown): Promise<void> => {
        await deps.auditEvents.append({
          id: deps.ids.nextId(), at: deps.clock.nowIso(), actor: { kind: 'agent', credentialId }, action, subject, callKind: null,
          payload: jsonObjectSchema.parse({ sessionId, origin, path, approval: actor.credential.executionMode, approvalId, detail: payload }),
        });
      };
      const ended = (end: WebsocketEnd): void => {
        if (!release()) return;
        signal.removeEventListener('abort', stop);
        void audit('websocket.closed', end).catch(() => {
          logError({ level: 'error', event: 'websocket.audit_failed' });
        }).finally(finalizedSession);
      };
      if (!(await authorized())) return err(forbidden('WebSocket authorization ended'));
      const connected = await options.connect(permit.value, { approvedAt, nowIso: deps.clock.nowIso() }, signal);
      if (!connected.ok) {
        const details = connected.error.details;
        const reason = typeof details === 'object' && details !== null && 'reason' in details && details.reason === 'auth_invalid' ? 'auth_invalid' : connected.error.code;
        await audit('websocket.closed', defaultEnd(started, reason));
        return connected;
      }
      const live = (): Promise<boolean> => authorized(connected.value.version);
      try {
        if (abandoned() || !(await live()) || abandoned()) {
          await connected.value.cancel();
          return err(forbidden('WebSocket authorization ended'));
        }
        await audit('websocket.opened', { configVersion });
      } catch (cause) {
        await connected.value.cancel();
        throw cause;
      }
      cleanup = () => {
        void connected.value.cancel().then(() => { ended(defaultEnd(started, 'upgrade_ended')); });
      };
      active.add(stop);
      signal.addEventListener('abort', stop, { once: true });
      handedOff = true;
      if (abandoned()) {
        stop();
        return err(conflict('WebSocket upgrade ended'));
      }
      upgrade.accept((client) => {
        signal.removeEventListener('abort', stop);
        const close = connected.value.relay(client, { allows: grant.messageTypes, live, ended });
        cleanup = () => { close(1001, 'server_shutdown'); };
      });
      return ok(undefined);
    } finally {
      if (!handedOff && release()) finalizedSession();
    }
  };
  return {
    open,
    close: async (): Promise<void> => {
      shuttingDown = true;
      shutdown.abort();
      for (const stop of active) stop();
      await Promise.all(finalizers);
    },
  };
};
