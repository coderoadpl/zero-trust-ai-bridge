import type { StreamEvent } from '#core/contract/index.js';
import {
  err,
  eventsDisabled,
  eventStreamKillSwitch,
  ok,
  statusEventVisibleTo,
  streamAdmission,
  streamTickOutcome,
  type Actor,
  type AppError,
  type EventAudience,
  type EventStreamEndReason,
  type EventStreamLimits,
  type Result,
} from '#core/domain/index.js';

import { authorize, type UseCaseContext } from '../authorize.js';
import { stopsAgentEventStreams, type KillSwitch } from '../kill-switch.js';
import type { Clock, EventBusPort, TimerPort } from '../ports.js';

export interface EventStreamDeps {
  clock: Clock;
  eventBus: EventBusPort;
  eventsEnabled: boolean;
  eventStreamLimits: EventStreamLimits;
  killSwitch: KillSwitch;
  releaseEnabled: boolean;
  timer: TimerPort;
}

export interface EventStreamSink {
  write: (frame: StreamEvent) => boolean;
  close: () => void;
}

type EventStreamScope = EventAudience['scope'];

interface EventStreamRequest {
  scope: EventStreamScope;
  principalValid: () => Promise<boolean>;
  sink: EventStreamSink;
}

export interface OpenEventStream {
  cancel: () => void;
}

const CAPABILITY_BY_SCOPE = { agent: 'event:subscribe', owner: 'event:watch' } as const;

const principalKey = (actor: Actor): string => {
  if (actor.kind === 'agent') return `credential:${actor.credential.id}`;
  if (actor.kind === 'owner') return actor.authId === null ? 'owner' : `owner:${actor.authId}`;
  return 'system';
};

const audienceOf = (actor: Actor, releaseEnabled: boolean): EventAudience =>
  actor.kind === 'agent' ? { scope: 'agent', credentialId: actor.credential.id, releaseEnabled } : { scope: 'owner' };

const secondsBetween = (fromIso: string, toIso: string): number => (Date.parse(toIso) - Date.parse(fromIso)) / 1000;

const confirmed = async (check: () => Promise<boolean>): Promise<boolean> => {
  try {
    return await check();
  } catch {
    return false;
  }
};

const startStream = (deps: EventStreamDeps, audience: EventAudience, principal: string, request: EventStreamRequest): OpenEventStream => {
  const { heartbeatSeconds, idleSeconds } = deps.eventStreamLimits;
  let open = true;
  let ticking = false;
  let lastActivityAt = deps.clock.nowIso();
  let subscription: { close: () => void } | null = null;
  let heartbeat: { cancel: () => void } | null = null;
  const isOpen = (): boolean => open;

  const stop = (): void => {
    open = false;
    subscription?.close();
    heartbeat?.cancel();
  };

  const write = (frame: StreamEvent): void => {
    if (open && !request.sink.write(frame)) stop();
  };

  const end = (reason: EventStreamEndReason): void => {
    write({ name: 'end', data: { reason } });
    if (!open) return;
    stop();
    request.sink.close();
  };

  const tick = async (): Promise<void> => {
    if (!open || ticking) return;
    ticking = true;
    try {
      const principalValid = await confirmed(request.principalValid);
      if (!isOpen()) return;
      const outcome = streamTickOutcome(
        { principalValid, secondsSinceLastStatusEvent: secondsBetween(lastActivityAt, deps.clock.nowIso()) },
        deps.eventStreamLimits,
      );
      if (outcome.kind === 'end') end(outcome.reason);
      else write({ name: 'heartbeat', data: {} });
    } finally {
      ticking = false;
    }
  };

  subscription = deps.eventBus.subscribe({
    principal,
    deliver: (event) => {
      if (!open || !statusEventVisibleTo(event, audience)) return;
      lastActivityAt = deps.clock.nowIso();
      write(event);
    },
    shutdown: () => {
      if (open) end('shutdown');
    },
  });
  write({ name: 'ready', data: { scope: audience.scope, heartbeatSeconds, idleSeconds } });
  if (isOpen()) {
    heartbeat = deps.timer.every(heartbeatSeconds * 1000, () => {
      void tick();
    });
  }
  return { cancel: stop };
};

type AdmissionDeps = Pick<EventStreamDeps, 'eventBus' | 'eventsEnabled' | 'eventStreamLimits' | 'killSwitch'>;

const admitAuthorizedActor = (deps: AdmissionDeps, actor: Actor): Result<void, AppError> => {
  if (!deps.eventsEnabled) return err(eventsDisabled());
  if (actor.kind === 'agent' && stopsAgentEventStreams(deps.killSwitch)) return err(eventStreamKillSwitch());
  const refused = streamAdmission(deps.eventBus.openStreams(principalKey(actor)), deps.eventStreamLimits);
  return refused === null ? ok(undefined) : err(refused);
};

export const admitEventStream = (deps: AdmissionDeps, ctx: UseCaseContext, scope: EventStreamScope): Result<void, AppError> => {
  const allowed = authorize(ctx, CAPABILITY_BY_SCOPE[scope]);
  if (!allowed.ok) return allowed;
  return admitAuthorizedActor(deps, ctx.actor);
};

export const openEventStream = (deps: EventStreamDeps, ctx: UseCaseContext, request: EventStreamRequest): Result<OpenEventStream, AppError> => {
  const allowed = authorize(ctx, CAPABILITY_BY_SCOPE[request.scope]);
  if (!allowed.ok) return allowed;
  const admitted = admitAuthorizedActor(deps, ctx.actor);
  if (!admitted.ok) return admitted;
  return ok(startStream(deps, audienceOf(ctx.actor, deps.releaseEnabled), principalKey(ctx.actor), request));
};
