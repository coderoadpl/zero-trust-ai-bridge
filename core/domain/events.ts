import { z } from 'zod';

import { appError, type AppError } from './errors.js';
import { uuidSchema } from './primitives.js';
import { projectStatusSchema, type Project } from './project.js';
import { ReleaseStatusSchema, type SecretRelease } from './release.js';

export const ProjectStatusEventDataSchema = z.strictObject({
  projectId: uuidSchema,
  credentialId: uuidSchema,
  status: projectStatusSchema,
});

export const ReleaseStatusEventDataSchema = z.strictObject({
  releaseId: uuidSchema,
  credentialId: uuidSchema,
  status: ReleaseStatusSchema,
});

type ProjectStatusEventData = z.infer<typeof ProjectStatusEventDataSchema>;

type ReleaseStatusEventData = z.infer<typeof ReleaseStatusEventDataSchema>;

export type StatusEvent =
  | { name: 'project.status'; data: ProjectStatusEventData }
  | { name: 'release.status'; data: ReleaseStatusEventData };

export const projectStatusEvent = (project: Pick<Project, 'id' | 'credentialId' | 'status'>): StatusEvent => ({
  name: 'project.status',
  data: { projectId: project.id, credentialId: project.credentialId, status: project.status },
});

export const releaseStatusEvent = (release: Pick<SecretRelease, 'id' | 'credentialId' | 'status'>): StatusEvent => ({
  name: 'release.status',
  data: { releaseId: release.id, credentialId: release.credentialId, status: release.status },
});

export const EVENT_STREAM_SCOPES = ['agent', 'owner'] as const;

export type EventAudience = { scope: 'owner' } | { scope: 'agent'; credentialId: string; releaseEnabled: boolean };

export const statusEventVisibleTo = (event: StatusEvent, audience: EventAudience): boolean => {
  if (audience.scope === 'owner') return true;
  if (event.data.credentialId !== audience.credentialId) return false;
  return event.name === 'project.status' || audience.releaseEnabled;
};

export const EVENT_STREAM_END_REASONS = ['idle', 'shutdown', 'revoked'] as const;

export type EventStreamEndReason = (typeof EVENT_STREAM_END_REASONS)[number];

export interface EventStreamLimits {
  heartbeatSeconds: number;
  idleSeconds: number;
  maxPerCredential: number;
  maxStreams: number;
}

interface EventStreamTickFacts {
  principalValid: boolean;
  secondsSinceLastStatusEvent: number;
}

type EventStreamTickOutcome = { kind: 'heartbeat' } | { kind: 'end'; reason: Exclude<EventStreamEndReason, 'shutdown'> };

export const streamTickOutcome = (facts: EventStreamTickFacts, limits: Pick<EventStreamLimits, 'idleSeconds'>): EventStreamTickOutcome => {
  if (!facts.principalValid) return { kind: 'end', reason: 'revoked' };
  if (facts.secondsSinceLastStatusEvent >= limits.idleSeconds) return { kind: 'end', reason: 'idle' };
  return { kind: 'heartbeat' };
};

interface EventStreamCounts {
  openForPrincipal: number;
  openInProcess: number;
}

export const streamAdmission = (counts: EventStreamCounts, limits: Pick<EventStreamLimits, 'maxPerCredential' | 'maxStreams'>): AppError | null => {
  if (counts.openForPrincipal >= limits.maxPerCredential) return eventStreamCapReached('credential', limits.maxPerCredential);
  if (counts.openInProcess >= limits.maxStreams) return eventStreamCapReached('server', limits.maxStreams);
  return null;
};

export const eventsDisabled = (): AppError =>
  appError('not_found', 'The event stream is off on this server; poll the GET routes instead', { reason: 'events_disabled' });

export const eventStreamCapReached = (scope: 'credential' | 'server', limit: number): AppError =>
  appError('rate_limited', 'Too many open event streams; poll the GET routes instead', { reason: 'event_stream_cap', scope, limit });

export const eventStreamKillSwitch = (): AppError => appError('forbidden', 'Agent event streams are stopped by the kill switch', { reason: 'kill_switch' });
