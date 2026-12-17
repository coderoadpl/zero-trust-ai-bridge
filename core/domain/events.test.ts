import { describe, expect, it } from 'vitest';

import {
  eventStreamCapReached,
  eventStreamKillSwitch,
  eventsDisabled,
  projectStatusEvent,
  releaseStatusEvent,
  statusEventVisibleTo,
  streamAdmission,
  streamTickOutcome,
  type EventAudience,
  type StatusEvent,
} from './events.js';

const own = '00000000-0000-4000-8000-000000000001';
const other = '00000000-0000-4000-8000-000000000002';
const itemId = '00000000-0000-4000-8000-000000000003';

describe('status event builders', () => {
  it('carry only the id, the credential id and the status, whatever else the record holds', () => {
    const project = { id: itemId, credentialId: own, status: 'submitted', name: 'planted project name', note: 'planted note' } as const;
    const release = { id: itemId, credentialId: own, status: 'pending', claim: { hostname: 'planted host' }, bindingHash: 'planted hash' } as const;

    const published: readonly StatusEvent[] = [projectStatusEvent(project), releaseStatusEvent(release)];

    expect(published.map((event) => Object.keys(event.data).sort())).toEqual([
      ['credentialId', 'projectId', 'status'],
      ['credentialId', 'releaseId', 'status'],
    ]);
    expect(projectStatusEvent(project)).toEqual({ name: 'project.status', data: { projectId: itemId, credentialId: own, status: 'submitted' } });
    expect(releaseStatusEvent(release)).toEqual({ name: 'release.status', data: { releaseId: itemId, credentialId: own, status: 'pending' } });
    expect(JSON.stringify([projectStatusEvent(project), releaseStatusEvent(release)])).not.toContain('planted');
  });
});

describe('statusEventVisibleTo', () => {
  const project = (credentialId: string) => projectStatusEvent({ id: itemId, credentialId, status: 'approved' });
  const release = (credentialId: string) => releaseStatusEvent({ id: itemId, credentialId, status: 'approved' });
  const agent = (releaseEnabled: boolean): EventAudience => ({ scope: 'agent', credentialId: own, releaseEnabled });

  it.each([
    ['owner sees another credential project', project(other), { scope: 'owner' } as const, true],
    ['owner sees another credential release', release(other), { scope: 'owner' } as const, true],
    ['agent sees its own project', project(own), agent(false), true],
    ['agent does not see another credential project', project(other), agent(true), false],
    ['agent sees its own release while releases are on', release(own), agent(true), true],
    ['agent does not see its own release while releases are off', release(own), agent(false), false],
    ['agent does not see another credential release', release(other), agent(true), false],
  ])('%s', (_name, event, audience, visible) => {
    expect(statusEventVisibleTo(event, audience)).toBe(visible);
  });
});

describe('streamTickOutcome', () => {
  const limits = { idleSeconds: 300 };

  it('ends a stream whose principal ended before it considers idleness', () => {
    expect(streamTickOutcome({ principalValid: false, secondsSinceLastStatusEvent: 0 }, limits)).toEqual({ kind: 'end', reason: 'revoked' });
    expect(streamTickOutcome({ principalValid: false, secondsSinceLastStatusEvent: 999 }, limits)).toEqual({ kind: 'end', reason: 'revoked' });
  });

  it('ends an idle stream at the idle limit and sends a heartbeat before it', () => {
    expect(streamTickOutcome({ principalValid: true, secondsSinceLastStatusEvent: 299 }, limits)).toEqual({ kind: 'heartbeat' });
    expect(streamTickOutcome({ principalValid: true, secondsSinceLastStatusEvent: 300 }, limits)).toEqual({ kind: 'end', reason: 'idle' });
  });
});

describe('streamAdmission', () => {
  const limits = { maxPerCredential: 4, maxStreams: 64 };

  it('admits below both caps and refuses at the principal cap first, then at the server cap', () => {
    expect(streamAdmission({ openForPrincipal: 3, openInProcess: 63 }, limits)).toBeNull();
    expect(streamAdmission({ openForPrincipal: 4, openInProcess: 64 }, limits)).toEqual(eventStreamCapReached('credential', 4));
    expect(streamAdmission({ openForPrincipal: 0, openInProcess: 64 }, limits)).toEqual(eventStreamCapReached('server', 64));
  });

  it('refuses through the existing error codes with a reason, never a new code', () => {
    expect([eventsDisabled(), eventStreamCapReached('server', 64), eventStreamKillSwitch()].map((error) => [error.code, error.details])).toEqual([
      ['not_found', { reason: 'events_disabled' }],
      ['rate_limited', { reason: 'event_stream_cap', scope: 'server', limit: 64 }],
      ['forbidden', { reason: 'kill_switch' }],
    ]);
  });
});
