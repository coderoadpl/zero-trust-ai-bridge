import { describe, expect, it } from 'vitest';

import { encodeStreamEvent, type StreamEvent } from '#core/contract/index.js';
import {
  projectStatusEvent,
  projectStatusSchema,
  releaseStatusEvent,
  ReleaseStatusSchema,
  type Credential,
  type StatusEvent,
} from '#core/domain/index.js';

import type { KillSwitch } from '../kill-switch.js';
import type { EventBusPort, EventStreamSubscriber } from '../ports.js';

import { openEventStream, type EventStreamDeps, type EventStreamSink } from './events.js';

const own = '00000000-0000-4000-8000-000000000001';
const other = '00000000-0000-4000-8000-000000000002';
const itemId = '00000000-0000-4000-8000-000000000003';
const start = '2026-11-20T08:00:00.000Z';

const credential = (id: string): Credential => ({
  id,
  name: `agent-${id.slice(-1)}`,
  connectionId: null,
  secretHash: 'hash',
  executionMode: 'approval',
  grants: [],
  expiresAt: null,
  rateLimit: { requestsPerMinute: 60, googleCallsPerMinute: 60, googleCallsPerDay: 1000 },
  allowHighRiskAuto: false,
  revokedAt: null,
  createdAt: start,
  lastUsedAt: start,
});

const agent = (id = own) => ({ actor: { kind: 'agent', credential: credential(id) } as const });
const owner = { actor: { kind: 'owner', authId: '00000000-0000-4000-8000-0000000000aa' } as const };

const fakeBus = (): EventBusPort & { size: () => number } => {
  const subscribers = new Set<EventStreamSubscriber>();
  return {
    publish: (event) => {
      for (const subscriber of [...subscribers]) subscriber.deliver(event);
    },
    openStreams: (principal) => ({
      openForPrincipal: [...subscribers].filter((subscriber) => subscriber.principal === principal).length,
      openInProcess: subscribers.size,
    }),
    subscribe: (subscriber) => {
      subscribers.add(subscriber);
      return {
        close: () => {
          subscribers.delete(subscriber);
        },
      };
    },
    shutdown: () => {
      for (const subscriber of [...subscribers]) subscriber.shutdown();
    },
    size: () => subscribers.size,
  };
};

interface Harness {
  deps: EventStreamDeps;
  bus: ReturnType<typeof fakeBus>;
  advance: (seconds: number) => void;
  tick: () => Promise<void>;
  ticking: () => number;
}

const harness = (overrides: { eventsEnabled?: boolean; killSwitch?: KillSwitch; releaseEnabled?: boolean; maxPerCredential?: number; maxStreams?: number } = {}): Harness => {
  let now = start;
  const ticks = new Set<() => void>();
  const bus = fakeBus();
  return {
    bus,
    deps: {
      clock: { nowIso: () => now },
      eventBus: bus,
      eventsEnabled: overrides.eventsEnabled ?? true,
      eventStreamLimits: {
        heartbeatSeconds: 15,
        idleSeconds: 60,
        maxPerCredential: overrides.maxPerCredential ?? 4,
        maxStreams: overrides.maxStreams ?? 64,
      },
      killSwitch: overrides.killSwitch ?? 'off',
      releaseEnabled: overrides.releaseEnabled ?? true,
      timer: {
        every: (_milliseconds, tick) => {
          ticks.add(tick);
          return {
            cancel: () => {
              ticks.delete(tick);
            },
          };
        },
      },
    },
    advance: (seconds) => {
      now = new Date(Date.parse(now) + seconds * 1000).toISOString();
    },
    tick: async () => {
      for (const tick of [...ticks]) tick();
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
    },
    ticking: () => ticks.size,
  };
};

interface CapturingSink extends EventStreamSink {
  frames: StreamEvent[];
  closed: () => boolean;
}

const capturingSink = (accept: (count: number) => boolean = () => true): CapturingSink => {
  const frames: StreamEvent[] = [];
  let closed = false;
  return {
    frames,
    closed: () => closed,
    write: (frame) => {
      frames.push(frame);
      return accept(frames.length);
    },
    close: () => {
      closed = true;
    },
  };
};

const open = (h: Harness, ctx: Parameters<typeof openEventStream>[1], valid: () => Promise<boolean> = () => Promise.resolve(true), sink = capturingSink()) => {
  const opened = openEventStream(h.deps, ctx, { scope: ctx.actor.kind === 'agent' ? 'agent' : 'owner', principalValid: valid, sink });
  return { opened, sink };
};

const names = (sink: CapturingSink) => sink.frames.map((frame) => frame.name);

describe('openEventStream admission', () => {
  it('checks the capability, then ZTAB_EVENTS, then the kill switch, then the caps', () => {
    const refusal = (h: Harness, ctx: Parameters<typeof openEventStream>[1], scope: 'agent' | 'owner') => {
      const result = openEventStream(h.deps, ctx, { scope, principalValid: () => Promise.resolve(true), sink: capturingSink() });
      return result.ok ? null : { code: result.error.code, details: result.error.details };
    };
    const off = harness({ eventsEnabled: false, killSwitch: 'all', maxPerCredential: 1 });
    expect(refusal(off, owner, 'agent')).toMatchObject({ code: 'forbidden' });
    expect(refusal(off, agent(), 'owner')).toMatchObject({ code: 'forbidden' });
    expect(refusal(off, agent(), 'agent')).toEqual({ code: 'not_found', details: { reason: 'events_disabled' } });
    expect(refusal(off, owner, 'owner')).toEqual({ code: 'not_found', details: { reason: 'events_disabled' } });

    const killed = harness({ killSwitch: 'all', maxPerCredential: 1 });
    expect(refusal(killed, agent(), 'agent')).toEqual({ code: 'forbidden', details: { reason: 'kill_switch' } });
    expect(refusal(killed, owner, 'owner')).toBeNull();
    expect(refusal(harness({ killSwitch: 'agent-writes' }), agent(), 'agent')).toBeNull();
    expect(refusal(harness({ killSwitch: 'true' }), agent(), 'agent')).toBeNull();
  });

  it('caps open streams per principal and per process with a 429 envelope that names the scope and the limit', () => {
    const h = harness({ maxPerCredential: 2, maxStreams: 3 });
    expect(open(h, agent()).opened.ok).toBe(true);
    expect(open(h, agent()).opened.ok).toBe(true);
    expect(open(h, agent()).opened).toMatchObject({ ok: false, error: { code: 'rate_limited', details: { reason: 'event_stream_cap', scope: 'credential', limit: 2 } } });
    const ownerStream = open(h, owner).opened;
    expect(ownerStream.ok).toBe(true);
    expect(open(h, agent(other)).opened).toMatchObject({ ok: false, error: { code: 'rate_limited', details: { reason: 'event_stream_cap', scope: 'server', limit: 3 } } });
    if (ownerStream.ok) ownerStream.value.cancel();
    expect(open(h, agent(other)).opened.ok).toBe(true);
  });

  it('counts an owner without an auth id as one principal of its own', () => {
    const h = harness({ maxPerCredential: 1 });
    const anonymousOwner = { actor: { kind: 'owner', authId: null } as const };
    expect(open(h, anonymousOwner).opened.ok).toBe(true);
    expect(open(h, anonymousOwner).opened).toMatchObject({ ok: false, error: { details: { scope: 'credential' } } });
    expect(open(h, owner).opened.ok).toBe(true);
  });
});

describe('an open event stream', () => {
  it('writes ready after the subscription is registered and before any status frame', () => {
    const h = harness();
    const sink = capturingSink();
    const seenAtReady: number[] = [];
    const watching: EventStreamSink = {
      write: (frame) => {
        if (frame.name === 'ready') seenAtReady.push(h.bus.size());
        return sink.write(frame);
      },
      close: sink.close,
    };
    openEventStream(h.deps, agent(), { scope: 'agent', principalValid: () => Promise.resolve(true), sink: watching });
    h.bus.publish(projectStatusEvent({ id: itemId, credentialId: own, status: 'approved' }));

    expect(seenAtReady).toEqual([1]);
    expect(sink.frames).toEqual([
      { name: 'ready', data: { scope: 'agent', heartbeatSeconds: 15, idleSeconds: 60 } },
      { name: 'project.status', data: { projectId: itemId, credentialId: own, status: 'approved' } },
    ]);
  });

  it('gives an agent only its own items and its releases only while releases are on, and the owner everything', () => {
    const published = [
      projectStatusEvent({ id: itemId, credentialId: own, status: 'submitted' }),
      projectStatusEvent({ id: itemId, credentialId: other, status: 'submitted' }),
      releaseStatusEvent({ id: itemId, credentialId: own, status: 'pending' }),
      releaseStatusEvent({ id: itemId, credentialId: other, status: 'pending' }),
    ];
    const run = (h: Harness, ctx: Parameters<typeof openEventStream>[1]) => {
      const { sink } = open(h, ctx);
      for (const event of published) h.bus.publish(event);
      return sink.frames.slice(1);
    };

    expect(run(harness(), agent())).toEqual([published[0], published[2]]);
    expect(run(harness({ releaseEnabled: false }), agent())).toEqual([published[0]]);
    expect(run(harness({ releaseEnabled: false }), owner)).toEqual(published);
  });

  it('beats while the principal holds and ends with revoked before it considers idleness', async () => {
    const h = harness();
    let valid = true;
    const { sink } = open(h, agent(), () => Promise.resolve(valid));
    await h.tick();
    h.advance(15);
    await h.tick();
    expect(names(sink)).toEqual(['ready', 'heartbeat', 'heartbeat']);
    valid = false;
    h.advance(600);
    await h.tick();
    expect(names(sink)).toEqual(['ready', 'heartbeat', 'heartbeat', 'end']);
    expect(sink.frames.at(-1)).toEqual({ name: 'end', data: { reason: 'revoked' } });
    expect(sink.closed()).toBe(true);
    expect(h.bus.size()).toBe(0);
    expect(h.ticking()).toBe(0);
  });

  it('treats a principal check that throws as a revoked principal', async () => {
    const h = harness();
    const { sink } = open(h, owner, () => Promise.reject(new Error('database gone')));
    await h.tick();
    expect(sink.frames.at(-1)).toEqual({ name: 'end', data: { reason: 'revoked' } });
  });

  it('ends idle once idleSeconds passed since the later of ready and the last status frame', async () => {
    const h = harness();
    const { sink } = open(h, agent());
    h.advance(45);
    h.bus.publish(projectStatusEvent({ id: itemId, credentialId: own, status: 'approved' }));
    h.advance(45);
    await h.tick();
    expect(names(sink)).toEqual(['ready', 'project.status', 'heartbeat']);
    h.advance(15);
    await h.tick();
    expect(sink.frames.at(-1)).toEqual({ name: 'end', data: { reason: 'idle' } });
    expect(sink.closed()).toBe(true);
  });

  it('does not reset the idle clock on another credential event it never sees', async () => {
    const h = harness();
    const { sink } = open(h, agent());
    h.advance(45);
    h.bus.publish(projectStatusEvent({ id: itemId, credentialId: other, status: 'approved' }));
    h.advance(15);
    await h.tick();
    expect(sink.frames.at(-1)).toEqual({ name: 'end', data: { reason: 'idle' } });
  });

  it('ends every stream with shutdown when the bus shuts down', () => {
    const h = harness();
    const first = open(h, agent()).sink;
    const second = open(h, owner).sink;
    h.bus.shutdown();
    for (const sink of [first, second]) {
      expect(sink.frames.at(-1)).toEqual({ name: 'end', data: { reason: 'shutdown' } });
      expect(sink.closed()).toBe(true);
    }
    expect(h.ticking()).toBe(0);
  });

  it('drops a reader whose sink refuses a frame, without an end frame, and frees its slot', () => {
    const h = harness({ maxPerCredential: 1 });
    const sink = capturingSink((count) => count < 3);
    open(h, agent(), () => Promise.resolve(true), sink);
    for (let index = 0; index < 5; index += 1) h.bus.publish(projectStatusEvent({ id: itemId, credentialId: own, status: 'approved' }));

    expect(names(sink)).toEqual(['ready', 'project.status', 'project.status']);
    expect(sink.closed()).toBe(false);
    expect(h.bus.size()).toBe(0);
    expect(h.ticking()).toBe(0);
    expect(open(h, agent()).opened.ok).toBe(true);
  });

  it('stops writing once cancelled by the client', async () => {
    const h = harness();
    const { opened, sink } = open(h, owner);
    if (opened.ok) opened.value.cancel();
    h.bus.publish(projectStatusEvent({ id: itemId, credentialId: own, status: 'approved' }));
    await h.tick();
    expect(names(sink)).toEqual(['ready']);
    expect(h.bus.size()).toBe(0);
  });
});

describe('stream payloads', () => {
  const allowedKeys = new Set(['projectId', 'releaseId', 'credentialId', 'status', 'scope', 'heartbeatSeconds', 'idleSeconds', 'reason']);
  const planted = 'PLANTED-agent-text-0123';

  const everyStatusEvent = (): StatusEvent[] => [
    ...projectStatusSchema.options.map((status) =>
      projectStatusEvent({ id: itemId, credentialId: own, status, ...{ name: planted, note: planted, projectHash: planted } }),
    ),
    ...ReleaseStatusSchema.options.map((status) =>
      releaseStatusEvent({ id: itemId, credentialId: own, status, ...{ claim: { cwd: planted }, peer: planted, bindingHash: planted } }),
    ),
  ];

  it('carry ids, statuses and stream control only, for every event kind and every status, on both streams', async () => {
    const frames: StreamEvent[] = [];
    for (const ctx of [agent(), owner]) {
      const h = harness();
      let valid = true;
      const { sink } = open(h, ctx, () => Promise.resolve(valid));
      for (const event of everyStatusEvent()) h.bus.publish(event);
      await h.tick();
      valid = false;
      await h.tick();
      const idle = open(h, ctx).sink;
      h.advance(60);
      await h.tick();
      const down = open(h, ctx).sink;
      h.bus.shutdown();
      frames.push(...sink.frames, ...idle.frames, ...down.frames);
    }

    const kinds = new Set(frames.map((frame) => frame.name));
    expect([...kinds].sort()).toEqual(['end', 'heartbeat', 'project.status', 'ready', 'release.status']);
    expect(frames.filter((frame) => frame.name === 'project.status')).toHaveLength(2 * projectStatusSchema.options.length);
    expect(frames.filter((frame) => frame.name === 'release.status')).toHaveLength(2 * ReleaseStatusSchema.options.length);
    expect(new Set(frames.flatMap((frame) => (frame.name === 'end' ? [frame.data.reason] : [])))).toEqual(new Set(['revoked', 'idle', 'shutdown']));
    for (const frame of frames) {
      const wire = encodeStreamEvent(frame);
      expect(wire).not.toContain(planted);
      const data: unknown = JSON.parse(wire.split('\n')[1]?.slice('data: '.length) ?? 'null');
      expect(typeof data === 'object' && data !== null ? Object.keys(data).filter((key) => !allowedKeys.has(key)) : ['not an object']).toEqual([]);
    }
  });
});
