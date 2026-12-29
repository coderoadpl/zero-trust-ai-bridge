import { EventEmitter } from 'node:events';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { createApiClient } from '#core/client/index.js';
import { EVENT_STREAM_CLIENT, EVENT_STREAM_RESPONSE_HEADERS, EXIT_CODE_BY_ERROR_CODE, STREAM_EVENT_NAMES, encodeStreamEvent, type StreamEvent } from '#core/contract/index.js';
import { appError, err } from '#core/domain/index.js';

import { runCli } from './cli.js';
import { eventsOf, followEvents, waitForProject } from './live-waits.js';

const agentToken = 'ztab_00000000-0000-4000-8000-000000000052_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const credentialId = '00000000-0000-4000-8000-000000000052';
const now = '2026-11-20T08:00:00.000Z';
const projectId = '00000000-0000-4000-8000-000000000081';
const operationId = '00000000-0000-4000-8000-000000000082';
const releaseId = '00000000-0000-4000-8000-000000000083';
const msPerSecond = 20;
const waitingLine = `ztab: waiting for the owner to approve project ${projectId}`;

const project = {
  id: projectId,
  name: 'ztab call personal-apis/example-api',
  credentialId,
  connectionId: null,
  status: 'draft',
  note: null,
  createdAt: now,
  submittedAt: null,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
  expiresAt: null,
  projectHash: null,
  previewedAt: null,
  boundExecutionMode: null,
  boundAllowHighRiskAuto: null,
};

const operation = {
  id: operationId,
  projectId,
  sequence: null,
  operationId: 'http.request',
  kind: 'write',
  clientRef: null,
  input: { pool: 'personal-apis', secret: 'example-api', method: 'GET', host: 'api.example.com', path: '/v1/items' },
  inputHash: 'hash',
  status: 'proposed',
  preState: null,
  preStateHash: null,
  preStatePurgedAt: null,
  preview: null,
  previewedAt: null,
  resultPreview: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: now,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
};

const callResult = {
  secret: { id: '00000000-0000-4000-8000-000000000084', version: 1, configVersion: 1, approvalPolicy: 'batch', executionMode: 'approval' },
  request: { method: 'GET', url: 'https://api.example.com/v1/items', headers: {} },
  response: { status: 200, headers: { 'content-type': 'application/json' }, body: { encoding: 'json', value: { done: true } }, bodyOmitted: null, scrubbed: 0 },
  egress: { address: '192.0.43.20', port: 443, tls: 'TLSv1.3', durationMs: 4 },
};

const pendingProject = { project: { ...project, status: 'submitted' }, operations: [operation] };
const executedProject = { project: { ...project, status: 'executed' }, operations: [{ ...operation, status: 'executed', result: callResult }] };

const available = (extra: Record<string, unknown>) => ({
  pool: 'personal-apis',
  name: 'example-api',
  placement: { kind: 'header', name: 'X-Api-Key', scheme: 'raw' },
  hosts: [{ host: 'api.example.com', scheme: 'https' }],
  approvalPolicy: 'batch',
  ...extra,
});

type Reply = { status: number; payload: unknown };

const okReply = (data: unknown): Reply => ({ status: 200, payload: { ok: true, data } });

const errorReply = (status: number, code: string, details: unknown): Reply => ({ status, payload: { ok: false, error: { code, message: code, details } } });

interface FakeStream {
  send: (event: StreamEvent) => void;
  sendRaw: (text: string) => void;
  drop: () => void;
}

type StreamPlan = (stream: FakeStream, index: number) => void;

interface BridgeOptions {
  routes?: Readonly<Record<string, Reply>>;
  reads?: (index: number, opens: number) => Reply | Error;
  events?: StreamPlan;
  refuseEvents?: Reply;
}

const sseResponse = (init: RequestInit | undefined, log: string[], plan: StreamPlan, index: number): Response => {
  let controllerOf: ReadableStreamDefaultController<Uint8Array> | null = null;
  let closed = false;
  const enqueue = (text: string): void => {
    if (!closed) controllerOf?.enqueue(new TextEncoder().encode(text));
  };
  const stream: FakeStream = {
    send: (event) => {
      log.push(`event ${event.name}`);
      enqueue(encodeStreamEvent(event));
    },
    sendRaw: enqueue,
    drop: () => {
      if (closed) return;
      closed = true;
      controllerOf?.close();
    },
  };
  const body = new ReadableStream<Uint8Array>({
    start: (controller) => {
      controllerOf = controller;
      init?.signal?.addEventListener('abort', () => {
        if (closed) return;
        closed = true;
        controller.error(new Error('aborted'));
      });
    },
  });
  queueMicrotask(() => {
    plan(stream, index);
  });
  return new Response(body, { headers: EVENT_STREAM_RESPONSE_HEADERS });
};

const baseRoutes: Readonly<Record<string, Reply>> = {
  'GET /api/registry/secrets': okReply([available({ effectiveApproval: 'owner' })]),
  'POST /api/projects': okReply({ project, operations: [] }),
  [`POST /api/projects/${projectId}/operations`]: okReply({ records: [operation], created: true }),
  [`POST /api/projects/${projectId}/submit`]: okReply({ project: { ...project, status: 'submitted' }, operations: [operation], awaiting: 'owner', executorEnqueued: false }),
};

const fakeBridge = (options: BridgeOptions = {}) => {
  const log: string[] = [];
  const bodies: Array<{ request: string; body: unknown }> = [];
  let reads = 0;
  let opens = 0;
  const fetchImpl: typeof fetch = (input, init) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const request = `${init?.method ?? 'GET'} ${url.pathname}`;
    log.push(request);
    bodies.push({ request, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
    if (request === 'GET /api/events' || request === 'GET /api/owner/events') {
      const index = opens;
      opens += 1;
      if (options.events !== undefined && options.refuseEvents === undefined) return Promise.resolve(sseResponse(init, log, options.events, index));
      const refused = options.refuseEvents ?? errorReply(404, 'not_found', { reason: 'events_disabled' });
      return Promise.resolve(Response.json(refused.payload, { status: refused.status }));
    }
    const readIndex = reads;
    if (request === `GET /api/projects/${projectId}`) reads += 1;
    const read = request === `GET /api/projects/${projectId}` && options.reads !== undefined ? options.reads(readIndex, opens) : undefined;
    if (read instanceof Error) return Promise.reject(read);
    const reply = read ?? options.routes?.[request] ?? baseRoutes[request] ?? errorReply(404, 'not_found', { request });
    return Promise.resolve(Response.json(reply.payload, { status: reply.status }));
  };
  return { log, bodies, fetchImpl, opens: () => opens };
};

const envelopeSchema = z.looseObject({
  ok: z.boolean(),
  data: z.unknown().optional(),
  error: z.looseObject({ code: z.string(), message: z.string(), details: z.unknown().optional() }).optional(),
});

afterEach(() => {
  vi.restoreAllMocks();
  process.exitCode = 0;
});

const ztab = async (args: readonly string[], bridge: ReturnType<typeof fakeBridge>, options: { json?: boolean; signals?: EventEmitter } = {}) => {
  const out: string[] = [];
  const errOut: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((line: unknown) => {
    out.push(String(line));
  });
  vi.spyOn(console, 'error').mockImplementation((line: unknown) => {
    errOut.push(String(line));
    bridge.log.push(`stderr ${String(line)}`);
  });
  try {
    await runCli(['node', 'ztab', ...(options.json === false ? [] : ['--json']), ...args], {
      env: { ZTAB_TOKEN: agentToken },
      fetchImpl: bridge.fetchImpl,
      liveWait: { msPerSecond },
      ...(options.signals === undefined ? {} : { release: { signals: options.signals } }),
    });
  } finally {
    vi.restoreAllMocks();
  }
  return { stdout: out, stderr: errOut, exitCode: process.exitCode };
};

const envelopeOf = (stdout: readonly string[]) => envelopeSchema.parse(JSON.parse(stdout.join('\n')));

const reasonOf = (stdout: readonly string[]): string | undefined => z.looseObject({ reason: z.string() }).safeParse(envelopeOf(stdout).error?.details).data?.reason;

const callArgs = ['call', 'personal-apis/example-api', 'GET', 'https://api.example.com/v1/items'];

const ready: StreamEvent = { name: 'ready', data: { scope: 'agent', heartbeatSeconds: 1, idleSeconds: 30 } };
const projectEvent = (status: 'approved' | 'executing' | 'executed'): StreamEvent => ({ name: 'project.status', data: { projectId, credentialId, status } });

const projectRequests = (log: readonly string[]): number => log.filter((entry) => entry === `GET /api/projects/${projectId}`).length;

const opensAndReads = (log: readonly string[]): string =>
  log.flatMap((entry) => (entry === 'GET /api/events' ? ['open'] : entry === `GET /api/projects/${projectId}` ? ['read'] : [])).join(' ');

describe('ztab call --note', () => {
  it('sends the reason as the note of the draft project and leaves it out without --note', async () => {
    const reason = 'The user asked to archive the items of last week.';
    const noted = fakeBridge();
    const plain = fakeBridge();

    await ztab([...callArgs, '--note', reason], noted);
    await ztab(callArgs, plain);

    expect(noted.bodies.find((entry) => entry.request === 'POST /api/projects')?.body).toEqual({ name: 'ztab call personal-apis/example-api', note: reason });
    expect(plain.bodies.find((entry) => entry.request === 'POST /api/projects')?.body).toEqual({ name: 'ztab call personal-apis/example-api' });
  });

  it('accepts 2000 characters and refuses 2001 with exit 2 before any request', async () => {
    const fits = fakeBridge();
    const tooLong = fakeBridge();

    await ztab([...callArgs, '--note', 'n'.repeat(2000)], fits);
    const refused = await ztab([...callArgs, '--note', 'n'.repeat(2001)], tooLong);

    expect(fits.log).toContain('POST /api/projects');
    expect([refused.exitCode, envelopeOf(refused.stdout).error?.code, tooLong.log]).toEqual([2, 'validation', []]);
  });

  it('refuses --note with --project as options_conflict, since the note belongs to the project', async () => {
    const bridge = fakeBridge();
    const refused = await ztab([...callArgs, '--project', projectId, '--note', 'why'], bridge);

    expect([refused.exitCode, reasonOf(refused.stdout), bridge.log]).toEqual([2, 'options_conflict', []]);
  });
});

describe('ztab call --wait through the agent stream', () => {
  it('says once on stderr that it waits, subscribes before reading, and returns the decision the event announced', async () => {
    const bridge = fakeBridge({
      reads: (index) => okReply(index === 0 ? pendingProject : executedProject),
      events: (stream) => {
        stream.send(ready);
        setTimeout(() => {
          stream.send(projectEvent('executed'));
        }, 10);
      },
    });

    const run = await ztab([...callArgs, '--wait', '--wait-timeout', '5'], bridge);

    expect(run.stderr).toEqual([waitingLine]);
    expect(envelopeOf(run.stdout)).toMatchObject({ ok: true, data: { status: 'executed', projectId, operationId, result: { response: { status: 200 } } } });
    expect(run.exitCode).toBe(0);
    expect(bridge.log.slice(bridge.log.indexOf(`POST /api/projects/${projectId}/submit`) + 1)).toEqual([
      `stderr ${waitingLine}`,
      'GET /api/events',
      'event ready',
      `GET /api/projects/${projectId}`,
      'event project.status',
      `GET /api/projects/${projectId}`,
    ]);
  });

  it('keeps stdout and the human output unchanged by the stderr line', async () => {
    const bridge = fakeBridge({ reads: () => okReply(executedProject), events: (stream) => { stream.send(ready); } });

    const run = await ztab([...callArgs, '--wait'], bridge, { json: false });

    expect(run.stdout.join('\n')).not.toContain('waiting for the owner');
    expect(run.stdout.join('\n')).toContain('status 200');
    expect(run.stderr.filter((line) => line.includes('waiting'))).toEqual([waitingLine]);
  });

  it('writes no waiting line when the call runs by itself', async () => {
    const bridge = fakeBridge({
      routes: { [`POST /api/projects/${projectId}/submit`]: okReply({ project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true }) },
      reads: () => okReply(executedProject),
      events: (stream) => { stream.send(ready); },
    });

    const run = await ztab([...callArgs, '--wait'], bridge);

    expect([run.stderr, envelopeOf(run.stdout).ok]).toEqual([[], true]);
  });

  for (const [label, refuseEvents] of [
    ['events_disabled', errorReply(404, 'not_found', { reason: 'events_disabled' })],
    ['event_stream_cap', errorReply(429, 'rate_limited', { reason: 'event_stream_cap', scope: 'credential', limit: 4 })],
    ['kill_switch', errorReply(403, 'forbidden', { reason: 'kill_switch' })],
  ] as const) {
    it(`falls back to the existing polling after ${label}, with the same answer and the same line`, async () => {
      const bridge = fakeBridge({ reads: (index) => okReply(index < 1 ? pendingProject : executedProject), refuseEvents });

      const run = await ztab([...callArgs, '--wait', '--wait-timeout', '5'], bridge);

      expect(envelopeOf(run.stdout)).toMatchObject({ ok: true, data: { status: 'executed' } });
      expect([run.stderr, bridge.opens(), projectRequests(bridge.log)]).toEqual([[waitingLine], 1, 2]);
    });
  }

  it('falls back to polling when ready does not arrive in time, and when the stream falls silent', async () => {
    const noReady = fakeBridge({ reads: () => okReply(executedProject), events: () => undefined });
    const silent = fakeBridge({ reads: (index) => okReply(index < 1 ? pendingProject : executedProject), events: (stream) => { stream.send(ready); } });
    const started = Date.now();

    const late = await ztab([...callArgs, '--wait', '--wait-timeout', '5'], noReady);
    const lateMs = Date.now() - started;
    const quiet = await ztab([...callArgs, '--wait', '--wait-timeout', '5'], silent);

    expect([envelopeOf(late.stdout).ok, noReady.opens(), projectRequests(noReady.log)]).toEqual([true, 1, 1]);
    expect(lateMs).toBeGreaterThanOrEqual(EVENT_STREAM_CLIENT.readyTimeoutSeconds * msPerSecond - 5);
    expect([envelopeOf(quiet.stdout).ok, silent.opens(), projectRequests(silent.log)]).toEqual([true, 1, 2]);
  });

  it('reopens at once on idle and after a delay on shutdown or a drop, reading again after each ready', async () => {
    const reopened = (finish: (stream: FakeStream) => void) =>
      fakeBridge({
        reads: (_index, opens) => okReply(opens < 2 ? pendingProject : executedProject),
        events: (stream, index) => {
          stream.send(ready);
          if (index === 0) {
            setTimeout(() => {
              finish(stream);
            }, 5);
          }
        },
      });
    const idle = reopened((stream) => { stream.send({ name: 'end', data: { reason: 'idle' } }); });
    const shutdown = reopened((stream) => { stream.send({ name: 'end', data: { reason: 'shutdown' } }); });
    const dropped = reopened((stream) => { stream.drop(); });

    for (const bridge of [idle, shutdown, dropped]) {
      const run = await ztab([...callArgs, '--wait', '--wait-timeout', '5'], bridge);
      expect(envelopeOf(run.stdout)).toMatchObject({ ok: true, data: { status: 'executed' } });
    }

    expect(opensAndReads(idle.log)).toBe('open read open read');
    expect(opensAndReads(shutdown.log)).toMatch(/^open read( read)+ open read$/);
    expect(opensAndReads(dropped.log)).toMatch(/^open read( read)+ open read$/);
  });

  it('stops streaming on revoked and exits with the auth error one read surfaces', async () => {
    const bridge = fakeBridge({
      reads: (index) => (index === 0 ? okReply(pendingProject) : errorReply(401, 'credential_expired', null)),
      events: (stream) => {
        stream.send(ready);
        setTimeout(() => {
          stream.send({ name: 'end', data: { reason: 'revoked' } });
        }, 5);
      },
    });

    const run = await ztab([...callArgs, '--wait', '--wait-timeout', '5'], bridge);

    expect([run.exitCode, envelopeOf(run.stdout).error?.code, bridge.opens(), projectRequests(bridge.log)]).toEqual([
      EXIT_CODE_BY_ERROR_CODE.credential_expired,
      'credential_expired',
      1,
      2,
    ]);
  });

  it('survives a read refused by a restarting server after a shutdown end and exits 0 with the executed call', async () => {
    const bridge = fakeBridge({
      reads: (index) => (index === 0 ? okReply(pendingProject) : index === 1 ? new Error('connect ECONNREFUSED') : okReply(executedProject)),
      events: (stream, index) => {
        stream.send(ready);
        if (index === 0) {
          setTimeout(() => {
            stream.send({ name: 'end', data: { reason: 'shutdown' } });
          }, 5);
        }
      },
    });

    const run = await ztab([...callArgs, '--wait', '--wait-timeout', '5'], bridge);

    expect(envelopeOf(run.stdout)).toMatchObject({ ok: true, data: { status: 'executed', projectId, operationId } });
    expect([run.exitCode, bridge.opens(), projectRequests(bridge.log)]).toEqual([0, 1, 3]);
  });

  it('retries a rate-limited read after ready while the stream stays open, instead of waiting for the deadline', async () => {
    const bridge = fakeBridge({
      reads: (index) => (index === 0 ? errorReply(429, 'rate_limited', { bucket: 'credential' }) : okReply(executedProject)),
      events: (stream) => {
        stream.send(ready);
        const beat = setInterval(() => {
          stream.send({ name: 'heartbeat', data: {} });
        }, 5);
        setTimeout(() => {
          clearInterval(beat);
        }, 3000);
      },
    });
    const started = Date.now();

    const run = await ztab([...callArgs, '--wait', '--wait-timeout', '30'], bridge);

    expect(envelopeOf(run.stdout)).toMatchObject({ ok: true, data: { status: 'executed' } });
    expect(Date.now() - started).toBeLessThan(2500);
    expect([bridge.opens(), projectRequests(bridge.log)]).toEqual([1, 2]);
  });

  it('returns the network error with its exit code at --wait-timeout when the bridge stays unreachable', async () => {
    const bridge = fakeBridge({
      reads: (index) => (index === 0 ? okReply(pendingProject) : new Error('connect ECONNREFUSED')),
      events: (stream) => {
        stream.send(ready);
        setTimeout(() => {
          stream.send({ name: 'end', data: { reason: 'shutdown' } });
        }, 5);
      },
    });
    const started = Date.now();

    const run = await ztab([...callArgs, '--wait', '--wait-timeout', '1'], bridge);

    expect(Date.now() - started).toBeGreaterThanOrEqual(950);
    expect([run.exitCode, envelopeOf(run.stdout).error?.code, reasonOf(run.stdout)]).toEqual([EXIT_CODE_BY_ERROR_CODE.internal, 'internal', 'bridge_unreachable']);
  });

  it('keeps --wait-timeout: an owner wait that outlasts it returns the pending call with exit 0', async () => {
    const bridge = fakeBridge({ reads: () => okReply(pendingProject), events: (stream) => { stream.send({ ...ready, data: { ...ready.data, heartbeatSeconds: 60 } }); } });

    const run = await ztab([...callArgs, '--wait', '--wait-timeout', '1'], bridge);

    expect(envelopeOf(run.stdout)).toMatchObject({ ok: true, data: { status: 'submitted', awaiting: 'owner', projectId, operationId } });
    expect([run.exitCode, bridge.opens()]).toEqual([0, 1]);
  });
});

describe('ztab project submit --wait', () => {
  it('waits on the agent stream and writes the waiting line when the project waits for the owner', async () => {
    const bridge = fakeBridge({
      reads: (index) => okReply(index === 0 ? pendingProject : executedProject),
      events: (stream) => {
        stream.send(ready);
        setTimeout(() => {
          stream.send(projectEvent('executed'));
        }, 5);
      },
    });

    const run = await ztab(['project', 'submit', projectId, '--wait', '--wait-timeout', '5'], bridge);

    expect(run.stderr).toEqual([waitingLine]);
    expect(envelopeOf(run.stdout)).toMatchObject({ ok: true, data: { project: { status: 'executed' } } });
    expect(bridge.log.filter((entry) => entry.startsWith('GET '))).toEqual(['GET /api/events', `GET /api/projects/${projectId}`, `GET /api/projects/${projectId}`]);
  });
});

describe('project waits pick the stream of their principal', () => {
  it('opens the owner stream for an owner wait and the agent stream for an agent wait', async () => {
    const paths: string[] = [];
    const api = createApiClient({
      baseUrl: 'http://127.0.0.1:47310',
      fetchImpl: (input) => {
        const path = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url).pathname;
        paths.push(path);
        return Promise.resolve(Response.json({ ok: true, data: executedProject }));
      },
    });

    await waitForProject(api, projectId, 1, { principal: 'owner', msPerSecond });
    await waitForProject(api, projectId, 1, { principal: 'agent', msPerSecond });

    expect(paths).toEqual(['/api/owner/events', `/api/projects/${projectId}`, '/api/events', `/api/projects/${projectId}`]);
  });
});

const sampleEvents: Readonly<Record<(typeof STREAM_EVENT_NAMES)[number], StreamEvent>> = {
  ready,
  heartbeat: { name: 'heartbeat', data: {} },
  'project.status': projectEvent('approved'),
  'release.status': { name: 'release.status', data: { releaseId, credentialId, status: 'pending' } },
  end: { name: 'end', data: { reason: 'idle' } },
};

const allowedFields = new Set(['projectId', 'releaseId', 'credentialId', 'status', 'scope', 'heartbeatSeconds', 'idleSeconds', 'reason']);

const planted = 'ztab-planted-note-7d1f';

describe('ztab events', () => {
  it('prints every frame kind as one {name,data} JSON line until end, with no field beyond ids, statuses and stream control', async () => {
    const bridge = fakeBridge({
      events: (stream) => {
        for (const name of STREAM_EVENT_NAMES) if (name !== 'end') stream.send(sampleEvents[name]);
        stream.send(sampleEvents.end);
        stream.send(sampleEvents.heartbeat);
      },
    });

    const run = await ztab(['events'], bridge);

    const lines = run.stdout.map((line) => z.strictObject({ name: z.string(), data: z.record(z.string(), z.unknown()) }).parse(JSON.parse(line)));
    expect(lines.map((line) => line.name)).toEqual([...STREAM_EVENT_NAMES.filter((name) => name !== 'end'), 'end']);
    expect(lines.flatMap((line) => Object.keys(line.data)).filter((field) => !allowedFields.has(field))).toEqual([]);
    expect(run.exitCode).toBe(0);
    expect(bridge.log.filter((entry) => entry.startsWith('GET '))).toEqual(['GET /api/events']);
  });

  for (const name of STREAM_EVENT_NAMES) {
    it(`never prints a ${name} frame that carries a field beyond the contract`, async () => {
      const event = sampleEvents[name];
      const bridge = fakeBridge({
        events: (stream) => {
          stream.send(ready);
          stream.sendRaw(`event: ${name}\ndata: ${JSON.stringify({ ...event.data, note: planted })}\n\n`);
          stream.send(sampleEvents.end);
        },
      });

      const run = await ztab(['events'], bridge);

      expect(run.stdout.join('\n')).not.toContain(planted);
      expect(z.looseObject({ name: z.string() }).parse(JSON.parse(run.stdout[0] ?? '{}')).name).toBe('ready');
      expect(reasonOf(run.stdout.slice(1))).toBe('stream_dropped');
    });
  }

  it('answers a refused open with its envelope and exit code, and a drop without end as stream_dropped', async () => {
    const refused = await ztab(['events'], fakeBridge());
    const refusedExit = refused.exitCode;
    const dropped = await ztab(['events'], fakeBridge({ events: (stream) => {
      stream.send(ready);
      stream.drop();
    } }));

    expect([refusedExit, envelopeOf(refused.stdout).error?.details]).toEqual([EXIT_CODE_BY_ERROR_CODE.not_found, { reason: 'events_disabled' }]);
    expect(dropped.stdout[0]).toBe(JSON.stringify(sampleEvents.ready));
    expect([dropped.exitCode, reasonOf(dropped.stdout.slice(1))]).toEqual([EXIT_CODE_BY_ERROR_CODE.internal, 'stream_dropped']);
  });

  it('stops cleanly with exit 0 on Ctrl-C', async () => {
    const signals = new EventEmitter();
    const bridge = fakeBridge({
      events: (stream) => {
        stream.send(ready);
        setTimeout(() => signals.emit('SIGINT'), 5);
      },
    });

    const run = await ztab(['events'], bridge, { signals });

    expect([run.exitCode, run.stdout]).toEqual([0, [JSON.stringify(sampleEvents.ready)]]);
    expect(signals.listenerCount('SIGINT')).toBe(0);
  });

  it('ends quietly when Ctrl-C lands while the stream is still opening', async () => {
    const abort = new AbortController();
    const lines: string[] = [];

    const followed = await followEvents(
      () => {
        abort.abort();
        return Promise.resolve(err(appError('internal', 'Network error calling /api/events')));
      },
      abort.signal,
      (line) => {
        lines.push(line);
      },
    );

    expect([followed.ok, lines]).toEqual([true, []]);
  });

  it('opens the owner stream for the owner principal', async () => {
    const api = createApiClient({
      baseUrl: 'http://127.0.0.1:47310',
      fetchImpl: (input) =>
        Promise.resolve(
          Response.json({ ok: false, error: { code: 'not_found', message: typeof input === 'string' ? input : input instanceof URL ? input.href : input.url } }, { status: 404 }),
        ),
    });

    const owner = await eventsOf(api, 'owner')(new AbortController().signal);
    const agent = await eventsOf(api, 'agent')(new AbortController().signal);

    expect([owner.ok ? '' : owner.error.message, agent.ok ? '' : agent.error.message]).toEqual(['http://127.0.0.1:47310/api/owner/events', 'http://127.0.0.1:47310/api/events']);
  });
});

describe('ztab secrets available: effective approval', () => {
  it('shows for each secret whether this credential runs by itself, waits for the owner, is refused or cannot tell', async () => {
    const listed = [
      available({ name: 'runs', approvalPolicy: 'auto', effectiveApproval: 'auto' }),
      available({ name: 'waits', effectiveApproval: 'owner' }),
      available({ name: 'refused', effectiveApproval: 'refused', releaseMode: 'lease' }),
      available({ name: 'older' }),
    ];
    const bridge = fakeBridge({ routes: { 'GET /api/registry/secrets': okReply(listed) } });

    const json = await ztab(['secrets', 'available'], bridge);
    const human = await ztab(['secrets', 'available'], bridge, { json: false });

    expect(envelopeOf(json.stdout).data).toEqual(listed.map((item, index) => (index === 3 ? { ...item, effectiveApproval: 'unknown' } : item)));
    expect(human.stdout.join('\n').split('\n')).toEqual([
      'personal-apis/runs  auto header:X-Api-Key:raw https://api.example.com  call: runs by itself',
      'personal-apis/waits  batch header:X-Api-Key:raw https://api.example.com  call: waits for the owner',
      'personal-apis/refused  batch header:X-Api-Key:raw https://api.example.com  release: lease  call: refused',
      'personal-apis/older  batch header:X-Api-Key:raw https://api.example.com  call: unknown',
    ]);
  });
});
