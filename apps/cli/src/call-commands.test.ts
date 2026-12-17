import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';

import { cliSurface, runCli } from './cli.js';

const agentToken = 'ztab_00000000-0000-4000-8000-000000000052_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const now = '2026-11-14T08:00:00.000Z';
const projectId = '00000000-0000-4000-8000-000000000081';
const operationId = '00000000-0000-4000-8000-000000000082';
const marker = '[ztab-secret:personal-apis/example-api]';

const project = {
  id: projectId,
  name: 'ztab call personal-apis/example-api',
  credentialId: '00000000-0000-4000-8000-000000000052',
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

const callResult = (status: number) => ({
  secret: { id: '00000000-0000-4000-8000-000000000083', version: 1, configVersion: 1, approvalPolicy: 'auto', executionMode: 'auto' },
  request: { method: 'GET', url: 'https://api.example.com/v1/items', headers: { 'x-api-key': marker } },
  response: { status, headers: { 'content-type': 'application/json' }, body: { encoding: 'json', value: { echoed: marker } }, bodyOmitted: null, scrubbed: 1 },
  egress: { address: '192.0.43.20', port: 443, tls: 'TLSv1.3', durationMs: 4 },
});

const settledProject = (projectStatus: string, operationOverrides: Record<string, unknown>) => ({
  project: { ...project, status: projectStatus },
  operations: [{ ...operation, ...operationOverrides }],
});

const available = [
  {
    pool: 'personal-apis',
    name: 'example-api',
    placement: { kind: 'header', name: 'X-Api-Key', scheme: 'raw' },
    hosts: [{ host: 'api.example.com', scheme: 'https' }],
    approvalPolicy: 'auto',
  },
];

interface Seen {
  method: string;
  path: string;
  body: unknown;
}

type Reply = { status: number; payload: unknown };

const okReply = (data: unknown): Reply => ({ status: 200, payload: { ok: true, data } });

const errorReply = (status: number, code: string, details: unknown): Reply => ({ status, payload: { ok: false, error: { code, message: code, details } } });

const baseRoutes: Readonly<Record<string, Reply>> = {
  'GET /api/registry/secrets': okReply(available),
  'POST /api/projects': okReply({ project, operations: [] }),
  [`POST /api/projects/${projectId}/operations`]: okReply({ records: [operation], created: true }),
  [`POST /api/projects/${projectId}/submit`]: okReply({ project: { ...project, status: 'submitted' }, operations: [operation], awaiting: 'owner', executorEnqueued: false }),
  [`POST /api/projects/${projectId}/cancel`]: okReply({ project: { ...project, status: 'cancelled' }, operations: [] }),
};

const router = (seen: Seen[], overrides: Readonly<Record<string, Reply>>): typeof fetch =>
  vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    const method = init?.method ?? 'GET';
    seen.push({ method, path: url.pathname, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
    const key = `${method} ${url.pathname}`;
    const reply = Object.hasOwn(overrides, key) ? overrides[key] : baseRoutes[key];
    const resolved = reply ?? errorReply(404, 'not_found', { key });
    return Promise.resolve(new Response(JSON.stringify(resolved.payload), { status: resolved.status }));
  });

const envelopeSchema = z.looseObject({
  ok: z.boolean(),
  data: z.unknown().optional(),
  error: z.looseObject({ code: z.string(), message: z.string(), details: z.unknown().optional() }).optional(),
});

const tempDirs: string[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  process.exitCode = 0;
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const ztab = async (args: readonly string[], options: { routes?: Readonly<Record<string, Reply>>; json?: boolean; stdin?: string } = {}) => {
  const seen: Seen[] = [];
  const out: string[] = [];
  const errOut: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((line: unknown) => {
    out.push(String(line));
  });
  vi.spyOn(console, 'error').mockImplementation((line: unknown) => {
    errOut.push(String(line));
  });
  const originalStdin = process.stdin;
  if (options.stdin !== undefined) Object.defineProperty(process, 'stdin', { configurable: true, value: Readable.from([options.stdin]) });
  try {
    await runCli(['node', 'ztab', ...(options.json === false ? [] : ['--json']), ...args], {
      env: { ZTAB_TOKEN: agentToken },
      fetchImpl: router(seen, options.routes ?? {}),
    });
  } finally {
    Object.defineProperty(process, 'stdin', { configurable: true, value: originalStdin });
    vi.restoreAllMocks();
  }
  const stdout = out.join('\n');
  return {
    seen,
    stdout,
    stderr: errOut.join('\n'),
    envelope: options.json === false ? null : envelopeSchema.parse(JSON.parse(stdout)),
    exitCode: process.exitCode,
  };
};

const reasonOf = (envelope: z.output<typeof envelopeSchema> | null): string | undefined =>
  z.looseObject({ reason: z.string() }).safeParse(envelope?.error?.details).data?.reason;

const requests = (seen: readonly Seen[]): string[] => seen.map((call) => `${call.method} ${call.path}`);

const callArgs = ['call', 'personal-apis/example-api', 'GET', 'https://api.example.com/v1/items'];

describe('ztab secrets available', () => {
  it('lists the secrets the agent credential may use as one envelope and as human lines', async () => {
    const listed = await ztab(['secrets', 'available']);
    const human = await ztab(['secrets', 'available'], { json: false });
    const empty = await ztab(['secrets', 'available'], { json: false, routes: { 'GET /api/registry/secrets': okReply([]) } });

    expect(listed.envelope).toMatchObject({ ok: true, actor: 'agent', data: available });
    expect(requests(listed.seen)).toEqual(['GET /api/registry/secrets']);
    expect(human.stdout).toBe('personal-apis/example-api  auto header:X-Api-Key:raw https://api.example.com  call: unknown');
    expect(empty.stdout).toBe('No secrets available.');
    expect(cliSurface().commands).toEqual(expect.arrayContaining(['secrets available', 'call']));
  });
});

describe('ztab call', () => {
  it('creates a one-item project, proposes http.request, submits and reports an approval wait with exit 0', async () => {
    const run = await ztab([...callArgs.slice(0, 3), 'https://API.example.com/v1/items?b=2&a=1&b=3', '--header', 'Accept: application/json', '--client-ref', 'r-1']);

    expect(requests(run.seen)).toEqual(['GET /api/registry/secrets', 'POST /api/projects', `POST /api/projects/${projectId}/operations`, `POST /api/projects/${projectId}/submit`]);
    expect(run.seen[1]?.body).toEqual({ name: 'ztab call personal-apis/example-api' });
    expect(run.seen[2]?.body).toEqual({
      operationId: 'http.request',
      clientRef: 'r-1',
      input: {
        pool: 'personal-apis',
        secret: 'example-api',
        method: 'GET',
        host: 'api.example.com',
        path: '/v1/items',
        query: [['b', '2'], ['a', '1'], ['b', '3']],
        headers: { Accept: 'application/json' },
      },
    });
    expect(run.envelope).toMatchObject({ ok: true, data: { status: 'submitted', awaiting: 'owner', projectId, operationId } });
    expect(run.exitCode).toBe(0);
  });

  it('only proposes into an existing project with --project', async () => {
    const run = await ztab([...callArgs, '--project', projectId]);

    expect(requests(run.seen)).toEqual(['GET /api/registry/secrets', `POST /api/projects/${projectId}/operations`]);
    expect(run.envelope).toMatchObject({ ok: true, data: { records: [{ id: operationId }], created: true } });
    expect((await ztab([...callArgs, '--project', projectId], { json: false })).stdout).toContain('records  1');
  });

  it('reports an auto submission without --wait as enqueued, with no owner to wait for', async () => {
    const routes = {
      [`POST /api/projects/${projectId}/submit`]: okReply({ project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true }),
    };
    const run = await ztab(callArgs, { routes });

    expect(run.envelope).toMatchObject({ ok: true, data: { status: 'executing', awaiting: null, projectId, operationId } });
    expect((await ztab(callArgs, { routes, json: false })).stdout).not.toContain('awaiting');
  });

  it('waits for an auto call and prints the scrubbed response, exiting 0 whatever the upstream status', async () => {
    const routes = (status: number) => ({
      [`POST /api/projects/${projectId}/submit`]: okReply({ project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true }),
      [`GET /api/projects/${projectId}`]: okReply(settledProject('executed', { status: 'executed', result: callResult(status) })),
    });

    const executed = await ztab([...callArgs, '--wait'], { routes: routes(200) });
    const notFound = await ztab([...callArgs, '--wait'], { routes: routes(404) });
    const human = await ztab([...callArgs, '--wait'], { routes: routes(200), json: false });

    expect(executed.envelope).toMatchObject({ ok: true, data: { status: 'executed', projectId, operationId, result: { response: { status: 200, scrubbed: 1 } } } });
    expect(executed.exitCode).toBe(0);
    expect(notFound.envelope).toMatchObject({ ok: true, data: { result: { response: { status: 404 } } } });
    expect(notFound.exitCode).toBe(0);
    expect(human.stdout).toContain('status 200\ncontent-type: application/json\n\n{\n  "echoed": "[ztab-secret:personal-apis/example-api]"\n}');
  });

  it('exits 25 with --fail-http on an upstream status of 400 or more and keeps the result in the error', async () => {
    const routes = {
      [`POST /api/projects/${projectId}/submit`]: okReply({ project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true }),
      [`GET /api/projects/${projectId}`]: okReply(settledProject('executed', { status: 'executed', result: callResult(503) })),
    };

    const failed = await ztab([...callArgs, '--wait', '--fail-http'], { routes });
    const passing = await ztab([...callArgs, '--wait', '--fail-http'], {
      routes: { ...routes, [`GET /api/projects/${projectId}`]: okReply(settledProject('executed', { status: 'executed', result: callResult(204) })) },
    });

    expect(failed.envelope).toMatchObject({ ok: false, error: { code: 'provider_error', details: { reason: 'upstream_status', status: 503, projectId, operationId, result: { response: { status: 503 } } } } });
    expect(failed.exitCode).toBe(25);
    expect(passing.exitCode).toBe(0);
  });

  it('maps a failed call to its error code with the project and operation ids, so blocked_address exits 34 and dns_failed 25', async () => {
    const failing = (code: string, reason: string) => ({
      [`POST /api/projects/${projectId}/submit`]: okReply({ project: { ...project, status: 'executing' }, operations: [operation], executorEnqueued: true }),
      [`GET /api/projects/${projectId}`]: okReply(settledProject('failed', { status: 'failed', error: { code, message: 'refused', details: { reason, requestSent: false } } })),
    });

    const blocked = await ztab([...callArgs, '--wait'], { routes: failing('egress_refused', 'blocked_address') });
    const dns = await ztab([...callArgs, '--wait'], { routes: failing('provider_error', 'dns_failed') });

    expect(blocked.envelope).toMatchObject({ ok: false, error: { code: 'egress_refused', details: { reason: 'blocked_address', requestSent: false, projectId, operationId } } });
    expect(blocked.exitCode).toBe(EXIT_CODE_BY_ERROR_CODE.egress_refused);
    expect(blocked.exitCode).toBe(34);
    expect(dns.exitCode).toBe(25);
    const bare = await ztab([...callArgs, '--wait'], {
      routes: {
        [`GET /api/projects/${projectId}`]: okReply(settledProject('failed', { status: 'failed', error: { code: 'internal', message: 'failed' } })),
      },
    });
    expect(bare.envelope).toMatchObject({ ok: false, error: { code: 'internal', details: { projectId, operationId } } });
  });

  it('renders a text body, an omitted body and an unshaped result for a person, with terminal control characters escaped', async () => {
    const executedWith = (result: unknown) => ({
      [`GET /api/projects/${projectId}`]: okReply(settledProject('executed', { status: 'executed', result })),
    });
    const base = callResult(200);
    const text = await ztab([...callArgs, '--wait'], { json: false, routes: executedWith({ ...base, response: { ...base.response, body: { encoding: 'text', value: 'plain\u001b[31m' } } }) });
    const omitted = await ztab([...callArgs, '--wait'], {
      json: false,
      routes: executedWith({ ...base, response: { ...base.response, headers: {}, body: null, bodyOmitted: { reason: 'too_large', bytesRead: 9 } } }),
    });
    const unshaped = await ztab([...callArgs, '--wait'], { json: false, routes: executedWith({ odd: true }) });
    const approval = await ztab(callArgs, { json: false });

    expect(text.stdout).toBe('status 200\ncontent-type: application/json\n\nplain\\u{1b}[31m');
    expect(omitted.stdout).toBe('status 200\nbody omitted: too_large\n\n');
    expect(unshaped.stdout).toBe('{\n  "odd": true\n}');
    expect(approval.stdout).toContain('awaiting   owner');
  });

  it('reports a call the owner rejected, or one missing from the project, as not executed', async () => {
    const missing = await ztab([...callArgs, '--wait'], {
      routes: { [`GET /api/projects/${projectId}`]: okReply({ project: { ...project, status: 'cancelled' }, operations: [] }) },
    });
    expect(missing.envelope).toMatchObject({ ok: false, error: { code: 'conflict', details: { reason: 'not_executed', status: 'cancelled', projectId, operationId } } });

    const run = await ztab([...callArgs, '--wait'], {
      routes: { [`GET /api/projects/${projectId}`]: okReply(settledProject('rejected', { status: 'rejected' })) },
    });

    expect(run.envelope).toMatchObject({ ok: false, error: { code: 'conflict', details: { reason: 'not_executed', status: 'rejected', projectId, operationId } } });
    expect(run.exitCode).toBe(EXIT_CODE_BY_ERROR_CODE.conflict);
  });

  it('returns the owner wait with exit 0 when --wait times out on an approval credential', async () => {
    const run = await ztab([...callArgs, '--wait', '--wait-timeout', '1'], {
      routes: { [`GET /api/projects/${projectId}`]: okReply(settledProject('submitted', { status: 'proposed' })) },
    });
    const broken = await ztab([...callArgs, '--wait'], {
      routes: { [`GET /api/projects/${projectId}`]: errorReply(404, 'not_found', null) },
    });

    expect(run.envelope).toMatchObject({ ok: true, data: { status: 'submitted', awaiting: 'owner', projectId, operationId } });
    expect(run.exitCode).toBe(0);
    expect(broken.envelope).toMatchObject({ ok: false, error: { code: 'not_found' } });
  });

  it('cancels the draft and exits with the refusal when the proposal or the submission is refused', async () => {
    const hostRefused = await ztab(callArgs, {
      routes: { [`POST /api/projects/${projectId}/operations`]: errorReply(403, 'constraint_violation', { reason: 'host_not_allowed' }) },
    });
    const policyRefused = await ztab(callArgs, {
      routes: { [`POST /api/projects/${projectId}/submit`]: errorReply(409, 'approval_required', { reason: 'secret_policy_batch' }) },
    });
    const noProject = await ztab(callArgs, { routes: { 'POST /api/projects': errorReply(429, 'rate_limited', null) } });

    expect(requests(hostRefused.seen)).toEqual(['GET /api/registry/secrets', 'POST /api/projects', `POST /api/projects/${projectId}/operations`, `POST /api/projects/${projectId}/cancel`]);
    expect(hostRefused.exitCode).toBe(20);
    expect(reasonOf(hostRefused.envelope)).toBe('host_not_allowed');
    expect(requests(policyRefused.seen)).toContain(`POST /api/projects/${projectId}/cancel`);
    expect(policyRefused.exitCode).toBe(21);
    expect(requests(noProject.seen)).toEqual(['GET /api/registry/secrets', 'POST /api/projects']);
    expect(noProject.exitCode).toBe(24);
  });

  it('sends a JSON body from a file, a text body from stdin and form fields', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ztab-call-'));
    tempDirs.push(dir);
    const bodyFile = join(dir, 'body.json');
    await writeFile(bodyFile, '{"content":"buy milk"}');

    const json = await ztab(['call', 'personal-apis/example-api', 'post', 'https://api.example.com/v1/tasks', '--json-body', bodyFile, '--project', projectId]);
    const text = await ztab(['call', 'personal-apis/example-api', 'PUT', 'https://api.example.com/v1/notes', '--text-body', '-', '--content-type', 'text/plain', '--project', projectId], {
      stdin: 'hello',
    });
    const form = await ztab(['call', 'personal-apis/example-api', 'PATCH', 'https://api.example.com/v1/form', '--form', 'a=1', '--form', 'b=2', '--project', projectId]);

    const bodies = [json, text, form].map((run) => z.looseObject({ input: z.looseObject({ method: z.string(), body: z.unknown() }) }).parse(run.seen[1]?.body).input);
    expect(bodies).toEqual([
      expect.objectContaining({ method: 'POST', body: { kind: 'json', value: { content: 'buy milk' } } }),
      expect.objectContaining({ method: 'PUT', body: { kind: 'text', value: 'hello', contentType: 'text/plain' } }),
      expect.objectContaining({ method: 'PATCH', body: { kind: 'form', fields: [['a', '1'], ['b', '2']] } }),
    ]);
  });

  it.each([
    ['user information in the URL', ['call', 'personal-apis/example-api', 'GET', 'https://me:pw@api.example.com/v1'], 'userinfo_not_allowed'],
    ['a fragment in the URL', ['call', 'personal-apis/example-api', 'GET', 'https://api.example.com/v1#top'], 'fragment_not_allowed'],
    ['a malformed secret name', ['call', 'example-api', 'GET', 'https://api.example.com/v1'], 'secret_ref_invalid'],
    ['an unknown method', ['call', 'personal-apis/example-api', 'TRACE', 'https://api.example.com/v1'], 'method_invalid'],
    ['a malformed header', [...callArgs, '--header', 'Accept'], 'header_invalid'],
    ['two body sources', [...callArgs.slice(0, 2), 'POST', callArgs[3] ?? '', '--json-body', '-', '--form', 'a=1'], 'body_conflict'],
    ['a content type without a text body', [...callArgs, '--content-type', 'text/plain'], 'content_type_without_text_body'],
    ['a text body without a content type', [...callArgs.slice(0, 2), 'POST', callArgs[3] ?? '', '--text-body', '-'], 'content_type_required'],
    ['a malformed form field', [...callArgs.slice(0, 2), 'POST', callArgs[3] ?? '', '--form', 'novalue'], 'form_field_invalid'],
    ['a body on GET', [...callArgs, '--form', 'a=1'], 'body_not_allowed'],
    ['--wait with --project', [...callArgs, '--project', projectId, '--wait'], 'options_conflict'],
    ['--fail-http with --project', [...callArgs, '--project', projectId, '--fail-http'], 'options_conflict'],
    ['a missing body file', [...callArgs.slice(0, 2), 'POST', callArgs[3] ?? '', '--json-body', '/nonexistent/body.json'], 'ENOENT'],
    ['a missing text body file', [...callArgs.slice(0, 2), 'POST', callArgs[3] ?? '', '--text-body', '/nonexistent/body.txt', '--content-type', 'text/plain'], 'ENOENT'],
  ])('refuses %s locally with exit 2 and sends nothing', async (_name, args, reason) => {
    const run = await ztab(args);

    expect(run.envelope).toMatchObject({ ok: false, error: { code: 'validation' } });
    expect(reasonOf(run.envelope)).toBe(reason);
    expect(run.exitCode).toBe(2);
    expect(run.seen).toEqual([]);
  });

  it('refuses locally with scheme_mismatch when no rule of the host and effective port has the URL scheme', async () => {
    const mixed = okReply([
      {
        ...available[0],
        hosts: [
          { host: 'plain.example.com', scheme: 'http' },
          { host: 'api.example.com', scheme: 'https' },
          { host: 'alt.example.com', port: 8080, scheme: 'http' },
        ],
      },
    ]);
    const routes = { 'GET /api/registry/secrets': mixed };
    const call = (url: string, extra: readonly string[] = []) => ztab([...callArgs.slice(0, 3), url, '--project', projectId, ...extra], { routes });

    const httpsOnHttpRule = await call('https://plain.example.com/x');
    const httpOnHttpsRule = await call('http://api.example.com/x');
    const httpsOnHttpPort = await call('https://alt.example.com:8080/x');
    const httpOnHttpRule = await call('http://plain.example.com:80/x');
    const httpOnPortRule = await call('http://alt.example.com:8080/x');

    for (const refused of [httpsOnHttpRule, httpOnHttpsRule, httpsOnHttpPort]) {
      expect(refused.envelope).toMatchObject({ ok: false, error: { code: 'validation' } });
      expect(reasonOf(refused.envelope)).toBe('scheme_mismatch');
      expect(refused.exitCode).toBe(2);
      expect(requests(refused.seen)).toEqual(['GET /api/registry/secrets']);
    }
    expect(requests(httpOnHttpRule.seen)).toEqual(['GET /api/registry/secrets', `POST /api/projects/${projectId}/operations`]);
    expect(z.looseObject({ input: z.looseObject({}) }).parse(httpOnHttpRule.seen[1]?.body).input).not.toHaveProperty('port');
    expect(requests(httpOnPortRule.seen)).toEqual(['GET /api/registry/secrets', `POST /api/projects/${projectId}/operations`]);
  });

  it('leaves a secret discovery does not list to the server and stops on a discovery failure', async () => {
    const unlisted = await ztab([...callArgs, '--project', projectId], { routes: { 'GET /api/registry/secrets': okReply([]) } });
    const failed = await ztab([...callArgs, '--project', projectId], { routes: { 'GET /api/registry/secrets': errorReply(429, 'rate_limited', null) } });

    expect(requests(unlisted.seen)).toEqual(['GET /api/registry/secrets', `POST /api/projects/${projectId}/operations`]);
    expect(requests(failed.seen)).toEqual(['GET /api/registry/secrets']);
    expect(failed.envelope).toMatchObject({ ok: false, error: { code: 'rate_limited' } });
  });

  it('refuses invalid option values before any request', async () => {
    const run = await ztab([...callArgs, '--wait-timeout', '0']);

    expect(run.envelope).toMatchObject({ ok: false, error: { code: 'validation', message: 'Invalid call options' } });
    expect(run.seen).toEqual([]);
  });
});
