import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';

import type { SecretCreateInput } from '#core/contract/index.js';
import type { Grant } from '#core/domain/index.js';

import { Bridge, envelopeData, envelopeError, unwrap, type CliRun } from './harness.js';
import { exposedForms } from './scrub-oracle.js';

const planted = 'planted-e2e-VALUE-0123456789abcdef';
const approvalMarker = '[ztab-secret:apis/echo]';
const autoMarker = '[ztab-secret:apis/auto-echo]';

const secretHosts: SecretCreateInput['hosts'] = [
  { host: 'echo.fake.test', scheme: 'https' },
  { host: 'private.fake.test', scheme: 'https' },
];

const callGrant: Grant = {
  operationId: 'http.request',
  constraints: {
    pool: { kind: 'exact', value: 'apis', required: true },
    secret: { kind: 'pattern', regex: '.+', required: true },
    method: { kind: 'one_of', values: ['GET', 'POST'] },
    host: { kind: 'pattern', regex: '.+' },
    path: { kind: 'pattern', regex: '/.*' },
  },
};

const pendingSchema = z.object({ status: z.literal('submitted'), awaiting: z.literal('owner'), projectId: z.uuid(), operationId: z.uuid() });
const executedSchema = z.object({
  status: z.literal('executed'),
  projectId: z.uuid(),
  operationId: z.uuid(),
  result: z.looseObject({
    request: z.looseObject({ headers: z.record(z.string(), z.string()) }),
    response: z.looseObject({ status: z.number(), body: z.unknown(), scrubbed: z.number() }),
  }),
});
const recordSchema = z.looseObject({
  status: z.string(),
  result: z.looseObject({ request: z.looseObject({ headers: z.record(z.string(), z.string()) }), response: z.looseObject({ status: z.number() }) }),
});
const reasonSchema = z.looseObject({ reason: z.string(), requestSent: z.boolean().optional() });

let bridge: Bridge;
let approvalToken: string;
let autoToken: string;
let gmailToken: string;
const runs: CliRun[] = [];

const ztab = async (args: readonly string[], token: string): Promise<CliRun> => {
  const run = await bridge.cli(args, token);
  runs.push(run);
  return run;
};

beforeAll(async () => {
  bridge = await Bridge.start();
  const pool = unwrap(await bridge.owner.secretPoolCreate({ name: 'apis' }));
  const binding: Omit<SecretCreateInput, 'name'> = {
    poolId: pool.id,
    value: planted,
    placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' },
    hosts: secretHosts,
  };
  unwrap(await bridge.owner.secretCreate({ ...binding, name: 'echo' }));
  unwrap(await bridge.owner.secretCreate({ ...binding, name: 'auto-echo', approvalPolicy: 'auto' }));
  approvalToken = unwrap(await bridge.owner.credentialIssue({ name: 'call-approval', executionMode: 'approval', grants: [callGrant] })).token;
  autoToken = unwrap(
    await bridge.owner.credentialIssue({ name: 'call-auto', executionMode: 'auto', allowHighRiskAuto: true, grants: [callGrant] }),
  ).token;
  gmailToken = unwrap(
    await bridge.owner.credentialIssue({
      name: 'mail-only',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [{ operationId: 'gmail.labels.list', constraints: {} }],
    }),
  ).token;
}, 120_000);

afterAll(async () => {
  for (const run of runs) expect(exposedForms(`${run.stdout}${run.stderr}`, [planted])).toEqual([]);
  expect(exposedForms(JSON.stringify(await bridge.auditEvents()), [planted])).toEqual([]);
  await bridge.close();
});

describe('e2e/secret calls through ztab against the fake egress', () => {
  it('lists the secrets each credential may use and nothing to a credential without an http.request grant', async () => {
    const listed = await ztab(['secrets', 'available'], autoToken);
    const none = await ztab(['secrets', 'available'], gmailToken);

    expect(listed.code).toBe(0);
    expect(envelopeData(listed)).toEqual([
      { pool: 'apis', name: 'auto-echo', placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, hosts: secretHosts, approvalPolicy: 'auto', effectiveApproval: 'auto' },
      { pool: 'apis', name: 'echo', placement: { kind: 'header', name: 'Authorization', scheme: 'bearer' }, hosts: secretHosts, approvalPolicy: 'batch', effectiveApproval: 'refused' },
    ]);
    expect(none.code).toBe(0);
    expect(envelopeData(none)).toEqual([]);
  }, 120_000);

  it('makes an approval credential call wait for the owner, then lets the agent read the redacted result', async () => {
    const call = await ztab(['call', 'apis/echo', 'GET', 'https://echo.fake.test/echo?q=1'], approvalToken);
    expect(call.code).toBe(0);
    const pending = pendingSchema.parse(envelopeData(call));
    const waited = await ztab(['call', 'apis/echo', 'GET', 'https://echo.fake.test/other', '--wait', '--wait-timeout', '1'], approvalToken);
    expect(waited.code).toBe(0);
    expect(pendingSchema.parse(envelopeData(waited)).awaiting).toBe('owner');

    const before = await ztab(['op', 'show', pending.operationId], approvalToken);
    expect(envelopeData(before)).toMatchObject({ status: 'proposed', result: null });
    const preview = unwrap(await bridge.owner.projectPreview(pending.projectId));
    unwrap(await bridge.owner.projectApprove(pending.projectId, { expectedProjectHash: preview.project.projectHash ?? '' }));
    await bridge.waitForOperation(pending.operationId, ['executed']);

    const shown = await ztab(['op', 'show', pending.operationId], approvalToken);
    const stored = recordSchema.parse(envelopeData(shown));
    expect(stored.status).toBe('executed');
    expect(stored.result.request.headers.authorization).toBe(approvalMarker);
    expect(stored.result.response.status).toBe(200);
    expect(shown.stdout).toContain(approvalMarker);
  }, 120_000);

  it('returns the scrubbed echo at once for an auto credential calling an auto secret', async () => {
    const call = await ztab(['call', 'apis/auto-echo', 'POST', 'https://echo.fake.test/echo', '--form', 'note=hello', '--wait'], autoToken);

    expect(call.code).toBe(0);
    const executed = executedSchema.parse(envelopeData(call));
    expect(executed.result.response.status).toBe(200);
    expect(executed.result.response.scrubbed).toBeGreaterThan(0);
    expect(JSON.stringify(executed.result.response.body)).toContain(autoMarker);
    expect(executed.result.request.headers.authorization).toBe(autoMarker);
    const batch = await ztab(['call', 'apis/echo', 'GET', 'https://echo.fake.test/echo', '--wait'], autoToken);
    expect(batch.code).toBe(21);
    expect(envelopeError(batch)).toMatchObject({ code: 'approval_required', details: { reason: 'secret_policy_batch' } });
  }, 120_000);

  it('exits 20 for a host outside the secret allowlist and 34 for a host that resolves to a blocked address', async () => {
    const offList = await ztab(['call', 'apis/auto-echo', 'GET', 'https://other.fake.test/echo', '--wait'], autoToken);
    const blocked = await ztab(['call', 'apis/auto-echo', 'GET', 'https://private.fake.test/echo', '--wait'], autoToken);

    expect(offList.code).toBe(20);
    expect(envelopeError(offList)).toMatchObject({ code: 'constraint_violation' });
    expect(reasonSchema.parse(envelopeError(offList).details).reason).toBe('host_not_allowed');
    expect(blocked.code).toBe(34);
    expect(envelopeError(blocked)).toMatchObject({ code: 'egress_refused' });
    expect(reasonSchema.parse(envelopeError(blocked).details)).toMatchObject({ reason: 'blocked_address', requestSent: false });
  }, 120_000);

  it('refuses userinfo and fragments in the URL before contacting the bridge', async () => {
    const userinfo = await ztab(['call', 'apis/auto-echo', 'GET', 'https://me:pw@echo.fake.test/echo'], autoToken);
    const fragment = await ztab(['call', 'apis/auto-echo', 'GET', 'https://echo.fake.test/echo#top'], autoToken);

    expect([userinfo.code, fragment.code]).toEqual([2, 2]);
    expect([reasonSchema.parse(envelopeError(userinfo).details).reason, reasonSchema.parse(envelopeError(fragment).details).reason]).toEqual([
      'userinfo_not_allowed',
      'fragment_not_allowed',
    ]);
  }, 120_000);
});
