import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { CredentialIssueOutput } from '#core/contract/index.js';

import { Bridge, unwrap } from './harness.js';

let bridge: Bridge;

const bearerSecret = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';
const unknownAgentToken = `ztab_00000000-0000-4000-8000-00000000f101_${bearerSecret}`;
const unknownOwnerToken = `ztabo_00000000-0000-4000-8000-00000000f102_${bearerSecret}`;

const issueApprovalCredential = async (): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: 'triage',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
    }),
  );

const getOperations = (token: string): Promise<Response> =>
  fetch(`${bridge.baseUrl}/api/registry/operations`, { headers: { authorization: `Bearer ${token}` } });

const getCredentials = (token: string): Promise<Response> =>
  fetch(`${bridge.baseUrl}/api/credentials`, { headers: { authorization: `Bearer ${token}` } });

beforeEach(async () => {
  bridge = await Bridge.start({ failedAuthPerMinute: 2 });
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/r: failed auth buckets stay isolated', () => {
  it('allows a valid owner approval after agent and owner auth floods fill their buckets', async () => {
    const issued = await issueApprovalCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'rate-limit approval' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['X'] },
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    const now = bridge.app.clock.nowIso();
    bridge.app.clock.nowIso = () => now;

    expect((await getOperations(unknownAgentToken)).status).toBe(401);
    expect((await getOperations(unknownAgentToken)).status).toBe(401);
    const agentLimited = await getOperations(unknownAgentToken);

    expect(agentLimited.status).toBe(429);
    await expect(agentLimited.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited', details: { bucket: 'failed_auth_peer' } },
    });

    expect((await getCredentials(unknownOwnerToken)).status).toBe(401);
    expect((await getCredentials(unknownOwnerToken)).status).toBe(401);
    const ownerLimited = await getCredentials(unknownOwnerToken);

    expect(ownerLimited.status).toBe(429);
    await expect(ownerLimited.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited', details: { bucket: 'failed_auth_owner_peer' } },
    });
    expect((await getCredentials(unknownOwnerToken)).status).toBe(429);
    expect((await getCredentials(unknownOwnerToken)).status).toBe(429);
    const ownerFailures = (await bridge.auditEvents())
      .filter((event) => event.action === 'owner.auth_failed')
      .map((event) => event.payload);
    expect(ownerFailures).toMatchObject([
      { reason: 'invalid_owner_token' },
      { reason: 'invalid_owner_token' },
      { reason: 'failed_auth_limit_reached', limit: 2 },
    ]);

    const approved = unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );

    expect(approved.executorEnqueued).toBe(true);
  });
});
