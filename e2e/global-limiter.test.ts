import { readFile } from 'node:fs/promises';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { Bridge, unwrap } from './harness.js';

let bridge: Bridge;

const globalLimit = 30;
const forgedOwnerToken = 'ztabo_00000000-0000-4000-8000-00000000f201_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12';

const getOperations = (authorization: string): Promise<Response> =>
  fetch(`${bridge.baseUrl}/api/registry/operations`, { headers: { authorization } });

const floodUntilLimited = async (agentToken: string): Promise<Response> => {
  for (let attempt = 0; attempt <= globalLimit; attempt += 1) {
    const response = await getOperations(`Bearer ${agentToken}`);
    if (response.status === 429) return response;
    expect(response.status).toBe(200);
  }
  throw new Error('The agent flood never exhausted the global bucket');
};

beforeEach(async () => {
  bridge = await Bridge.start({ globalRequestsPerMinute: globalLimit });
});

afterEach(async () => {
  vi.restoreAllMocks();
  await bridge.close();
});

describe('e2e/s: the shared global limiter keeps owner controls reachable', () => {
  it('lets a valid owner approve, revoke and engage the kill switch after an agent flood exhausts the global bucket', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'flooder',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
      }),
    );
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'global limit approval' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['X'] },
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));

    const sampleTime = bridge.app.clock.nowIso();
    vi.spyOn(bridge.app.clock, 'nowIso').mockReturnValue(sampleTime);
    const limited = await floodUntilLimited(issued.token);
    await expect(limited.json()).resolves.toMatchObject({
      ok: false,
      error: { code: 'rate_limited', details: { bucket: 'global_requests_per_minute', limit: globalLimit } },
    });
    expect((await fetch(`${bridge.baseUrl}/api/health`)).status).toBe(429);
    expect((await getOperations(`Bearer ${forgedOwnerToken}`)).status).toBe(429);

    const approved = unwrap(
      await bridge.owner.projectApprove(created.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }),
    );
    expect(approved.executorEnqueued).toBe(true);
    await bridge.waitForProject(created.project.id, ['executed']);
    const revoked = unwrap(await bridge.owner.credentialRevoke(issued.credential.id));
    expect(revoked.credential.revokedAt).not.toBeNull();

    await bridge.reboot({ globalRequestsPerMinute: globalLimit, killSwitch: 'agent-writes' });

    await expect(bridge.owner.ownerHealth()).resolves.toMatchObject({
      ok: true,
      value: { killSwitch: 'agent-writes', globalLimiter: 'shared' },
    });
  });

  it('keeps a valid owner approve and session whoami working after a forged owner-shaped flood', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'forger',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
      }),
    );
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'forged owner flood' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['X'] },
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    const ownerToken = (await readFile(bridge.cliEnv().ZTAB_OWNER_TOKEN_FILE ?? '', 'utf8')).trim();
    const login = await fetch(`${bridge.baseUrl}/api/owner/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ownerToken }),
    });
    const sessionCookie = (login.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    expect(sessionCookie).toMatch(/^ztab_session=/u);

    for (let index = 0; index < 200; index += 1) {
      await fetch(`${bridge.baseUrl}/api/health/live`, { headers: { cookie: `ztab_session=forged${String(index)}` } });
      await fetch(`${bridge.baseUrl}/api/health/live`, { headers: { authorization: `Bearer ${forgedOwnerToken}` } });
    }

    const approved = unwrap(
      await bridge.owner.projectApprove(created.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }),
    );
    expect(approved.executorEnqueued).toBe(true);
    const whoami = await fetch(`${bridge.baseUrl}/api/owner/whoami`, { headers: { cookie: sessionCookie } });
    expect(whoami.status).toBe(200);
    await expect(whoami.json()).resolves.toMatchObject({ ok: true, data: { actor: 'owner', via: 'session' } });
  }, 120_000);
});
