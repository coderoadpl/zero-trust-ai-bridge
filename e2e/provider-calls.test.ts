import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { mapGoogleFailure } from '#adapters/google/errors.js';
import type { CredentialIssueOutput } from '#core/contract/index.js';

import { Bridge, envelopeData, envelopeError, failure, unwrap } from './harness.js';

let bridge: Bridge;

const timeout = mapGoogleFailure(new Error('socket hang up'));
const tooManyRequests = mapGoogleFailure({ status: 429 });

const issueSenderCredential = async (): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: 'sender',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [{ operationId: 'gmail.messages.send', constraints: {} }],
    }),
  );

const issueTriageCredential = async (): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: 'triage',
      connectionId: bridge.connection,
      executionMode: 'auto',
      grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
    }),
  );

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/l: an uncertain send is never re-sent by the bridge', () => {
  it('lands in failed with uncertain_outcome and only an owner-confirmed retry may send again', async () => {
    const issued = await issueSenderCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'outbound' }));
    const proposed = unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.send',
        input: { to: ['alice@example.com'], subject: 'Digest', body: 'Body' },
      }),
    );
    const recordId = proposed.records[0]?.id ?? '';
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    bridge.gmail.failWith('messages.send', timeout);

    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForOperation(recordId, ['failed']);

    const record = unwrap(await bridge.owner.operationGet(recordId));
    expect(record.error?.code).toBe('uncertain_outcome');
    expect(record.attempts).toBe(1);
    expect(bridge.gmail.callsOf('messages.send')).toHaveLength(1);
    expect(bridge.gmail.mailbox.sent).toHaveLength(0);

    const refused = await bridge.cli(['op', 'retry', recordId]);
    expect(refused.code).toBe(6);
    expect(envelopeError(refused).code).toBe('conflict');
    expect(bridge.gmail.callsOf('messages.send')).toHaveLength(1);

    const confirmed = await bridge.cli(['op', 'retry', recordId, '--confirmed-outcome']);
    expect(confirmed.code).toBe(0);
    expect(envelopeData(confirmed)).toMatchObject({ status: 'executed' });
    expect(bridge.gmail.callsOf('messages.send')).toHaveLength(2);
    expect(bridge.gmail.mailbox.sent).toHaveLength(1);
  });
});

describe('e2e/m: retries of idempotent calls', () => {
  it('audits one google.call per provider call of a throttled batch, not one per ledger row', async () => {
    const issued = await issueTriageCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'triage run' }));
    const messageIds = ['msg-1', 'msg-2', 'msg-3', 'msg-4'];
    for (const id of messageIds) {
      unwrap(
        await agent.projectOperationPropose(created.project.id, {
          operationId: 'gmail.messages.modify',
          input: { id, addLabelIds: ['X'] },
        }),
      );
    }
    bridge.gmail.failWith('messages.modify', tooManyRequests, tooManyRequests);

    unwrap(await agent.projectSubmit(created.project.id));
    await bridge.waitForProject(created.project.id, ['executed']);

    expect(bridge.gmail.callsOf('messages.modify')).toHaveLength(messageIds.length + 2);
    for (const id of messageIds) expect(bridge.gmail.labelsForMessage(id)).toContain('X');
    const records = unwrap(await bridge.owner.projectGet(created.project.id)).operations;
    expect(records).toHaveLength(messageIds.length);
    expect(records.map((record) => record.attempts)).toEqual(messageIds.map(() => 1));
    const googleCalls = (await bridge.auditEvents()).filter((event) => event.action === 'google.call');
    expect(googleCalls).toHaveLength(bridge.gmail.calls.length);
    expect([...new Set(googleCalls.map((event) => event.callKind))].sort()).toEqual(['capture', 'execute']);
    expect(googleCalls.length).toBeGreaterThan(2 * records.length);
  });
});

describe('e2e/n: the owner probe', () => {
  it('reports the observed scope outcome, audits a probe call and writes no ledger row', async () => {
    const probed = await bridge.cli(['google', 'probe', '--operation', 'gmail.labels.list']);

    expect(probed.code).toBe(0);
    expect(envelopeData(probed)).toMatchObject({
      operationId: 'gmail.labels.list',
      accountEmail: 'owner@example.com',
      outcome: 'granted',
      status: 200,
      errorCode: null,
      scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
    });

    const events = await bridge.auditEvents();
    const probes = events.filter((event) => event.callKind === 'probe');
    expect(probes).toHaveLength(1);
    expect(probes[0]?.subject).toEqual({ connectionId: bridge.connection });
    expect(bridge.gmail.calls.map((call) => call.kind)).toEqual(['labels.list']);
    expect(unwrap(await bridge.owner.projectsList())).toEqual([]);
  });

  it('refuses an unknown operation and an unknown connection', async () => {
    expect(failure(await bridge.owner.connectionProbe({ operationId: 'gmail.messages.delete' })).code).toBe(
      'not_found',
    );
    expect(
      failure(
        await bridge.owner.connectionProbe({
          operationId: 'gmail.labels.list',
          connectionId: '123e4567-e89b-42d3-a456-426614174999',
        }),
      ).code,
    ).toBe('not_found');
    expect(bridge.gmail.calls).toHaveLength(0);
  });

  it('is refused for an agent bearer', async () => {
    const issued = await issueTriageCredential();

    const denied = failure(await bridge.agent(issued.token).connectionProbe({ operationId: 'gmail.labels.list' }));

    expect(denied.code).toBe('forbidden');
  });
});
