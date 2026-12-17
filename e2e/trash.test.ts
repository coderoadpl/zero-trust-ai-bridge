import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { CredentialIssueOutput } from '#core/contract/index.js';

import { Bridge, envelopeError, failure, payloadOf, unwrap } from './harness.js';

let bridge: Bridge;

const issueTrasher = async (): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: 'auto trasher',
      connectionId: bridge.connection,
      executionMode: 'auto',
      allowHighRiskAuto: true,
      grants: [{ operationId: 'gmail.messages.trash', constraints: { id: { kind: 'pattern', regex: 'msg-[0-9]+' } } }],
    }),
  );

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/gmail trash: high risk, reversible by capture, never permanent', () => {
  it('refuses an auto credential granting the high-risk trash until the owner acknowledges it', async () => {
    const denied = failure(
      await bridge.owner.credentialIssue({
        name: 'auto trasher',
        connectionId: bridge.connection,
        executionMode: 'auto',
        grants: [{ operationId: 'gmail.messages.trash', constraints: {} }],
      }),
    );
    expect(denied.code).toBe('validation');
    expect(denied.message).toContain('allowHighRiskAuto');

    const refusedRun = await bridge.cli([
      'cred',
      'create',
      '--name',
      'auto trasher',
      '--connection',
      bridge.connection,
      '--mode',
      'auto',
      '--allow',
      'gmail.messages.trash',
    ]);
    expect(refusedRun.code).toBe(2);
    expect(envelopeError(refusedRun).code).toBe('validation');

    const acknowledged = await issueTrasher();
    expect(acknowledged.credential.allowHighRiskAuto).toBe(true);
    const issuedEvent = (await bridge.auditEvents()).find((event) => event.action === 'credential.issued');
    if (issuedEvent === undefined) throw new Error('expected a credential.issued audit event');
    expect(payloadOf(issuedEvent)).toMatchObject({ allowHighRiskAuto: true });
  });

  it('trashes an archived message and undoes it back to the captured label set', async () => {
    bridge.gmail.setMessageLabels('msg-2', ['UNREAD', 'X']);
    const issued = await issueTrasher();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'trash sweep' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        items: [{ operationId: 'gmail.messages.trash', input: { id: 'msg-2' } }],
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    await bridge.waitForProject(created.project.id, ['executed']);

    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['TRASH', 'UNREAD', 'X']);
    const executed = unwrap(await bridge.owner.projectGet(created.project.id));
    expect(executed.operations.map((operation) => operation.preState)).toEqual([
      { id: 'msg-2', labelIds: ['UNREAD', 'X'], historyId: '103', trashed: false },
    ]);

    const undone = unwrap(await bridge.owner.projectUndo(created.project.id));
    expect(undone.skipped).toEqual([]);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['UNREAD', 'X']);
    expect(bridge.gmail.calls.map((call) => call.kind).filter((kind) => kind !== 'messages.get')).toEqual([
      'messages.trash',
      'messages.untrash',
      'messages.modify',
    ]);
  });

  it('serves a catalog without permanent delete and refuses to propose one', async () => {
    const catalog = unwrap(await bridge.owner.operationsCatalog());
    expect(catalog.map((operation) => operation.id)).not.toContain('gmail.messages.delete');
    expect(catalog.map((operation) => operation.id)).not.toContain('gmail.threads.delete');
    for (const denied of ['messages.delete', 'threads.delete', 'https://mail.google.com/']) {
      expect(JSON.stringify(catalog)).not.toContain(denied);
    }

    expect(
      failure(
        await bridge.owner.credentialIssue({
          name: 'deleter',
          connectionId: bridge.connection,
          executionMode: 'approval',
          grants: [{ operationId: 'gmail.messages.delete', constraints: {} }],
        }),
      ).code,
    ).toBe('validation');

    const issued = await issueTrasher();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'delete attempt' }));
    const refused = failure(
      await agent.projectOperationPropose(created.project.id, {
        items: [{ operationId: 'gmail.messages.delete', input: { id: 'msg-1' } }],
      }),
    );

    expect(refused.code).toBe('not_found');
    expect(bridge.gmail.calls).toEqual([]);
  });
});
