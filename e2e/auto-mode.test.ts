import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { CredentialIssueOutput } from '#core/contract/index.js';

import { Bridge, envelopeError, failure, unwrap } from './harness.js';

let bridge: Bridge;

const issueAutoCredential = async (): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: 'auto triage',
      connectionId: bridge.connection,
      executionMode: 'auto',
      grants: [
        {
          operationId: 'gmail.messages.modify',
          constraints: {
            id: { kind: 'pattern', regex: 'msg-[0-9]+' },
            addLabelIds: { kind: 'one_of', values: ['X', 'Y'] },
            removeLabelIds: { kind: 'one_of', values: ['UNREAD'] },
          },
        },
      ],
    }),
  );

const executedProject = async (
  token: string,
  items: readonly { id: string; addLabelIds: readonly string[] }[],
): Promise<string> => {
  const agent = bridge.agent(token);
  const created = unwrap(await agent.projectCreate({ name: 'auto run' }));
  unwrap(
    await agent.projectOperationPropose(created.project.id, {
      items: items.map((item) => ({ operationId: 'gmail.messages.modify', input: { ...item } })),
    }),
  );
  const submitted = unwrap(await agent.projectSubmit(created.project.id));
  expect(submitted.executorEnqueued).toBe(true);
  expect(submitted.awaiting).toBeUndefined();
  await bridge.waitForProject(created.project.id, ['executed']);
  return created.project.id;
};

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/f: auto mode and the kill switch', () => {
  it('refuses a non-reversible grant at issuance', async () => {
    const denied = failure(
      await bridge.owner.credentialIssue({
        name: 'auto sender',
        connectionId: bridge.connection,
        executionMode: 'auto',
        grants: [{ operationId: 'gmail.messages.send', constraints: {} }],
      }),
    );

    expect(denied.code).toBe('not_reversible');
  });

  it('executes reversible operations on submit without owner approval', async () => {
    const issued = await issueAutoCredential();
    const projectId = await executedProject(issued.token, [
      { id: 'msg-1', addLabelIds: ['X'] },
      { id: 'msg-2', addLabelIds: ['Y'] },
    ]);

    const detail = unwrap(await bridge.owner.projectGet(projectId));
    expect(detail.operations.map((operation) => operation.status)).toEqual(['executed', 'executed']);
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD', 'X']);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'Y']);

    const actions = await bridge.auditActions();
    expect(actions).not.toContain('approval.granted');
    expect(actions).toContain('operation.executed');
    expect(await bridge.app.approvals.findByOperationRecordId(detail.operations[0]?.id ?? '')).toBeNull();
  });

  it('blocks agent writes but keeps owner undo working, and blocks undo entirely on "all"', async () => {
    const issued = await issueAutoCredential();
    const agentProjectId = await executedProject(issued.token, [{ id: 'msg-1', addLabelIds: ['X'] }]);
    const otherProjectId = await executedProject(issued.token, [{ id: 'msg-2', addLabelIds: ['Y'] }]);
    const draft = unwrap(await bridge.agent(issued.token).projectCreate({ name: 'blocked run' }));

    await bridge.reboot({ killSwitch: 'agent-writes' });

    const blocked = await bridge.cli(
      ['op', 'propose', 'gmail.messages.modify', '--project', draft.project.id, '--input', '{"id":"msg-3","addLabelIds":["X"]}'],
      issued.token,
    );
    expect(blocked.code).toBe(4);
    expect(envelopeError(blocked).code).toBe('forbidden');
    expect(bridge.gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'UNREAD']);

    const undone = unwrap(await bridge.owner.projectUndo(agentProjectId));
    expect(undone.undone).toHaveLength(1);
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);

    await bridge.reboot({ killSwitch: 'all' });

    const refused = unwrap(await bridge.owner.projectUndo(otherProjectId));
    expect(refused.undone).toHaveLength(0);
    expect(refused.skipped.map((entry) => entry.reason)).toEqual(['forbidden']);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'Y']);
  });
});
