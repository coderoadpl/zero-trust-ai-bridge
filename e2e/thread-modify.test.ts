import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { CredentialIssueOutput, ProjectGetOutput } from '#core/contract/index.js';
import { providerError } from '#core/domain/index.js';

import { Bridge, unwrap } from './harness.js';

let bridge: Bridge;

const issueThreadCredential = (): Promise<CredentialIssueOutput> =>
  bridge.owner
    .credentialIssue({
      name: 'thread triage',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [
        {
          operationId: 'gmail.threads.modify',
          constraints: {
            id: { kind: 'pattern', regex: 'thr-[0-9]+' },
            addLabelIds: { kind: 'one_of', values: ['X', 'Y'] },
            removeLabelIds: { kind: 'one_of', values: ['UNREAD'] },
          },
        },
      ],
    })
    .then(unwrap);

const executedThreadProject = async (token: string): Promise<ProjectGetOutput> => {
  const agent = bridge.agent(token);
  const created = unwrap(await agent.projectCreate({ name: 'thread triage run' }));
  unwrap(
    await agent.projectOperationPropose(created.project.id, {
      operationId: 'gmail.threads.modify',
      input: { id: 'thr-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] },
    }),
  );
  unwrap(await agent.projectSubmit(created.project.id));
  const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
  unwrap(await bridge.owner.projectApprove(created.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }));
  await bridge.waitForProject(created.project.id, ['executed']);
  return unwrap(await bridge.owner.projectGet(created.project.id));
};

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/gmail thread modify: per-message capture, preview and undo', () => {
  it('previews the affected message count and the label diff re-fetched from Google', async () => {
    const issued = await issueThreadCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'thread preview' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.threads.modify',
        input: { id: 'thr-1', addLabelIds: ['X'] },
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));

    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));

    expect(previewed.operations[0]?.preview).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', id: 'thr-1', title: 'Alpha' },
          { kind: 'count', label: 'Affected messages', value: 2 },
          { kind: 'diff', label: 'Labels', adding: ['X'], removing: [] },
        ],
      },
      untrusted: [],
    });
    const previewCalls = (await bridge.auditEvents()).filter((event) => event.callKind === 'preview');
    expect(previewCalls).toHaveLength(2);
  });

  it('leaves the original undo_failed and the undo record failed on a partial restore, then restores on retry', async () => {
    const issued = await issueThreadCredential();
    const executed = await executedThreadProject(issued.token);
    const original = executed.operations[0];
    expect(original?.preState).toEqual({
      id: 'thr-1',
      messages: [
        { id: 'msg-1', labelIds: ['INBOX', 'UNREAD'], historyId: '101' },
        { id: 'msg-2', labelIds: ['INBOX'], historyId: '102' },
      ],
    });
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'X']);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'X']);

    bridge.gmail.failWith('messages.modify', providerError('Fake Gmail failure for messages.modify'));
    const failedUndo = unwrap(await bridge.owner.operationUndo(original?.id ?? ''));

    expect(failedUndo.original.status).toBe('undo_failed');
    expect(failedUndo.undoRecord.status).toBe('failed');
    const perMessage = {
      messages: [
        { id: 'msg-1', status: 'failed', code: 'provider_error' },
        { id: 'msg-2', status: 'restored' },
      ],
    };
    expect(failedUndo.undoRecord.error).toMatchObject({
      code: 'provider_error',
      message: 'Restored 1 of 2 thread messages',
      details: perMessage,
    });
    expect(failedUndo.original.error).toMatchObject({
      code: 'undo_failed',
      details: { message: 'Restored 1 of 2 thread messages', details: perMessage },
    });
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'X']);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX']);

    const retried = unwrap(await bridge.owner.operationUndo(original?.id ?? ''));

    expect(retried.original.status).toBe('undone');
    expect(retried.undoRecord.status).toBe('executed');
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX']);
    expect(bridge.gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'UNREAD']);
  });
});
