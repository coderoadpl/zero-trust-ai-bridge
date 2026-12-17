import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { CredentialIssueOutput, ProjectGetOutput } from '#core/contract/index.js';
import { providerError, type JsonObject } from '#core/domain/index.js';

import { Bridge, failure, unwrap } from './harness.js';

let bridge: Bridge;

const draftInput = {
  to: ['alice@example.com'],
  subject: '[agent] Weekly digest',
  body: 'Line one.\nLine two.',
};

const issueCreatorCredential = (): Promise<CredentialIssueOutput> =>
  bridge.owner
    .credentialIssue({
      name: 'drafter',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [
        { operationId: 'gmail.labels.create', constraints: { name: { kind: 'pattern', regex: 'agent/.*' } } },
        {
          operationId: 'gmail.drafts.create',
          constraints: {
            to: { kind: 'pattern', regex: '[^@]+@example\\.com' },
            subject: { kind: 'pattern', regex: '\\[agent\\] .*' },
          },
        },
      ],
    })
    .then(unwrap);

const executedProject = async (
  token: string,
  item: { operationId: string; input: JsonObject },
): Promise<ProjectGetOutput> => {
  const agent = bridge.agent(token);
  const created = unwrap(await agent.projectCreate({ name: 'creation run' }));
  unwrap(await agent.projectOperationPropose(created.project.id, item));
  unwrap(await agent.projectSubmit(created.project.id));
  const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
  unwrap(
    await bridge.owner.projectApprove(created.project.id, {
      expectedProjectHash: previewed.project.projectHash ?? '',
    }),
  );
  await bridge.waitForProject(created.project.id, ['executed']);
  return unwrap(await bridge.owner.projectGet(created.project.id));
};

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/gmail creation: labels', () => {
  it('captures the label snapshot, creates the label and deletes it again on undo', async () => {
    const issued = await issueCreatorCredential();
    const executed = await executedProject(issued.token, {
      operationId: 'gmail.labels.create',
      input: { name: 'agent/triage' },
    });
    const record = executed.operations[0];

    expect(record?.preState).toEqual({ name: 'agent/triage', existing: [] });
    expect(record?.preview).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', provider: 'gmail' },
          { kind: 'count', label: 'Existing labels with this name', value: 0 },
          { kind: 'count', label: 'Existing labels', value: 5 },
        ],
      },
      untrusted: [{ label: 'Label name', value: 'agent/triage' }],
    });
    expect(record?.result).toEqual({ id: 'Label_6', name: 'agent/triage' });
    expect(bridge.gmail.mailbox.labels.map((label) => label.name)).toContain('agent/triage');

    const undone = unwrap(await bridge.owner.operationUndo(record?.id ?? ''));

    expect(undone.original.status).toBe('undone');
    expect(undone.undoRecord.status).toBe('executed');
    expect(bridge.gmail.mailbox.labels.map((label) => label.name)).not.toContain('agent/triage');
  });

  it('refuses the compensation with undo_failed once mail has been filed under the created label', async () => {
    const issued = await issueCreatorCredential();
    const executed = await executedProject(issued.token, {
      operationId: 'gmail.labels.create',
      input: { name: 'agent/triage' },
    });
    const record = executed.operations[0];
    bridge.gmail.setMessageLabels('msg-1', ['INBOX', 'Label_6']);

    const refused = unwrap(await bridge.owner.operationUndo(record?.id ?? ''));

    expect(refused.original.status).toBe('undo_failed');
    expect(refused.undoRecord.status).toBe('failed');
    expect(refused.undoRecord.error).toMatchObject({
      code: 'undo_failed',
      message: 'Label Label_6 has messages filed under it',
    });
    expect(bridge.gmail.mailbox.labels.map((label) => label.name)).toContain('agent/triage');
    expect(bridge.gmail.callsOf('labels.delete')).toHaveLength(0);
  });

  it('cannot be undone twice, because the compensation is permanent at Google', async () => {
    const issued = await issueCreatorCredential();
    const executed = await executedProject(issued.token, {
      operationId: 'gmail.labels.create',
      input: { name: 'agent/triage' },
    });
    const undone = unwrap(await bridge.owner.operationUndo(executed.operations[0]?.id ?? ''));

    const denied = failure(await bridge.owner.operationUndo(undone.undoRecord.id));

    expect(denied.code).toBe('not_reversible');
  });

  it('executes two label creations in one project, because the anchor covers only the proposed name', async () => {
    const issued = await issueCreatorCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'creation run' }));
    for (const name of ['agent/one', 'agent/two']) {
      unwrap(await agent.projectOperationPropose(created.project.id, { operationId: 'gmail.labels.create', input: { name } }));
    }
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForProject(created.project.id, ['executed']);

    const executed = unwrap(await bridge.owner.projectGet(created.project.id));

    expect(executed.project.status).toBe('executed');
    expect(executed.operations.map((operation) => operation.status)).toEqual(['executed', 'executed']);
    expect(bridge.gmail.mailbox.labels.map((label) => label.name)).toEqual(
      expect.arrayContaining(['agent/one', 'agent/two']),
    );
  });

  it('fails the item with stale_target when the proposed name is taken between preview and execution', async () => {
    const issued = await issueCreatorCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'creation run' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.labels.create',
        input: { name: 'agent/triage' },
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    await bridge.gmail.createLabel({ name: 'agent/triage' });
    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForProject(created.project.id, ['failed']);

    const executed = unwrap(await bridge.owner.projectGet(created.project.id));

    expect(executed.operations[0]?.error).toMatchObject({ code: 'stale_target' });
  });
});

describe('e2e/gmail creation: drafts', () => {
  it('denies an out-of-domain recipient at proposal time, before anything reaches Google', async () => {
    const issued = await issueCreatorCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'draft run' }));

    const denied = failure(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.drafts.create',
        input: { ...draftInput, to: ['mallory@evil.test'] },
      }),
    );

    expect(denied.code).toBe('constraint_violation');
    expect(denied.details).toMatchObject({ path: 'to', kind: 'pattern' });
    expect(bridge.gmail.mailbox.drafts).toHaveLength(0);
    expect(bridge.gmail.calls).toHaveLength(0);
  });

  it('previews the normalised input, then re-renders the stored draft from Google after creation', async () => {
    const issued = await issueCreatorCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'draft run' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.drafts.create',
        input: draftInput,
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));

    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    expect(previewed.operations[0]?.preview).toEqual({
      block: {
        kind: 'group',
        blocks: [
          {
            kind: 'resource',
            provider: 'gmail',
            id: bridge.connection,
            title: 'personal',
            subtitle: 'owner@example.com',
            meta: {},
          },
          { kind: 'count', label: 'Recipients', value: 1 },
          { kind: 'text', label: 'To', value: 'alice@example.com' },
        ],
      },
      untrusted: [
        { label: 'Subject', value: '[agent] Weekly digest' },
        { label: 'Body', value: 'Line one.\nLine two.' },
      ],
    });
    expect(previewed.operations[0]?.preStateHash).not.toBeNull();

    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForProject(created.project.id, ['executed']);
    const executed = unwrap(await bridge.owner.projectGet(created.project.id));
    const record = executed.operations[0];

    expect(record?.preState).toEqual({});
    expect(record?.result).toEqual({
      id: 'draft-1',
      message: { id: 'draft-message-1', threadId: 'draft-thread-1', labelIds: ['DRAFT'] },
      historyId: '1',
      snippet: 'Line one.\nLine two.',
    });
    expect(record?.preview).toEqual(previewed.operations[0]?.preview);
    expect(record?.previewedAt).toEqual(previewed.operations[0]?.previewedAt);
    expect(record?.resultPreview).toEqual({
      block: {
        kind: 'group',
        blocks: [
          {
            kind: 'resource',
            provider: 'gmail',
            id: 'draft-1',
            title: 'personal',
            subtitle: 'owner@example.com',
            meta: {},
          },
          { kind: 'count', label: 'Recipients', value: 1 },
        ],
      },
      untrusted: [],
    });
    expect(bridge.gmail.mailbox.drafts).toHaveLength(1);
  });

  it('stays executed when the re-render after creation cannot reach Google', async () => {
    const issued = await issueCreatorCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'draft run' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.drafts.create',
        input: draftInput,
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    bridge.gmail.failWith('drafts.get', providerError('Gmail is unavailable'), providerError('Gmail is unavailable'));

    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForProject(created.project.id, ['executed']);
    const record = unwrap(await bridge.owner.projectGet(created.project.id)).operations[0];

    expect(record?.status).toBe('executed');
    expect(record?.result).toMatchObject({ id: 'draft-1' });
    expect(record?.preview).toMatchObject({
      block: { blocks: [{ kind: 'resource' }, { kind: 'count', label: 'Recipients' }, { kind: 'text', label: 'To' }] },
      untrusted: [{ label: 'Subject' }, { label: 'Body' }],
    });
    expect(record?.resultPreview).toBeNull();
    expect(bridge.gmail.mailbox.drafts).toHaveLength(1);
  });

  it('deletes an untouched draft on undo and refuses one the owner has edited', async () => {
    const issued = await issueCreatorCredential();
    const edited = await executedProject(issued.token, { operationId: 'gmail.drafts.create', input: draftInput });
    bridge.gmail.editDraft('draft-1', 'The owner rewrote this draft');

    const refused = unwrap(await bridge.owner.operationUndo(edited.operations[0]?.id ?? ''));

    expect(refused.original.status).toBe('undo_failed');
    expect(refused.undoRecord.error).toMatchObject({
      code: 'undo_failed',
      message: 'Draft draft-1 changed since creation',
    });
    expect(bridge.gmail.mailbox.drafts).toHaveLength(1);
    expect(bridge.gmail.callsOf('drafts.delete')).toHaveLength(0);

    const untouched = await executedProject(issued.token, { operationId: 'gmail.drafts.create', input: draftInput });
    const undone = unwrap(await bridge.owner.operationUndo(untouched.operations[0]?.id ?? ''));

    expect(undone.original.status).toBe('undone');
    expect(bridge.gmail.mailbox.drafts.map((draft) => draft.id)).toEqual(['draft-1']);
  });
});
