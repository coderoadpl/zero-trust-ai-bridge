import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  credentialIssueOutputSchema,
  projectCreateOutputSchema,
  projectUndoOutputSchema,
} from '#core/contract/index.js';

import { Bridge, envelopeData, envelopeError, unwrap, type CliRun } from './harness.js';

let bridge: Bridge;

interface LabelChange {
  semantic: string;
  input: { id: string; addLabelIds?: readonly string[]; removeLabelIds?: readonly string[] };
  expected: readonly string[];
  restored: readonly string[];
}

const CHANGES: readonly LabelChange[] = [
  {
    semantic: 'mark read',
    input: { id: 'msg-1', removeLabelIds: ['UNREAD'] },
    expected: ['INBOX'],
    restored: ['INBOX', 'UNREAD'],
  },
  {
    semantic: 'mark unread',
    input: { id: 'msg-2', addLabelIds: ['UNREAD'] },
    expected: ['INBOX', 'UNREAD'],
    restored: ['INBOX'],
  },
  {
    semantic: 'archive',
    input: { id: 'msg-3', removeLabelIds: ['INBOX'] },
    expected: ['UNREAD'],
    restored: ['INBOX', 'UNREAD'],
  },
  {
    semantic: 'star',
    input: { id: 'msg-4', addLabelIds: ['STARRED'] },
    expected: ['INBOX', 'STARRED'],
    restored: ['INBOX'],
  },
];

const succeeded = (run: CliRun): unknown => {
  expect({ code: run.code, stdout: run.stdout }).toEqual({ code: 0, stdout: run.stdout });
  return envelopeData(run);
};

const issueTriageToken = async (): Promise<string> => {
  const run = await bridge.cli([
    'cred',
    'create',
    '--name',
    'read-state triage',
    '--connection',
    bridge.connection,
    '--mode',
    'auto',
    '--allow',
    'gmail.messages.modify',
    '--constrain',
    'gmail.messages.modify:id~=msg-[0-9]+',
    '--constrain',
    'gmail.messages.modify:addLabelIds=STARRED|UNREAD',
    '--constrain',
    'gmail.messages.modify:removeLabelIds=INBOX|UNREAD',
  ]);
  return credentialIssueOutputSchema.parse(succeeded(run)).token;
};

const proposeEveryChange = async (token: string): Promise<string> => {
  const created = projectCreateOutputSchema.parse(succeeded(await bridge.cli(['project', 'create', '--name', 'read-state sweep'], token)));
  for (const change of CHANGES) {
    succeeded(
      await bridge.cli(
        ['op', 'propose', 'gmail.messages.modify', '--project', created.project.id, '--input', JSON.stringify(change.input)],
        token,
      ),
    );
  }
  return created.project.id;
};

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/gmail message modify: read state, archive and star through one operation', () => {
  it('runs every label semantic through gmail.messages.modify and undoes them from the CLI', async () => {
    const token = await issueTriageToken();
    const projectId = await proposeEveryChange(token);

    succeeded(await bridge.cli(['project', 'submit', projectId], token));
    await bridge.waitForProject(projectId, ['executed']);

    for (const change of CHANGES) {
      expect({ semantic: change.semantic, labels: bridge.gmail.labelsForMessage(change.input.id) }).toEqual({
        semantic: change.semantic,
        labels: change.expected,
      });
    }

    const executed = unwrap(await bridge.owner.projectGet(projectId));
    expect(executed.operations.map((operation) => operation.operationId)).toEqual(CHANGES.map(() => 'gmail.messages.modify'));
    expect(executed.operations.map((operation) => operation.status)).toEqual(CHANGES.map(() => 'executed'));
    expect(executed.operations.map((operation) => operation.preState)).toEqual([
      { id: 'msg-1', labelIds: ['INBOX', 'UNREAD'], historyId: '101' },
      { id: 'msg-2', labelIds: ['INBOX'], historyId: '102' },
      { id: 'msg-3', labelIds: ['INBOX', 'UNREAD'], historyId: '103' },
      { id: 'msg-4', labelIds: ['INBOX'], historyId: '104' },
    ]);

    const undone = projectUndoOutputSchema.parse(succeeded(await bridge.cli(['project', 'undo', projectId])));
    expect(undone.skipped).toEqual([]);
    expect(undone.undone.map((entry) => entry.undoRecord.kind)).toEqual(CHANGES.map(() => 'undo'));

    for (const change of CHANGES) {
      expect({ semantic: change.semantic, labels: bridge.gmail.labelsForMessage(change.input.id) }).toEqual({
        semantic: change.semantic,
        labels: change.restored,
      });
    }
  });

  it('undoes the undo, because the compensation of a modify is itself a captured modify', async () => {
    const token = await issueTriageToken();
    const created = projectCreateOutputSchema.parse(
      succeeded(await bridge.cli(['project', 'create', '--name', 'undo of undo'], token)),
    );
    succeeded(
      await bridge.cli(
        ['op', 'propose', 'gmail.messages.modify', '--project', created.project.id, '--input', '{"id":"msg-1","removeLabelIds":["UNREAD"]}'],
        token,
      ),
    );
    succeeded(await bridge.cli(['project', 'submit', created.project.id], token));
    await bridge.waitForProject(created.project.id, ['executed']);
    const executed = unwrap(await bridge.owner.projectGet(created.project.id));

    const undone = unwrap(await bridge.owner.operationUndo(executed.operations[0]?.id ?? ''));
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);

    const redone = unwrap(await bridge.owner.operationUndo(undone.undoRecord.id));

    expect(redone.original).toMatchObject({ id: undone.undoRecord.id, status: 'undone' });
    expect(redone.undoRecord).toMatchObject({ kind: 'undo', status: 'executed', preState: { id: 'msg-1' } });
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX']);
  });

  it('denies a label the credential was not constrained to allow', async () => {
    const token = await issueTriageToken();
    const created = projectCreateOutputSchema.parse(
      succeeded(await bridge.cli(['project', 'create', '--name', 'out of scope'], token)),
    );

    const denied = await bridge.cli(
      ['op', 'propose', 'gmail.messages.modify', '--project', created.project.id, '--input', '{"id":"msg-1","addLabelIds":["Label_9"]}'],
      token,
    );

    expect(envelopeError(denied).code).toBe('constraint_violation');
    expect(denied.code).toBe(20);
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
  });
});
