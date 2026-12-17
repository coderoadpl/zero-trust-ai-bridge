import { sql } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { projectGetOutputSchema, type CredentialIssueOutput, type ProjectGetOutput } from '#core/contract/index.js';
import { providerError } from '#core/domain/index.js';

import { Bridge, envelopeData, failure, payloadOf, unwrap } from './harness.js';

let bridge: Bridge;

const issueTriageCredential = async (): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: 'triage',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [
        { operationId: 'gmail.messages.list', constraints: {} },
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

const proposedProject = async (
  token: string,
  items: readonly { id: string; addLabelIds?: readonly string[]; removeLabelIds?: readonly string[] }[],
): Promise<ProjectGetOutput> => {
  const agent = bridge.agent(token);
  const created = unwrap(await agent.projectCreate({ name: 'triage run' }));
  unwrap(
    await agent.projectOperationPropose(created.project.id, {
      items: items.map((item) => ({ operationId: 'gmail.messages.modify', input: { ...item } })),
    }),
  );
  return unwrap(await agent.projectSubmit(created.project.id));
};

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/a: credential issuance, reads and constrained proposals', () => {
  it('serves reads immediately, denies out-of-constraint proposals and submits the project', async () => {
    const issued = await issueTriageCredential();
    expect(issued.token).toMatch(/^ztab_[0-9a-f-]{36}_[A-Za-z0-9_-]{43}$/u);
    expect(issued.credential.executionMode).toBe('approval');

    const readRun = await bridge.cli(
      ['read', 'gmail.messages.list', '--input', '{"labelIds":["INBOX"]}'],
      issued.token,
    );
    expect(readRun.code).toBe(0);
    expect(readRun.envelope.ok).toBe(true);
    expect(bridge.gmail.callsOf('messages.list')).toHaveLength(1);
    expect(unwrap(await bridge.agent(issued.token).projectsList())).toEqual([]);

    const afterRead = await bridge.auditActions();
    expect(afterRead).toContain('read.served');
    expect(afterRead).toContain('google.call');
    expect(afterRead).not.toContain('operation.proposed');

    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'triage run' }));
    const proposed = unwrap(
      await agent.projectOperationPropose(created.project.id, {
        items: [
          { operationId: 'gmail.messages.modify', input: { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] } },
          { operationId: 'gmail.messages.modify', input: { id: 'msg-2', addLabelIds: ['Y'] } },
          { operationId: 'gmail.messages.modify', input: { id: 'msg-3', addLabelIds: ['X', 'Y'] } },
        ],
      }),
    );
    expect(proposed.records).toHaveLength(3);
    expect(proposed.created).toBe(true);

    const denied = failure(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['SPAM'] },
      }),
    );
    expect(denied.code).toBe('validation');

    const stillThree = unwrap(await agent.projectGet(created.project.id));
    expect(stillThree.operations).toHaveLength(3);

    const denials = (await bridge.auditEvents())
      .filter((event) => event.action === 'operation.proposed')
      .map(payloadOf)
      .filter((payload) => payload.denied === true);
    expect(denials).toEqual([
      expect.objectContaining({ operationId: 'gmail.messages.modify', denied: true }),
    ]);

    const submitted = unwrap(await agent.projectSubmit(created.project.id));
    expect(submitted.project.status).toBe('submitted');
    expect(submitted.awaiting).toBe('owner');
    expect(submitted.executorEnqueued).toBe(false);
    expect(submitted.project.projectHash).not.toBeNull();
    expect(submitted.operations.map((operation) => operation.sequence)).toEqual([1, 2, 3]);
  });

  it('denies an unconstrained argument under closed-world evaluation', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'half-constrained',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.messages.modify', constraints: { addLabelIds: { kind: 'one_of', values: ['X'] } } }],
      }),
    );
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'closed world' }));
    const denied = failure(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['X'] },
      }),
    );

    expect(denied.code).toBe('constraint_violation');
  });
});

describe('e2e/b: preview and approval binding', () => {
  it('stores a preview block and a bound pre-state hash, and refuses wrong or missing previews', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [
      { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] },
    ]);
    const projectId = submitted.project.id;
    const projectHash = submitted.project.projectHash ?? '';

    const wrongHash = failure(await bridge.owner.projectApprove(projectId, { expectedProjectHash: 'deadbeef' }));
    expect(wrongHash.code).toBe('approval_invalid');

    const withoutPreview = failure(await bridge.owner.projectApprove(projectId, { expectedProjectHash: projectHash }));
    expect(withoutPreview.code).toBe('approval_invalid');
    expect(withoutPreview.message).toBe('Preview required');

    const previewed = unwrap(await bridge.owner.projectPreview(projectId));
    const item = previewed.operations[0];
    expect(item?.preview).toMatchObject({
      block: {
        kind: 'group',
        blocks: [
          { kind: 'resource', id: 'msg-1', title: 'Alpha', meta: { from: 'alice@example.com', labels: 'INBOX, UNREAD' } },
          { kind: 'diff', label: 'Labels', adding: ['X'], removing: ['UNREAD'] },
        ],
      },
      untrusted: [],
    });
    expect(item?.preStateHash).toMatch(/^[0-9a-f]{64}$/u);
    expect(item?.previewedAt).not.toBeNull();
    const previewCalls = (await bridge.auditEvents()).filter(
      (event) => event.action === 'google.call' && event.subject.operationRecordId === item?.id,
    );
    expect([...new Set(previewCalls.map((event) => event.callKind))].sort()).toEqual(['capture', 'preview']);

    const approved = unwrap(await bridge.owner.projectApprove(projectId, { expectedProjectHash: previewed.project.projectHash ?? '' }));
    expect(approved.executorEnqueued).toBe(true);

    await bridge.waitForProject(projectId, ['executed']);
    const approval = await bridge.app.approvals.findByOperationRecordId(item?.id ?? '');
    expect(approval?.boundPreStateHash).toBe(item?.preStateHash);
    expect(approval?.boundInputHash).toBe(item?.inputHash);
  });

  it('approves from the owner CLI by previewing first and waiting to terminal status', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [{ id: 'msg-1', addLabelIds: ['X'] }]);

    const firstRun = await bridge.cli(['project', 'approve', submitted.project.id]);
    expect(firstRun.code).toBe(22);

    const run = await bridge.cli(['project', 'approve', submitted.project.id, '--wait', '--wait-timeout', '5']);
    const detail = projectGetOutputSchema.parse(envelopeData(run));

    expect(run.code).toBe(0);
    expect(detail.project.status).toBe('executed');
    expect(detail.operations[0]?.preStateHash).toMatch(/^[0-9a-f]{64}$/u);
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD', 'X']);
    const approval = await bridge.app.approvals.findByOperationRecordId(detail.operations[0]?.id ?? '');
    expect(approval?.boundInputHash).toBe(detail.operations[0]?.inputHash);
    const callKinds = (await bridge.auditEvents())
      .filter((event) => event.action === 'google.call' && event.subject.operationRecordId === detail.operations[0]?.id)
      .map((event) => event.callKind);
    expect(callKinds).toEqual(expect.arrayContaining(['preview', 'capture', 'execute']));
  });

  it('renders a target Google cannot serve as unavailable and refuses to approve it', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [{ id: 'msg-1', addLabelIds: ['X'] }]);
    const projectId = submitted.project.id;
    bridge.gmail.failWith('messages.get', providerError('Gmail is unavailable'));

    const previewed = unwrap(await bridge.owner.projectPreview(projectId));

    expect(previewed.operations[0]?.preview).toMatchObject({ block: { kind: 'unavailable' }, untrusted: [] });
    expect(previewed.operations[0]?.preStateHash).toBeNull();
    const refused = failure(
      await bridge.owner.projectApprove(projectId, { expectedProjectHash: previewed.project.projectHash ?? '' }),
    );
    expect(refused.code).toBe('approval_invalid');
    expect(bridge.gmail.callsOf('messages.modify')).toHaveLength(0);
  });
});

describe('e2e/c: execution against the fake mailbox', () => {
  it('captures pre-state, applies exactly the proposed changes and audits every google call', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [
      { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] },
      { id: 'msg-2', addLabelIds: ['Y'] },
      { id: 'msg-3', addLabelIds: ['X', 'Y'], removeLabelIds: ['UNREAD'] },
    ]);
    const projectId = submitted.project.id;
    const previewed = unwrap(await bridge.owner.projectPreview(projectId));
    unwrap(await bridge.owner.projectApprove(projectId, { expectedProjectHash: previewed.project.projectHash ?? '' }));
    await bridge.waitForProject(projectId, ['executed']);

    const detail = unwrap(await bridge.owner.projectGet(projectId));
    expect(detail.project.status).toBe('executed');
    expect(detail.operations.map((operation) => operation.status)).toEqual(['executed', 'executed', 'executed']);
    expect(detail.operations.every((operation) => operation.preStateHash !== null)).toBe(true);

    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'X']);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'Y']);
    expect(bridge.gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'X', 'Y']);
    expect(bridge.gmail.labelsForMessage('msg-4')).toEqual(['INBOX']);

    const googleCalls = (await bridge.auditEvents()).filter((event) => event.action === 'google.call');
    expect(googleCalls).toHaveLength(bridge.gmail.calls.length);
    expect(googleCalls.map((event) => event.callKind).filter((kind) => kind === 'execute')).toHaveLength(3);
    expect(bridge.gmail.callsOf('messages.modify')).toHaveLength(3);
  });
});

describe('e2e/d: undo', () => {
  it('restores the mailbox by label set and refuses a second undo', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [
      { id: 'msg-1', addLabelIds: ['X'], removeLabelIds: ['UNREAD'] },
      { id: 'msg-3', addLabelIds: ['Y'] },
    ]);
    const projectId = submitted.project.id;
    const previewed = unwrap(await bridge.owner.projectPreview(projectId));
    unwrap(await bridge.owner.projectApprove(projectId, { expectedProjectHash: previewed.project.projectHash ?? '' }));
    await bridge.waitForProject(projectId, ['executed']);

    const undoRun = await bridge.cli(['project', 'undo', projectId]);
    expect(undoRun.code).toBe(0);

    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
    expect(bridge.gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'UNREAD']);

    const afterUndo = unwrap(await bridge.owner.projectGet(projectId));
    const originals = afterUndo.operations.filter((operation) => operation.kind === 'write');
    const undoRecords = afterUndo.operations.filter((operation) => operation.kind === 'undo');
    expect(originals.map((operation) => operation.status)).toEqual(['undone', 'undone']);
    expect(undoRecords.map((operation) => operation.status)).toEqual(['executed', 'executed']);
    expect(afterUndo.project.status).toBe('undone');

    const second = unwrap(await bridge.owner.projectUndo(projectId));
    expect(second.undone).toHaveLength(0);
    expect(second.skipped.map((entry) => entry.reason).sort()).toEqual([
      'already undone',
      'already undone',
      'kind: undo',
      'kind: undo',
    ]);
  });

  it('reports partially_undone while one executed item is still standing', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [
      { id: 'msg-1', addLabelIds: ['X'] },
      { id: 'msg-3', addLabelIds: ['Y'] },
    ]);
    const projectId = submitted.project.id;
    const previewed = unwrap(await bridge.owner.projectPreview(projectId));
    unwrap(await bridge.owner.projectApprove(projectId, { expectedProjectHash: previewed.project.projectHash ?? '' }));
    await bridge.waitForProject(projectId, ['executed']);

    const executed = unwrap(await bridge.owner.projectGet(projectId));
    const first = executed.operations.find((operation) => operation.kind === 'write')?.id ?? '';
    unwrap(await bridge.owner.operationUndo(first));

    const afterOne = unwrap(await bridge.owner.projectGet(projectId));
    expect(afterOne.project.status).toBe('partially_undone');
  });
});

describe('e2e/e: per-item reject and stale targets', () => {
  it('rejects a single item and executes the rest', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [
      { id: 'msg-1', addLabelIds: ['X'] },
      { id: 'msg-2', addLabelIds: ['Y'] },
    ]);
    const projectId = submitted.project.id;
    const previewed = unwrap(await bridge.owner.projectPreview(projectId));
    const rejectId = previewed.operations[1]?.id ?? '';
    unwrap(
      await bridge.owner.projectApprove(projectId, {
        expectedProjectHash: previewed.project.projectHash ?? '',
        rejectItemIds: [rejectId],
      }),
    );
    const executedId = previewed.operations[0]?.id ?? '';
    await bridge.waitForOperation(executedId, ['executed']);

    const detail = unwrap(await bridge.owner.projectGet(projectId));
    expect(detail.operations.find((operation) => operation.id === rejectId)?.status).toBe('rejected');
    expect(detail.operations.find((operation) => operation.id === executedId)?.status).toBe('executed');
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD', 'X']);
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX']);
    expect(detail.project.status).toBe('executed');

    const replay = failure(
      await bridge.owner.projectApprove(projectId, {
        expectedProjectHash: previewed.project.projectHash ?? '',
        rejectItemIds: [rejectId],
      }),
    );
    expect(replay.code).toBe('conflict');
  });

  it('fails a target mutated between preview and execution unless the owner allows stale anchors', async () => {
    const issued = await issueTriageCredential();
    const stale = await proposedProject(issued.token, [{ id: 'msg-2', addLabelIds: ['X'] }]);
    const stalePreviewed = unwrap(await bridge.owner.projectPreview(stale.project.id));
    bridge.gmail.setMessageLabels('msg-2', ['INBOX', 'UNREAD']);
    unwrap(await bridge.owner.projectApprove(stale.project.id, { expectedProjectHash: stalePreviewed.project.projectHash ?? '' }));
    await bridge.waitForProject(stale.project.id, ['failed']);

    const staleDetail = unwrap(await bridge.owner.projectGet(stale.project.id));
    expect(staleDetail.operations[0]?.status).toBe('failed');
    expect(staleDetail.operations[0]?.error?.code).toBe('stale_target');
    expect(bridge.gmail.labelsForMessage('msg-2')).toEqual(['INBOX', 'UNREAD']);

    const allowed = await proposedProject(issued.token, [{ id: 'msg-3', addLabelIds: ['Y'] }]);
    const allowedPreviewed = unwrap(await bridge.owner.projectPreview(allowed.project.id));
    bridge.gmail.setMessageLabels('msg-3', ['INBOX']);
    unwrap(
      await bridge.owner.projectApprove(allowed.project.id, {
        expectedProjectHash: allowedPreviewed.project.projectHash ?? '',
        allowStale: true,
      }),
    );
    await bridge.waitForProject(allowed.project.id, ['executed']);
    expect(bridge.gmail.labelsForMessage('msg-3')).toEqual(['INBOX', 'Y']);
  });
});

describe('e2e/b2: execution binding to the submitted credential settings', () => {
  it('refuses to execute a submitted project after the credential row is switched to auto in the database', async () => {
    const issued = await issueTriageCredential();
    const submitted = await proposedProject(issued.token, [{ id: 'msg-1', addLabelIds: ['X'] }]);
    expect(submitted.project).toMatchObject({ status: 'submitted', boundExecutionMode: 'approval', boundAllowHighRiskAuto: false });

    await bridge.execSql(sql`update credentials set execution_mode = 'auto' where id = ${issued.credential.id}`);
    await bridge.boot();
    const previewed = unwrap(await bridge.owner.projectPreview(submitted.project.id));
    unwrap(await bridge.owner.projectApprove(submitted.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }));
    await bridge.waitForProject(submitted.project.id, ['failed']);

    const detail = unwrap(await bridge.owner.projectGet(submitted.project.id));
    expect(detail.operations[0]).toMatchObject({
      status: 'failed',
      error: { code: 'approval_invalid', details: { reason: 'execution_binding_changed' } },
    });
    expect(bridge.gmail.callsOf('messages.modify')).toHaveLength(0);
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);
  });
});
