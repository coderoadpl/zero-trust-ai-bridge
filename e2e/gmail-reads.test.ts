import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { mapGoogleFailure } from '#adapters/google/errors.js';
import type { CredentialIssueOutput } from '#core/contract/index.js';
import type { Grant } from '#core/domain/index.js';

import { Bridge, envelopeData, failure, unwrap } from './harness.js';

let bridge: Bridge;

const READ_OPERATIONS = ['gmail.labels.list', 'gmail.messages.list', 'gmail.messages.get', 'gmail.threads.get'] as const;

const issueReader = async (grants: readonly Grant[]): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: `reader-${String(grants.length)}`,
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [...grants],
    }),
  );

const unconstrainedReader = (): Promise<CredentialIssueOutput> =>
  issueReader(READ_OPERATIONS.map((operationId) => ({ operationId, constraints: {} })));

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/gmail reads: descriptors, ledger rows and immediate execution', () => {
  it('serves every read operation immediately on an approval credential and records a read ledger row', async () => {
    const issued = await unconstrainedReader();
    const agent = bridge.agent(issued.token);

    const labels = unwrap(await agent.read({ operationId: 'gmail.labels.list', input: {} }));
    const list = unwrap(await agent.read({ operationId: 'gmail.messages.list', input: { labelIds: ['INBOX'] } }));
    const message = unwrap(await agent.read({ operationId: 'gmail.messages.get', input: { id: 'msg-1', format: 'metadata' } }));
    const thread = unwrap(await agent.read({ operationId: 'gmail.threads.get', input: { id: 'thr-1' } }));

    expect(bridge.gmail.calls.map((call) => call.kind)).toEqual([
      'labels.list',
      'messages.list',
      'messages.get',
      'threads.get',
    ]);
    expect(message.result).toMatchObject({ id: 'msg-1', subject: 'Alpha' });
    expect(thread.result).toMatchObject({ id: 'thr-1' });
    expect(list.result).toMatchObject({
      messages: [{ id: 'msg-1' }, { id: 'msg-2' }, { id: 'msg-3' }, { id: 'msg-4' }],
      nextPageToken: null,
    });

    for (const served of [labels, list, message, thread]) {
      const record = await bridge.app.operationRecords.findById(served.operationRecordId);
      expect(record).toMatchObject({
        operationId: served.operationId,
        kind: 'read',
        projectId: null,
        sequence: null,
        status: 'executed',
        clientRef: null,
        preState: null,
        preStateHash: null,
        error: null,
        result: served.result,
      });
    }

    const actions = await bridge.auditActions();
    expect(actions.filter((action) => action === 'read.served')).toHaveLength(4);
    expect(actions).not.toContain('approval.granted');
    expect(actions).not.toContain('operation.proposed');
    expect(unwrap(await bridge.owner.auditVerify()).seq).toBeGreaterThan(0);
  });

  it('carries the descriptor metadata of the four read operations in the catalog', async () => {
    const issued = await unconstrainedReader();
    const catalog = unwrap(await bridge.agent(issued.token).operationsCatalog());

    for (const operationId of READ_OPERATIONS) {
      const item = catalog.find((entry) => entry.id === operationId);
      expect(item).toMatchObject({ kind: 'read', readOnly: true, provider: 'gmail', riskClass: 'low' });
      expect(item?.reversible).toBeUndefined();
      expect(item?.undoReversible).toBeUndefined();
      const descriptor = bridge.app.registry.get(operationId);
      expect(descriptor?.handlers.captureState).toBeUndefined();
      expect(descriptor?.handlers.undo).toBeUndefined();
    }
  });

  it('keeps a project-associated read out of the project hash, the status and undo', async () => {
    const issued = await issueReader([
      { operationId: 'gmail.messages.list', constraints: {} },
      { operationId: 'gmail.messages.modify', constraints: {} },
    ]);
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'triage run' }));

    const served = unwrap(
      await agent.read({ operationId: 'gmail.messages.list', input: { labelIds: ['INBOX'] }, projectId: created.project.id }),
    );
    const record = await bridge.app.operationRecords.findById(served.operationRecordId);
    expect(record).toMatchObject({ projectId: created.project.id, sequence: null, kind: 'read', status: 'executed' });

    const withRead = unwrap(await agent.projectGet(created.project.id));
    expect(withRead.project.status).toBe('draft');
    expect(withRead.operations.map((operation) => operation.kind)).toEqual(['read']);

    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['X'] },
      }),
    );
    const submitted = unwrap(await agent.projectSubmit(created.project.id));
    expect(submitted.project.status).toBe('submitted');
    const reads = submitted.operations.filter((operation) => operation.kind === 'read');
    const writes = submitted.operations.filter((operation) => operation.kind === 'write');
    expect(reads.map((operation) => operation.sequence)).toEqual([null]);
    expect(reads.map((operation) => operation.status)).toEqual(['executed']);
    expect(writes.map((operation) => operation.sequence)).toEqual([1]);

    const undone = unwrap(await bridge.owner.projectUndo(created.project.id));
    expect(undone.undone).toEqual([]);
    expect(undone.skipped).toContainEqual({ operationRecordId: served.operationRecordId, reason: 'read' });
  });

  it('refuses an owner retry of a failed read instead of re-running it through the executor', async () => {
    const issued = await unconstrainedReader();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'triage run' }));
    bridge.gmail.failWith('messages.list', mapGoogleFailure({ status: 404 }));

    expect(
      failure(await agent.read({ operationId: 'gmail.messages.list', input: { labelIds: ['INBOX'] }, projectId: created.project.id })),
    ).toMatchObject({ code: 'not_found' });
    const [record] = await bridge.app.operationRecords.listByProjectId(created.project.id);
    expect(record).toMatchObject({ kind: 'read', status: 'failed' });

    expect(failure(await bridge.owner.operationRetry(record?.id ?? '', {}))).toMatchObject({
      code: 'conflict',
      message: 'Read operations must use /api/read',
    });
    expect(bridge.gmail.callsOf('messages.list')).toHaveLength(1);
    expect(await bridge.app.operationRecords.findById(record?.id ?? '')).toMatchObject({ status: 'failed' });
  });

  it('refuses a read-only descriptor proposed into a project and names /api/read', async () => {
    const issued = await unconstrainedReader();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'read by mistake' }));

    const refused = failure(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.list',
        input: { labelIds: ['INBOX'] },
      }),
    );
    expect(refused.code).toBe('validation');
    expect(refused.message).toContain('/api/read');
    expect(unwrap(await agent.projectGet(created.project.id)).operations).toEqual([]);

    const served = unwrap(
      await agent.read({ operationId: 'gmail.messages.list', input: { labelIds: ['INBOX'] }, projectId: created.project.id }),
    );
    expect(served.result).toMatchObject({ messages: [{ id: 'msg-1' }, { id: 'msg-2' }, { id: 'msg-3' }, { id: 'msg-4' }] });
  });
});

describe('e2e/gmail reads: constraints', () => {
  it('warns at issuance that a maxResults constraint without required is widened by omission', async () => {
    const issued = await issueReader([
      { operationId: 'gmail.messages.list', constraints: { maxResults: { kind: 'range', max: 10 } } },
    ]);

    expect(issued.warnings).toEqual([
      {
        operationId: 'gmail.messages.list',
        path: 'maxResults',
        reason: 'absence_widens_without_required',
        message: 'maxResults constrained but not required; an input omitting maxResults pages up to the bridge default of 100',
      },
    ]);
  });

  it('refuses a message representation the bridge cannot normalise', async () => {
    const issued = await unconstrainedReader();

    const denied = failure(await bridge.agent(issued.token).read({ operationId: 'gmail.messages.get', input: { id: 'msg-1', format: 'raw' } }));

    expect(denied.code).toBe('validation');
    expect(bridge.gmail.callsOf('messages.get')).toHaveLength(0);
  });

  it('denies a format outside the allowed set and allows the ones inside it', async () => {
    const issued = await issueReader([
      {
        operationId: 'gmail.messages.get',
        constraints: {
          id: { kind: 'pattern', regex: 'msg-[0-9]+' },
          format: { kind: 'one_of', values: ['metadata', 'minimal'], required: true },
        },
      },
    ]);
    const agent = bridge.agent(issued.token);

    const denied = failure(await agent.read({ operationId: 'gmail.messages.get', input: { id: 'msg-1', format: 'full' } }));
    expect(denied.code).toBe('constraint_violation');
    expect(denied.details).toMatchObject({ path: 'format', kind: 'one_of' });

    unwrap(await agent.read({ operationId: 'gmail.messages.get', input: { id: 'msg-1', format: 'metadata' } }));
    expect(failure(await agent.read({ operationId: 'gmail.messages.get', input: { id: 'msg-1' } }))).toMatchObject({
      code: 'constraint_violation',
      details: { reason: 'required_absent' },
    });
    expect(bridge.gmail.callsOf('messages.get')).toHaveLength(1);
  });

  it('scopes reads with required labelIds and includeSpamTrash', async () => {
    const issued = await issueReader([
      {
        operationId: 'gmail.messages.list',
        constraints: {
          labelIds: { kind: 'one_of', values: ['INBOX'], required: true },
          includeSpamTrash: { kind: 'exact', value: false, required: true },
        },
      },
    ]);
    const agent = bridge.agent(issued.token);

    expect(
      failure(await agent.read({ operationId: 'gmail.messages.list', input: { includeSpamTrash: false } })),
    ).toMatchObject({ code: 'constraint_violation', details: { path: 'labelIds', reason: 'required_absent' } });
    expect(
      failure(await agent.read({ operationId: 'gmail.messages.list', input: { labelIds: ['INBOX'] } })),
    ).toMatchObject({ code: 'constraint_violation', details: { path: 'includeSpamTrash', reason: 'required_absent' } });
    expect(
      failure(
        await agent.read({
          operationId: 'gmail.messages.list',
          input: { labelIds: ['UNREAD'], includeSpamTrash: false },
        }),
      ),
    ).toMatchObject({ code: 'constraint_violation', details: { path: 'labelIds', kind: 'one_of' } });
    expect(
      failure(
        await agent.read({
          operationId: 'gmail.messages.list',
          input: { labelIds: ['INBOX'], includeSpamTrash: true },
        }),
      ),
    ).toMatchObject({ code: 'constraint_violation', details: { path: 'includeSpamTrash', kind: 'exact' } });

    unwrap(await agent.read({ operationId: 'gmail.messages.list', input: { labelIds: ['INBOX'], includeSpamTrash: false } }));
    expect(bridge.gmail.callsOf('messages.list')).toHaveLength(1);
  });

  it('documents that a q pattern is advisory because OR widens the query past it', async () => {
    const issued = await issueReader([
      {
        operationId: 'gmail.messages.list',
        constraints: { q: { kind: 'pattern', regex: 'alpha.*', required: true } },
      },
    ]);
    const agent = bridge.agent(issued.token);

    const scoped = unwrap(await agent.read({ operationId: 'gmail.messages.list', input: { q: 'alpha' } }));
    expect(scoped.result).toMatchObject({ messages: [{ id: 'msg-1' }] });

    const widened = unwrap(await agent.read({ operationId: 'gmail.messages.list', input: { q: 'alpha OR gamma' } }));
    expect(widened.result).toMatchObject({ messages: [{ id: 'msg-1' }, { id: 'msg-3' }] });
    expect(bridge.gmail.callsOf('messages.list')[1]?.args).toMatchObject({ q: 'alpha OR gamma' });
    expect(
      failure(await agent.read({ operationId: 'gmail.messages.list', input: {} })),
    ).toMatchObject({ code: 'constraint_violation', details: { path: 'q', reason: 'required_absent' } });
  });
});

describe('e2e/gmail reads: pagination and the CLI', () => {
  it('pages the message list to the maxResults cap and stores every page body', async () => {
    const issued = await unconstrainedReader();
    bridge.gmail.pageSize = 2;

    const served = unwrap(
      await bridge.agent(issued.token).read({ operationId: 'gmail.messages.list', input: { maxResults: 3 } }),
    );

    expect(served.result).toMatchObject({
      messages: [{ id: 'msg-1' }, { id: 'msg-2' }, { id: 'msg-3' }],
      nextPageToken: '3',
    });
    expect(bridge.gmail.callsOf('messages.list').map((call) => call.args)).toEqual([
      { maxResults: 3 },
      { maxResults: 1, pageToken: '2' },
    ]);

    const record = await bridge.app.operationRecords.findById(served.operationRecordId);
    expect(record?.result).toEqual(served.result);
    expect(record?.input).toEqual({ maxResults: 3 });

    const events = await bridge.auditEvents();
    const calls = events.filter((event) => event.action === 'google.call');
    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call.subject.operationRecordId).toBe(served.operationRecordId);
      expect(call.callKind).toBe('execute');
    }
  });

  it('drives every read through the gmail CLI commands in --json mode', async () => {
    const issued = await unconstrainedReader();

    const labels = await bridge.cli(['gmail', 'labels', 'list'], issued.token);
    const list = await bridge.cli(['gmail', 'messages', 'list', '--query', 'alpha', '--max', '2'], issued.token);
    const message = await bridge.cli(['gmail', 'messages', 'get', 'msg-1', '--format', 'metadata'], issued.token);
    const thread = await bridge.cli(['gmail', 'threads', 'get', 'thr-1'], issued.token);

    for (const run of [labels, list, message, thread]) {
      expect(run.code).toBe(0);
      expect(run.envelope.ok).toBe(true);
    }
    expect(envelopeData(labels)).toMatchObject({ operationId: 'gmail.labels.list' });
    expect(envelopeData(list)).toMatchObject({
      operationId: 'gmail.messages.list',
      result: { messages: [{ id: 'msg-1' }] },
    });
    expect(envelopeData(message)).toMatchObject({ operationId: 'gmail.messages.get' });
    expect(envelopeData(thread)).toMatchObject({ operationId: 'gmail.threads.get' });
    expect(bridge.gmail.callsOf('messages.list')[0]?.args).toMatchObject({ q: 'alpha', maxResults: 2 });
  });
});
