import { sql } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { Bridge, envelopeError, unwrap } from './harness.js';

let bridge: Bridge;

const RATE_LIMIT_BURST_BUDGET_MS = 10_000;

// why: the limiter counts per calendar minute, so a burst straddling the boundary is counted against two windows and stays under the cap
const waitForAWholeRateLimitWindow = (): Promise<void> => {
  const remaining = 60_000 - (Date.now() % 60_000);
  return remaining >= RATE_LIMIT_BURST_BUDGET_MS
    ? Promise.resolve()
    : new Promise((resolve) => {
        setTimeout(resolve, remaining);
      });
};

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/g: rate limits', () => {
  beforeEach(waitForAWholeRateLimitWindow);

  it('rejects inbound requests over requestsPerMinute with 429 and CLI exit 24', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'chatty',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.messages.list', constraints: {} }],
        rateLimit: { requestsPerMinute: 2 },
      }),
    );

    const first = await bridge.cli(['ops', 'catalog'], issued.token);
    const second = await bridge.cli(['ops', 'catalog'], issued.token);
    const third = await bridge.cli(['ops', 'catalog'], issued.token);

    expect([first.code, second.code]).toEqual([0, 0]);
    expect(third.code).toBe(24);
    expect(envelopeError(third).code).toBe('rate_limited');

    const response = await fetch(`${bridge.baseUrl}/api/registry/operations`, {
      headers: { authorization: `Bearer ${issued.token}` },
    });
    expect(response.status).toBe(429);
  });

  it('never lets parallel requests exceed requestsPerMinute', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'parallel',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [{ operationId: 'gmail.messages.list', constraints: {} }],
        rateLimit: { requestsPerMinute: 5 },
      }),
    );

    const responses = await Promise.all(
      Array.from({ length: 40 }, () =>
        fetch(`${bridge.baseUrl}/api/registry/operations`, {
          headers: { authorization: `Bearer ${issued.token}` },
        }),
      ),
    );
    const statuses = responses.map((response) => response.status);

    expect(statuses.filter((status) => status === 200)).toHaveLength(5);
    expect(statuses.filter((status) => status === 429)).toHaveLength(35);
  });

  it('fails the items that exceed googleCallsPerMinute and keeps executing the batch', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'batch',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'gmail.messages.modify',
            constraints: {
              id: { kind: 'pattern', regex: 'msg-[0-9]+' },
              addLabelIds: { kind: 'one_of', values: ['X'] },
            },
          },
        ],
        rateLimit: { requestsPerMinute: 500, googleCallsPerMinute: 4 },
      }),
    );
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'batch run' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        items: ['msg-1', 'msg-2', 'msg-3', 'msg-4'].map((id) => ({
          operationId: 'gmail.messages.modify',
          input: { id, addLabelIds: ['X'] },
        })),
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForProject(created.project.id, ['partially_failed']);

    const detail = unwrap(await bridge.owner.projectGet(created.project.id));
    const statuses = detail.operations.map((operation) => operation.status);
    expect(statuses).toEqual(['executed', 'executed', 'failed', 'failed']);
    expect(detail.operations.slice(2).map((operation) => operation.error?.code)).toEqual([
      'rate_limited',
      'rate_limited',
    ]);
    expect(bridge.gmail.labelsForMessage('msg-1')).toContain('X');
    expect(bridge.gmail.labelsForMessage('msg-3')).not.toContain('X');
    expect(bridge.gmail.labelsForMessage('msg-4')).not.toContain('X');
  });

  it('lets the owner undo after the agent spent its googleCallsPerMinute and still audits every undo call', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'batch',
        connectionId: bridge.connection,
        executionMode: 'approval',
        grants: [
          {
            operationId: 'gmail.messages.modify',
            constraints: {
              id: { kind: 'pattern', regex: 'msg-[0-9]+' },
              addLabelIds: { kind: 'one_of', values: ['X'] },
            },
          },
        ],
        rateLimit: { requestsPerMinute: 500, googleCallsPerMinute: 4 },
      }),
    );
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'batch run' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        items: ['msg-1', 'msg-2'].map((id) => ({ operationId: 'gmail.messages.modify', input: { id, addLabelIds: ['X'] } })),
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
    unwrap(await bridge.owner.projectApprove(created.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }));
    await bridge.waitForProject(created.project.id, ['executed']);
    expect(bridge.gmail.labelsForMessage('msg-1')).toContain('X');

    const undone = unwrap(await bridge.owner.projectUndo(created.project.id));

    expect(undone.skipped).toEqual([]);
    expect(undone.undone.map((item) => item.original.status)).toEqual(['undone', 'undone']);
    expect(bridge.gmail.labelsForMessage('msg-1')).not.toContain('X');
    expect(bridge.gmail.labelsForMessage('msg-2')).not.toContain('X');
    const undoRecordIds = undone.undone.map((item) => item.undoRecord.id).sort();
    const auditedUndoRecords = new Set(
      (await bridge.auditEvents())
        .filter((event) => event.action === 'google.call' && event.callKind === 'undo')
        .map((event) => event.subject.operationRecordId),
    );
    expect([...auditedUndoRecords].sort()).toEqual(undoRecordIds);
  });
});

describe('e2e/h: interrupted execution recovery', () => {
  it('marks rows left executing as interrupted at boot and refuses a blind retry of a non-idempotent operation', async () => {
    const issued = unwrap(
      await bridge.owner.credentialIssue({
        name: 'drafter',
        connectionId: bridge.connection,
        executionMode: 'auto',
        grants: [{ operationId: 'gmail.drafts.create', constraints: {} }],
      }),
    );
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'draft run' }));
    const proposed = unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.drafts.create',
        input: { to: ['owner@example.com'], subject: 'Draft', body: 'Draft body' },
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    await bridge.waitForProject(created.project.id, ['executed']);
    const recordId = proposed.records[0]?.id ?? '';
    expect(bridge.gmail.mailbox.drafts).toHaveLength(1);

    await bridge.execSql(sql`update operation_records set status = 'executing' where id = ${recordId}`);
    await bridge.boot();

    const recovered = unwrap(await bridge.owner.operationGet(recordId));
    expect(recovered.status).toBe('failed');
    expect(recovered.error?.code).toBe('interrupted');
    expect(await bridge.auditActions()).toContain('operation.interrupted');

    const blind = await bridge.cli(['op', 'retry', recordId]);
    expect(blind.code).toBe(6);
    expect(envelopeError(blind).code).toBe('conflict');
    expect(bridge.gmail.mailbox.drafts).toHaveLength(1);

    const confirmed = await bridge.cli(['op', 'retry', recordId, '--confirmed-outcome']);
    expect(confirmed.code).toBe(0);
    expect(unwrap(await bridge.owner.operationGet(recordId)).status).toBe('executed');
    expect(bridge.gmail.mailbox.drafts).toHaveLength(2);
  });
});
