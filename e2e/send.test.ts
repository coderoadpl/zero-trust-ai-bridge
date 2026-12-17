import { sql } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { DEFAULT_CREDENTIAL_RATE_LIMIT, type CredentialIssueOutput } from '#core/contract/index.js';
import { CredentialSchema, type JsonValue } from '#core/domain/index.js';

import { Bridge, envelopeError, failure, unwrap } from './harness.js';

let bridge: Bridge;

const domainPattern = { kind: 'pattern', regex: '.*@example\\.com' } as const;

const senderGrant = {
  operationId: 'gmail.messages.send',
  constraints: {
    to: domainPattern,
    cc: domainPattern,
    bcc: domainPattern,
    subject: { kind: 'pattern', regex: '\\[agent\\] .*' },
  },
} as const;

const issueSenderCredential = async (): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: 'sender',
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [senderGrant],
    }),
  );

const plantAutoSenderCredential = async (): Promise<string> => {
  const secret = bridge.app.secretHasher.generateSecret();
  const now = bridge.app.clock.nowIso();
  const credential = await bridge.app.credentials.create(
    CredentialSchema.parse({
      id: bridge.app.ids.nextId(),
      name: 'planted auto sender',
      connectionId: bridge.connection,
      secretHash: bridge.app.secretHasher.hashSecret(secret),
      executionMode: 'auto',
      grants: [senderGrant],
      expiresAt: null,
      rateLimit: DEFAULT_CREDENTIAL_RATE_LIMIT,
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: now,
      lastUsedAt: now,
    }),
  );
  return `ztab_${credential.id}_${secret}`;
};

const propose = (token: string, projectId: string, input: Record<string, JsonValue>) =>
  bridge.agent(token).projectOperationPropose(projectId, { operationId: 'gmail.messages.send', input });

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/k: sending mail', () => {
  it('is approval-only by construction', async () => {
    const catalog = unwrap(await bridge.owner.operationsCatalog());
    const send = catalog.find((item) => item.id === 'gmail.messages.send');
    expect(send).toMatchObject({ reversible: false, riskClass: 'irreversible', kind: 'write' });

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

  it('refuses an auto credential that already exists in the database, at proposal and at submit', async () => {
    const planted = await plantAutoSenderCredential();
    const plantedProject = unwrap(await bridge.agent(planted).projectCreate({ name: 'planted' }));

    const refusedProposal = failure(
      await propose(planted, plantedProject.project.id, {
        to: ['alice@example.com'],
        subject: '[agent] Weekly digest',
        body: 'Body',
      }),
    );
    expect(refusedProposal.code).toBe('approval_required');
    expect(unwrap(await bridge.owner.projectGet(plantedProject.project.id)).operations).toHaveLength(0);

    const issued = await issueSenderCredential();
    const created = unwrap(await bridge.agent(issued.token).projectCreate({ name: 'outbound' }));
    unwrap(
      await propose(issued.token, created.project.id, {
        to: ['alice@example.com'],
        subject: '[agent] Weekly digest',
        body: 'Body',
      }),
    );
    await bridge.execSql(sql`update credentials set execution_mode = 'auto' where id = ${issued.credential.id}`);
    await bridge.boot();

    const refusedSubmit = failure(await bridge.agent(issued.token).projectSubmit(created.project.id));
    expect(refusedSubmit.code).toBe('approval_required');
    const detail = unwrap(await bridge.owner.projectGet(created.project.id));
    expect(detail.project.status).toBe('draft');
    expect(detail.operations.map((operation) => operation.status)).toEqual(['proposed']);
    expect(bridge.gmail.calls).toHaveLength(0);
    expect(bridge.gmail.mailbox.sent).toHaveLength(0);
  });

  it('enforces the recipient-domain constraint on to, cc and bcc before anything reaches the provider', async () => {
    const issued = await issueSenderCredential();
    const created = unwrap(await bridge.agent(issued.token).projectCreate({ name: 'outbound' }));
    const outsider = 'mallory@evil.test';
    const inputs: readonly { path: string; input: Record<string, JsonValue> }[] = [
      { path: 'to', input: { to: [outsider], subject: '[agent] Hello', body: 'Body' } },
      { path: 'cc', input: { to: ['alice@example.com'], cc: [outsider], subject: '[agent] Hello', body: 'Body' } },
      { path: 'bcc', input: { to: ['alice@example.com'], bcc: [outsider], subject: '[agent] Hello', body: 'Body' } },
    ];

    for (const { path, input } of inputs) {
      const denied = failure(await propose(issued.token, created.project.id, input));
      expect(denied.code).toBe('constraint_violation');
      expect(denied.details).toMatchObject({ path, kind: 'pattern' });
    }

    expect(unwrap(await bridge.owner.projectGet(created.project.id)).operations).toHaveLength(0);
    expect(bridge.gmail.mailbox.sent).toHaveLength(0);
    expect(bridge.gmail.calls).toHaveLength(0);
  });

  it('previews the full body, sends once on approval and cannot be undone', async () => {
    const issued = await issueSenderCredential();
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'outbound' }));
    const body = 'Line one.\n\nLine two, verbatim including   spacing.\n';
    const proposed = unwrap(
      await propose(issued.token, created.project.id, {
        to: ['alice@example.com'],
        cc: ['bob@example.com'],
        subject: '[agent] Weekly digest',
        body,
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
          { kind: 'count', label: 'Recipients', value: 2 },
          { kind: 'text', label: 'To', value: 'alice@example.com' },
          { kind: 'text', label: 'Cc', value: 'bob@example.com' },
        ],
      },
      untrusted: [
        { label: 'Subject', value: '[agent] Weekly digest' },
        { label: 'Body', value: body },
      ],
    });
    expect(previewed.operations[0]?.preStateHash).toBeNull();

    const rendered = await bridge.cliHuman(['--as-owner', 'project', 'show', created.project.id, '--preview']);
    expect(rendered.code).toBe(0);
    expect(rendered.stdout).toContain('[agent] Weekly digest');
    expect(rendered.stdout).toContain('UNTRUSTED AGENT TEXT');
    expect(rendered.stdout).toContain(['  [To] alice@example.com', '  [Cc] bob@example.com'].join('\n'));
    expect(rendered.stdout).toContain(['  Subject:', '  ! [agent] Weekly digest'].join('\n'));
    expect(rendered.stdout).toContain(['  Body:', '  ! Line one.', '  ! ', '  ! Line two, verbatim including   spacing.'].join('\n'));

    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForProject(created.project.id, ['executed']);

    const approval = await bridge.app.approvals.findByOperationRecordId(proposed.records[0]?.id ?? '');
    expect(approval?.boundPreStateHash).toBeNull();
    expect((await bridge.auditEvents()).filter((event) => event.callKind === 'capture')).toEqual([]);
    expect(unwrap(await bridge.owner.projectGet(created.project.id)).operations[0]?.preStateHash).toBeNull();

    expect(bridge.gmail.callsOf('messages.send')).toHaveLength(1);
    expect(bridge.gmail.mailbox.sent).toHaveLength(1);
    expect(bridge.gmail.mailbox.sent[0]).toMatchObject({
      to: ['alice@example.com'],
      cc: ['bob@example.com'],
      subject: '[agent] Weekly digest',
      body,
    });

    const recordId = proposed.records[0]?.id ?? '';
    const notUndoable = failure(await bridge.owner.operationUndo(recordId));
    expect(notUndoable.code).toBe('not_reversible');

    const refused = await bridge.cli(['op', 'undo', recordId]);
    expect(refused.code).toBe(26);
    expect(envelopeError(refused).code).toBe('not_reversible');
  });
});
