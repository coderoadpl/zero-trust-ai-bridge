import { sql } from 'drizzle-orm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { looseEnvelopeSchema, type CredentialIssueOutput } from '#core/contract/index.js';

import { Bridge, envelopeData, envelopeError, failure, unwrap } from './harness.js';

let bridge: Bridge;

const issueModifyCredential = async (name: string): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name,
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
    }),
  );

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/i: revocation and cross-credential isolation', () => {
  it('invalidates a pending approval when the credential is revoked', async () => {
    const issued = await issueModifyCredential('revocable');
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'pending run' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['X'] },
      }),
    );
    unwrap(await agent.projectSubmit(created.project.id));
    const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));

    const revoked = unwrap(await bridge.owner.credentialRevoke(issued.credential.id));
    expect(revoked.credential.revokedAt).not.toBeNull();

    unwrap(
      await bridge.owner.projectApprove(created.project.id, {
        expectedProjectHash: previewed.project.projectHash ?? '',
      }),
    );
    await bridge.waitForProject(created.project.id, ['failed']);

    const detail = unwrap(await bridge.owner.projectGet(created.project.id));
    expect(detail.operations[0]?.status).toBe('failed');
    expect(detail.operations[0]?.error?.code).toBe('credential_expired');
    expect(bridge.gmail.labelsForMessage('msg-1')).toEqual(['INBOX', 'UNREAD']);

    const rejectedCall = await bridge.cli(['ops', 'catalog'], issued.token);
    expect(rejectedCall.code).toBe(23);
    expect(envelopeError(rejectedCall).code).toBe('credential_expired');
  });

  it('hides another credential’s project behind not_found', async () => {
    const owner = await issueModifyCredential('owner-agent');
    const stranger = await issueModifyCredential('stranger-agent');
    const created = unwrap(await bridge.agent(owner.token).projectCreate({ name: 'private run' }));

    const denied = failure(await bridge.agent(stranger.token).projectGet(created.project.id));
    expect(denied.code).toBe('not_found');

    const deniedRun = await bridge.cli(['project', 'show', created.project.id], stranger.token);
    expect(deniedRun.code).toBe(5);
    expect(envelopeError(deniedRun).code).toBe('not_found');

    expect(unwrap(await bridge.agent(stranger.token).projectsList())).toEqual([]);
    expect(unwrap(await bridge.agent(owner.token).projectsList())).toHaveLength(1);
  });

  it('keeps real-store owner rows and audit head unchanged for no-bearer owner requests', async () => {
    const before = {
      creds: unwrap(await bridge.owner.credentialsList()).length,
      projects: unwrap(await bridge.owner.projectsList()).length,
      head: unwrap(await bridge.owner.auditVerify()),
    };
    const url = new URL(bridge.baseUrl);
    const headers = {
      'content-type': 'application/json',
      origin: bridge.baseUrl,
      host: url.host,
    };
    const requests = [
      {
        path: '/api/credentials',
        body: {
          name: 'loopback escalator',
          connectionId: bridge.connection,
          executionMode: 'auto',
          allowHighRiskAuto: true,
          grants: [{ operationId: 'gmail.messages.trash', constraints: {} }],
        },
      },
      {
        path: '/api/projects/00000000-0000-4000-8000-000000000001/approve',
        body: { expectedProjectHash: 'hash' },
      },
      {
        path: '/api/keys/rotate',
        body: { newKey: Buffer.alloc(32, 1).toString('base64'), dryRun: true },
      },
    ];

    for (const request of requests) {
      const response = await fetch(`${bridge.baseUrl}${request.path}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(request.body),
      });
      expect(response.status).toBe(401);
      const envelope = looseEnvelopeSchema.parse(await response.json());
      expect(envelope).toMatchObject({
        ok: false,
        error: { code: 'unauthorized', details: { reason: 'owner_auth_required' } },
      });
    }

    expect({
      creds: unwrap(await bridge.owner.credentialsList()).length,
      projects: unwrap(await bridge.owner.projectsList()).length,
      head: unwrap(await bridge.owner.auditVerify()),
    }).toEqual(before);
  });
});

describe('e2e/j: audit chain verification', () => {
  it('returns a head and refuses to serve a tampered chain', async () => {
    const issued = await issueModifyCredential('auditable');
    const agent = bridge.agent(issued.token);
    const created = unwrap(await agent.projectCreate({ name: 'audited run' }));
    unwrap(
      await agent.projectOperationPropose(created.project.id, {
        operationId: 'gmail.messages.modify',
        input: { id: 'msg-1', addLabelIds: ['X'] },
      }),
    );

    const verifyRun = await bridge.cli(['audit', 'verify']);
    expect(verifyRun.code).toBe(0);
    const head = unwrap(await bridge.owner.auditVerify());
    expect(head.seq).toBeGreaterThan(0);
    expect(head.hash).toMatch(/^[0-9a-f]{64}$/u);
    expect(envelopeData(verifyRun)).toMatchObject({ seq: head.seq, hash: head.hash });

    await bridge.execSql(sql`update audit_events set hash = ${'0'.repeat(64)} where seq = 2`);

    const tampered = await bridge.verifyChainOffline();
    expect(failure(tampered).code).toBe('internal');
    expect(failure(tampered).message).toContain('Audit chain broken');
    await expect(bridge.bootFails()).rejects.toThrow('Audit chain broken');
  });
});
