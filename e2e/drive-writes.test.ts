import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { CredentialIssueOutput } from '#core/contract/index.js';
import type { Grant } from '#core/domain/index.js';

import { Bridge, envelopeError, failure, unwrap } from './harness.js';

let bridge: Bridge;

const driveCreateGrant = (): Grant => ({
  operationId: 'drive.files.create',
  constraints: {
    parentId: { kind: 'within', roots: ['agents'], allowShared: false, required: true },
    name: { kind: 'pattern', regex: '.+' },
    mimeType: { kind: 'exact', value: 'text/markdown' },
    convertTo: { kind: 'exact', value: 'document' },
  },
});

const issueDriveWriter = async (grants: readonly Grant[] = [driveCreateGrant()]): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: `drive-writer-${String(grants.length)}`,
      connectionId: bridge.connection,
      executionMode: 'approval',
      grants: [...grants],
    }),
  );

const issueDriveCredential = async (input: {
  name: string;
  executionMode: 'auto' | 'approval';
  grants: readonly Grant[];
  allowHighRiskAuto?: boolean | undefined;
}): Promise<CredentialIssueOutput> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: input.name,
      connectionId: bridge.connection,
      executionMode: input.executionMode,
      grants: [...input.grants],
      ...(input.allowHighRiskAuto === undefined ? {} : { allowHighRiskAuto: input.allowHighRiskAuto }),
    }),
  );

const withinDrive = (roots: readonly string[] = ['agents'], allowShared = false) => ({
  kind: 'within' as const,
  roots: [...roots],
  allowShared,
  required: true,
});

const moveGrant = (allowShared = false): Grant => ({
  operationId: 'drive.files.move',
  constraints: {
    fileId: withinDrive(),
    newParentId: withinDrive(['agents'], allowShared),
  },
});

const wholeDriveGrants = (allowShared: boolean): Grant[] =>
  ['drive.files.copy', 'drive.files.move'].map((operationId) => ({
    operationId,
    constraints: {},
    containmentWaived: true,
    ...(allowShared ? { allowShared: true } : {}),
  }));

const updateContentGrant = (): Grant => ({
  operationId: 'drive.files.updateContent',
  constraints: {
    fileId: withinDrive(),
  },
});

const trashGrant = (): Grant => ({
  operationId: 'drive.files.trash',
  constraints: {
    fileId: withinDrive(),
  },
});

const replaceDocGrant = (): Grant => ({
  operationId: 'drive.files.replaceDocContent',
  constraints: {
    fileId: withinDrive(),
    sourceMimeType: { kind: 'exact', value: 'text/markdown' },
  },
});

const fileById = (id: string) => {
  const file = bridge.drive.stateSnapshot().files.find((item) => item.id === id);
  if (file === undefined) throw new Error(`missing ${id}`);
  return file;
};

const executedCreatedFileId = async (projectId: string): Promise<string> => {
  await bridge.waitForProject(projectId, ['executed']);
  const shown = unwrap(await bridge.owner.projectGet(projectId));
  const result = shown.operations[0]?.result;
  if (typeof result !== 'object' || result === null || !('id' in result) || typeof result.id !== 'string') {
    throw new Error('missing created file id');
  }
  return result.id;
};

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/drive writes', () => {
  it('creates markdown as a Doc inside the granted folder and trashes the untouched file on undo', async () => {
    const issued = await issueDriveWriter();
    const agent = bridge.agent(issued.token);
    const dir = await mkdtemp(join(tmpdir(), 'ztab-e2e-drive-create-'));

    try {
      const source = join(dir, 'proposal.md');
      await writeFile(source, '# Proposal\n\nReady for review.\n');
      const created = unwrap(await agent.projectCreate({ name: 'drive create' }));

      const proposed = await bridge.cli(
        [
          'drive',
          'create',
          '--project',
          created.project.id,
          '--parent',
          'drafts',
          '--name',
          'proposal.md',
          '--from-file',
          source,
          '--mime-type',
          'text/markdown',
          '--convert',
          'document',
          '--client-ref',
          'proposal-doc',
        ],
        issued.token,
      );

      expect(proposed.code).toBe(0);
      unwrap(await agent.projectSubmit(created.project.id));
      const previewed = unwrap(await bridge.owner.projectPreview(created.project.id));
      expect(previewed.operations[0]?.preview).toMatchObject({
        untrusted: [
          { label: 'Proposed name', value: 'proposal.md' },
          { label: 'Proposed content', value: '# Proposal\n\nReady for review.\n' },
        ],
      });
      unwrap(await bridge.owner.projectApprove(created.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }));

      const fileId = await executedCreatedFileId(created.project.id);
      expect(fileById(fileId)).toMatchObject({
        name: 'proposal.md',
        mimeType: 'application/vnd.google-apps.document',
        parents: ['drafts'],
        docText: '# Proposal\n\nReady for review.\n',
        trashed: false,
      });

      const undone = unwrap(await bridge.owner.projectUndo(created.project.id));
      expect(undone.undone).toHaveLength(1);
      expect(fileById(fileId).trashed).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('denies an outside create at proposal and leaves guard-edited creations in undo_failed', async () => {
    const issued = await issueDriveWriter();
    const agent = bridge.agent(issued.token);
    const dir = await mkdtemp(join(tmpdir(), 'ztab-e2e-drive-guard-'));

    try {
      const source = join(dir, 'proposal.md');
      await writeFile(source, '# Proposal\n\nReady for review.\n');
      const outsideProject = unwrap(await agent.projectCreate({ name: 'outside drive create' }));
      const outside = await bridge.cli(
        [
          'drive',
          'create',
          '--project',
          outsideProject.project.id,
          '--parent',
          'outside',
          '--name',
          'outside.md',
          '--from-file',
          source,
          '--mime-type',
          'text/markdown',
          '--convert',
          'document',
        ],
        issued.token,
      );

      expect(outside.code).toBe(20);
      expect(envelopeError(outside)).toMatchObject({
        code: 'constraint_violation',
        details: { reason: 'outside_containment' },
      });

      const project = unwrap(await agent.projectCreate({ name: 'edited drive create' }));
      unwrap(
        await agent.projectOperationPropose(project.project.id, {
          operationId: 'drive.files.create',
          input: {
            parentId: 'drafts',
            name: 'edited.md',
            mimeType: 'text/markdown',
            content: '# Edited\n',
            convertTo: 'document',
          },
        }),
      );
      unwrap(await agent.projectSubmit(project.project.id));
      const previewed = unwrap(await bridge.owner.projectPreview(project.project.id));
      unwrap(await bridge.owner.projectApprove(project.project.id, { expectedProjectHash: previewed.project.projectHash ?? '' }));
      const fileId = await executedCreatedFileId(project.project.id);

      unwrap(await bridge.drive.updateMetadata({ fileId, name: 'owner-edited.md' }));
      const undone = unwrap(await bridge.owner.operationUndo(previewed.operations[0]?.id ?? ''));

      expect(undone.original.status).toBe('undo_failed');
      expect(undone.undoRecord.error).toMatchObject({
        code: 'undo_failed',
        details: { guard: 'modifiedTime' },
      });
      expect(fileById(fileId)).toMatchObject({ name: 'owner-edited.md', trashed: false });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('refuses auto moves into shared folders unless the grant opts in', async () => {
    const denied = await issueDriveCredential({ name: 'auto-drive-move', executionMode: 'auto', grants: [moveGrant(false)] });
    const deniedAgent = bridge.agent(denied.token);
    const deniedProject = unwrap(await deniedAgent.projectCreate({ name: 'shared move denied' }));

    const refused = failure(
      await deniedAgent.projectOperationPropose(deniedProject.project.id, {
        operationId: 'drive.files.move',
        input: { fileId: 'report-md', newParentId: 'shared' },
      }),
    );
    expect(refused).toMatchObject({ code: 'constraint_violation', details: { reason: 'shared_destination' } });

    const allowed = await issueDriveCredential({ name: 'auto-drive-move-shared', executionMode: 'auto', grants: [moveGrant(true)] });
    const allowedAgent = bridge.agent(allowed.token);
    const allowedProject = unwrap(await allowedAgent.projectCreate({ name: 'shared move allowed' }));
    unwrap(
      await allowedAgent.projectOperationPropose(allowedProject.project.id, {
        operationId: 'drive.files.move',
        input: { fileId: 'report-md', newParentId: 'shared' },
      }),
    );
    unwrap(await allowedAgent.projectSubmit(allowedProject.project.id));
    await bridge.waitForProject(allowedProject.project.id, ['executed']);
    expect(fileById('report-md').parents).toEqual(['shared']);
  });

  it('refuses wholeDrive auto copies and moves into shared folders unless the waiver allows shared', async () => {
    const denied = await issueDriveCredential({ name: 'auto-whole-drive', executionMode: 'auto', grants: wholeDriveGrants(false) });
    expect(denied.warnings).toEqual(
      expect.arrayContaining([
        {
          operationId: 'drive.files.copy',
          path: 'parentId',
          reason: 'containment_waiver_auto',
          message: 'wholeDrive auto: shared destinations are refused unless allowShared',
        },
        expect.objectContaining({ operationId: 'drive.files.move', path: 'newParentId', reason: 'containment_waiver_auto' }),
      ]),
    );
    const deniedAgent = bridge.agent(denied.token);
    const deniedProject = unwrap(await deniedAgent.projectCreate({ name: 'whole drive shared denied' }));
    for (const { path, proposal } of [
      { path: 'parentId', proposal: { operationId: 'drive.files.copy', input: { fileId: 'native-doc', parentId: 'shared' } } },
      { path: 'newParentId', proposal: { operationId: 'drive.files.move', input: { fileId: 'report-md', newParentId: 'shared' } } },
    ]) {
      expect(failure(await deniedAgent.projectOperationPropose(deniedProject.project.id, proposal))).toMatchObject({
        code: 'constraint_violation',
        details: { reason: 'shared_destination', path },
      });
    }
    unwrap(
      await deniedAgent.projectOperationPropose(deniedProject.project.id, {
        operationId: 'drive.files.move',
        input: { fileId: 'report-md', newParentId: 'outside' },
      }),
    );
    unwrap(await bridge.drive.updateMetadata({ fileId: 'outside', addParents: ['shared'], removeParents: ['drive-root'] }));
    unwrap(await deniedAgent.projectSubmit(deniedProject.project.id));
    await bridge.waitForProject(deniedProject.project.id, ['failed', 'partially_failed', 'executed']);
    const deniedDetail = unwrap(await bridge.owner.projectGet(deniedProject.project.id));
    expect(deniedDetail.operations).toHaveLength(1);
    expect(deniedDetail.operations[0]).toMatchObject({
      status: 'failed',
      error: { code: 'stale_target', details: { reason: 'containment_changed', path: 'newParentId' } },
    });
    expect(fileById('report-md').parents).toEqual(['reports']);

    const allowed = await issueDriveCredential({ name: 'auto-whole-drive-shared', executionMode: 'auto', grants: wholeDriveGrants(true) });
    expect(allowed.warnings.map((warning) => warning.reason)).not.toContain('containment_waiver_auto');
    expect(allowed.credential.grants).toEqual(
      expect.arrayContaining([expect.objectContaining({ operationId: 'drive.files.copy', containmentWaived: true, allowShared: true })]),
    );
    const allowedAgent = bridge.agent(allowed.token);
    const allowedProject = unwrap(await allowedAgent.projectCreate({ name: 'whole drive shared allowed' }));
    unwrap(
      await allowedAgent.projectOperationPropose(allowedProject.project.id, {
        operationId: 'drive.files.copy',
        input: { fileId: 'native-doc', parentId: 'shared' },
      }),
    );
    unwrap(
      await allowedAgent.projectOperationPropose(allowedProject.project.id, {
        operationId: 'drive.files.move',
        input: { fileId: 'report-md', newParentId: 'shared' },
      }),
    );
    unwrap(await allowedAgent.projectSubmit(allowedProject.project.id));
    await bridge.waitForProject(allowedProject.project.id, ['executed']);
    expect(fileById('report-md').parents).toEqual(['shared']);
    const original = fileById('native-doc');
    const copies = bridge.drive
      .stateSnapshot()
      .files.filter((file) => file.id !== original.id && file.mimeType === original.mimeType && file.parents.includes('shared'));
    expect(copies).toHaveLength(1);
  });

  it('fails every auto write whose memoised ancestor chain became shared after the proposal', async () => {
    const issued = await issueDriveCredential({
      name: 'auto-drive-rename',
      executionMode: 'auto',
      grants: [{ operationId: 'drive.files.rename', constraints: { fileId: withinDrive(), name: { kind: 'pattern', regex: '.+' } } }],
    });
    const agent = bridge.agent(issued.token);
    const project = unwrap(await agent.projectCreate({ name: 'renames under a newly shared folder' }));
    for (const fileId of ['report-md', 'native-doc']) {
      unwrap(
        await agent.projectOperationPropose(project.project.id, {
          operationId: 'drive.files.rename',
          input: { fileId, name: `${fileId}-renamed` },
        }),
      );
    }
    for (const fileId of ['report-md', 'native-doc']) {
      unwrap(await bridge.drive.updateMetadata({ fileId, addParents: ['shared'], removeParents: ['reports'] }));
    }

    unwrap(await agent.projectSubmit(project.project.id));
    await bridge.waitForProject(project.project.id, ['failed', 'partially_failed', 'executed']);

    const detail = unwrap(await bridge.owner.projectGet(project.project.id));
    expect(detail.project.status).toBe('failed');
    expect(detail.operations).toHaveLength(2);
    for (const operation of detail.operations) {
      expect(operation).toMatchObject({
        status: 'failed',
        error: { code: 'stale_target', details: { reason: 'containment_changed' } },
      });
    }
    expect(fileById('report-md').name).not.toBe('report-md-renamed');
    expect(fileById('native-doc').name).not.toBe('native-doc-renamed');
  });

  it('requires explicit high-risk acknowledgement for auto Drive trash', async () => {
    const denied = failure(
      await bridge.owner.credentialIssue({
        name: 'auto-drive-trash',
        connectionId: bridge.connection,
        executionMode: 'auto',
        grants: [trashGrant()],
      }),
    );
    expect(denied).toMatchObject({ code: 'validation' });

    const issued = await issueDriveCredential({
      name: 'auto-drive-trash-acknowledged',
      executionMode: 'auto',
      grants: [trashGrant()],
      allowHighRiskAuto: true,
    });
    expect(issued.credential.allowHighRiskAuto).toBe(true);
  });

  it('fails stale content updates unless the owner approves allow-stale', async () => {
    const issued = await issueDriveCredential({ name: 'drive-content-writer', executionMode: 'approval', grants: [updateContentGrant()] });
    const agent = bridge.agent(issued.token);
    const staleProject = unwrap(await agent.projectCreate({ name: 'stale content update' }));
    unwrap(
      await agent.projectOperationPropose(staleProject.project.id, {
        operationId: 'drive.files.updateContent',
        input: { fileId: 'report-md', content: '# Agent update\n' },
      }),
    );
    unwrap(await agent.projectSubmit(staleProject.project.id));
    const stalePreviewed = unwrap(await bridge.owner.projectPreview(staleProject.project.id));
    unwrap(await bridge.drive.uploadContent({
      fileId: 'report-md',
      mimeType: 'text/markdown',
      contentBase64: Buffer.from('# Owner update\n', 'utf8').toString('base64'),
    }));
    unwrap(await bridge.owner.projectApprove(staleProject.project.id, { expectedProjectHash: stalePreviewed.project.projectHash ?? '' }));
    await bridge.waitForProject(staleProject.project.id, ['failed']);
    const staleDetail = unwrap(await bridge.owner.projectGet(staleProject.project.id));
    expect(staleDetail.operations[0]?.error).toMatchObject({ code: 'stale_target' });

    const allowedProject = unwrap(await agent.projectCreate({ name: 'allow stale content update' }));
    unwrap(
      await agent.projectOperationPropose(allowedProject.project.id, {
        operationId: 'drive.files.updateContent',
        input: { fileId: 'draft-x', content: 'agent wins\n' },
      }),
    );
    unwrap(await agent.projectSubmit(allowedProject.project.id));
    const allowedPreviewed = unwrap(await bridge.owner.projectPreview(allowedProject.project.id));
    unwrap(await bridge.drive.uploadContent({
      fileId: 'draft-x',
      mimeType: 'text/plain',
      contentBase64: Buffer.from('owner changed\n', 'utf8').toString('base64'),
    }));
    unwrap(
      await bridge.owner.projectApprove(allowedProject.project.id, {
        expectedProjectHash: allowedPreviewed.project.projectHash ?? '',
        allowStale: true,
      }),
    );
    await bridge.waitForProject(allowedProject.project.id, ['executed']);
    expect(fileById('draft-x').revisions?.at(-1)?.contentBase64).toBe(Buffer.from('agent wins\n', 'utf8').toString('base64'));
    const allowedDetail = unwrap(await bridge.owner.projectGet(allowedProject.project.id));
    const approval = await bridge.app.approvals.findByOperationRecordId(allowedDetail.operations[0]?.id ?? '');
    expect(approval).toMatchObject({ allowStale: true });
  });

  it('keeps Google Doc replacement approval-only', async () => {
    const denied = failure(
      await bridge.owner.credentialIssue({
        name: 'auto-doc-replace',
        connectionId: bridge.connection,
        executionMode: 'auto',
        grants: [replaceDocGrant()],
      }),
    );
    expect(denied).toMatchObject({ code: 'not_reversible' });
  });
});
