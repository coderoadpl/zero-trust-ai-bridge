import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { ok, type AppError, type JsonObject, type Result } from '#core/domain/index.js';
import {
  createProviderContext,
  unmeteredQuota,
  type AuditAppendInput,
  type GoogleConnectionPlaintext,
  type ConnectionOperationDescriptor,
  type ProviderCtx,
} from '#core/server/index.js';

import { DRIVE_DOC_MIME_TYPE, DRIVE_FOLDER_MIME_TYPE, driveApiFromUnknown } from '../drive-api.js';
import { createFakeDriveProvider, FakeDriveProvider } from './drive.js';
import { fakeDriveStateSchema, seededFakeDriveState, type FakeDriveFile, type FakeDriveState, type FakeDriveTrigger } from './drive-fixtures.js';

const tempDirs: string[] = [];
const tempDir = async (prefix: string): Promise<string> => {
  const dir = await mkdtemp(prefix);
  tempDirs.push(dir);
  return dir;
};

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const connection: GoogleConnectionPlaintext = {
  id: '00000000-0000-4000-8000-000000000301',
  label: 'personal',
  accountEmail: 'owner@example.com',
  providers: ['drive'],
  grantedScopes: ['https://www.googleapis.com/auth/drive'],
  refreshToken: 'refresh-token',
  accessToken: 'access-token',
  accessTokenExpiresAt: null,
  status: 'active',
  createdAt: '2026-09-22T08:00:00.000Z',
  lastRefreshedAt: '2026-09-22T08:00:00.000Z',
  lastUsedAt: '2026-09-22T08:00:00.000Z',
};

const testDriveInputSchema = z.strictObject({ fileId: z.string() });

const writeDriveState = async (path: string, state: FakeDriveState = seededFakeDriveState()): Promise<void> => {
  await writeFile(path, `${JSON.stringify(fakeDriveStateSchema.parse(state), null, 2)}\n`, { mode: 0o600 });
};

const readDriveState = async (path: string): Promise<FakeDriveState> =>
  fakeDriveStateSchema.parse(JSON.parse(await readFile(path, 'utf8')));

const readDriveItem = async (path: string, id: string): Promise<FakeDriveFile | null> => {
  const state = await readDriveState(path);
  return state.files.find((file) => file.id === id) ?? null;
};

const moveDriveItem = async (path: string, id: string, to: string): Promise<FakeDriveFile | null> => {
  const state = await readDriveState(path);
  let moved: FakeDriveFile | null = null;
  const next = {
    ...state,
    files: state.files.map((file) => {
      if (file.id !== id) return file;
      moved = { ...file, parents: [to], modifiedTime: state.now };
      return moved;
    }),
  };
  await writeDriveState(path, next);
  return moved;
};

const armDriveTrigger = async (path: string, trigger: FakeDriveTrigger): Promise<void> => {
  const state = await readDriveState(path);
  await writeDriveState(path, { ...state, triggers: [...state.triggers, trigger] });
};

const testOnlyDriveDescriptor: ConnectionOperationDescriptor = {
  meta: {
    id: 'drive.test.resolve',
    provider: 'drive',
    version: '1',
    title: 'Resolve Drive fixture',
    scopes: ['https://www.googleapis.com/auth/drive.readonly'],
    input: testDriveInputSchema,
    constrainable: [],
    idempotent: true,
    custody: 'google',
    readOnly: true,
    riskClass: 'low',
  },
  handlers: {
    resourceSelector: (input) => [testDriveInputSchema.parse(input).fileId],
    execute: (ctx, input) => auditedDriveGet(ctx, testDriveInputSchema.parse(input)),
    preview: () => Promise.resolve(ok({ block: { kind: 'unavailable', reason: 'test descriptor' }, untrusted: [] })),
  },
};

const auditedDriveGet = async (
  ctx: ProviderCtx,
  input: { fileId: string },
): Promise<Result<JsonObject, AppError>> =>
  ctx.tokenSupplier.withProviderClient('drive', async (client) => {
    const api = driveApiFromUnknown(client);
    if (!api.ok) return { ok: false, error: api.error };
    const quota = await ctx.quota.consumeOutboundCall();
    if (!quota.ok) return quota;
    const result = await api.value.getFile({ fileId: input.fileId });
    const response: JsonObject = result.ok
      ? {
          id: result.value.id,
          name: result.value.name,
          mimeType: result.value.mimeType,
          parents: [...result.value.parents],
          trashed: result.value.trashed,
          explicitlyTrashed: result.value.explicitlyTrashed,
          shared: result.value.shared,
          modifiedTime: result.value.modifiedTime,
          ...(result.value.driveId === undefined ? {} : { driveId: result.value.driveId }),
          ...(result.value.version === undefined ? {} : { version: result.value.version }),
          ...(result.value.md5Checksum === undefined ? {} : { md5Checksum: result.value.md5Checksum }),
          ...(result.value.size === undefined ? {} : { size: result.value.size }),
          ...(result.value.headRevisionId === undefined ? {} : { headRevisionId: result.value.headRevisionId }),
        }
      : { error: { code: result.error.code, message: result.error.message } };
    const audited = await ctx.audit.providerCall({
      callKind: 'resolve',
      request: { method: 'getFile', fileId: input.fileId },
      response,
    });
    if (!audited.ok) return audited;
    return result.ok ? ok(response) : { ok: false, error: result.error };
  });

describe('FakeDriveProvider', () => {
  it('matches name terms and complete multi-word names and versions folders after child creation', async () => {
    const drive = new FakeDriveProvider();
    const folder = await drive.createFile({ name: 'Kit folder', mimeType: DRIVE_FOLDER_MIME_TYPE, parents: ['root'] });
    if (!folder.ok) throw new Error('Folder creation failed');
    expect(folder.value).toMatchObject({ version: 1 });
    expect(folder.value).not.toHaveProperty('md5Checksum');
    await drive.createFile({ name: 'Q3 report', mimeType: 'text/plain', parents: [folder.value.id] });
    expect(await drive.getFile({ fileId: folder.value.id })).toMatchObject({ ok: true, value: { version: 2 } });
    for (const nameContains of ['report', 'Q3 report']) {
      expect(await drive.listFiles({ parentId: folder.value.id, nameContains })).toMatchObject({
        ok: true, value: { files: [expect.objectContaining({ name: 'Q3 report' })] },
      });
    }
  });
  it('serves the seeded Drive tree with binary files, native Docs and edge-case fixtures', async () => {
    const drive = new FakeDriveProvider();

    await expect(drive.getFile({ fileId: 'agents' })).resolves.toMatchObject({
      ok: true,
      value: { name: 'Agents', mimeType: 'application/vnd.google-apps.folder' },
    });
    const agentsList = await drive.listFiles({ parentId: 'agents', includeTrashed: true });
    expect(agentsList.ok).toBe(true);
    if (!agentsList.ok) throw new Error('expected listFiles to succeed');
    expect(agentsList.value.files).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ id: 'reports', name: 'Reports' }),
        expect.objectContaining({ id: 'drafts', name: 'Drafts' }),
        expect.objectContaining({ id: 'shared', shared: true }),
        expect.objectContaining({ id: 'trashed-folder', trashed: true, explicitlyTrashed: true }),
        expect.objectContaining({ id: 'shortcut-to-report', shortcutDetails: { targetId: 'report-md', targetMimeType: 'text/markdown' } }),
      ]),
    );
    await expect(drive.getFile({ fileId: 'legacy-multiparent' })).resolves.toMatchObject({
      ok: true,
      value: { parents: ['reports', 'drafts'] },
    });
    await expect(drive.getFile({ fileId: 'shared-drive-item' })).resolves.toMatchObject({
      ok: true,
      value: { driveId: 'shared-drive-1' },
    });
    await expect(drive.getFile({ fileId: 'implicitly-trashed' })).resolves.toMatchObject({
      ok: true,
      value: { trashed: true, explicitlyTrashed: false },
    });
    const downloaded = await drive.download({ fileId: 'report-md' });
    expect(downloaded.ok).toBe(true);
    if (!downloaded.ok) throw new Error('expected download to succeed');
    expect(downloaded.value.mimeType).toBe('application/octet-stream');
    expect(downloaded.value.md5Checksum).toMatch(/^[0-9a-f]{32}$/u);
    await expect(drive.exportFile({ fileId: 'native-doc', exportMimeType: 'text/plain' })).resolves.toEqual({
      ok: true,
      value: { content: 'Native document text\n', mimeType: 'text/plain' },
    });
    await expect(drive.downloadRevision({ fileId: 'native-doc', revisionId: 'rev-native-doc-1' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('allows only the Drive write request fields specified by the port', () => {
    const drive = new FakeDriveProvider();
    const createWithPermissions = {
      name: 'shared attempt',
      parents: ['agents'],
      mimeType: 'text/plain',
      permissions: [],
    };
    const copyWithSharing = {
      fileId: 'report-md',
      parents: ['agents'],
      writersCanShare: true,
    };
    const updateWithPublish = {
      fileId: 'report-md',
      published: true,
    };
    const pinWithPublish = {
      fileId: 'report-md',
      revisionId: 'rev-report-md-1',
      publishedOutsideDomain: true,
    };

    expect(() => drive.createFile(createWithPermissions)).toThrow();
    expect(() => drive.copyFile(copyWithSharing)).toThrow();
    expect(() => drive.updateMetadata(updateWithPublish)).toThrow();
    expect(() => drive.pinRevision(pinWithPublish)).toThrow();
  });

  it('updates metadata, content revisions and the keepForever pin limit without delete semantics', async () => {
    const state = seededFakeDriveState();
    const revisions = Array.from({ length: 200 }, (_, index) => ({
      id: `rev-pin-${String(index)}`,
      mimeType: 'text/plain',
      contentBase64: Buffer.from(`pinned ${String(index)}`, 'utf8').toString('base64'),
      md5Checksum: '0'.repeat(32),
      size: 8,
      keepForever: true,
      modifiedTime: '2026-09-22T09:00:00.000Z',
    }));
    const drive = new FakeDriveProvider();
    const created = await drive.createFile({
      name: 'pin-limit.txt',
      parents: ['agents'],
      mimeType: 'text/plain',
      contentBase64: Buffer.from('current', 'utf8').toString('base64'),
    });
    expect(created.ok).toBe(true);
    if (!created.ok) throw new Error('expected createFile to succeed');
    const createdId = created.value.id;
    const snapshot = drive.stateSnapshot();
    const target = snapshot.files.find((file) => file.id === createdId);
    if (target === undefined) throw new Error('expected created file in state');
    const saturated = {
      ...snapshot,
      files: snapshot.files.map((file) => (file.id === createdId ? { ...target, revisions: [...revisions, ...(target.revisions ?? [])] } : file)),
    };
    const dataDir = await tempDir(join(tmpdir(), 'ztab-fake-drive-pin-'));
    const stateFile = join(dataDir, 'drive-state.json');
    await writeDriveState(stateFile, saturated);
    const stateful = new FakeDriveProvider({ stateFile });

    await expect(
      stateful.pinRevision({ fileId: createdId, revisionId: target.revisions?.at(-1)?.id ?? '' }),
    ).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error', details: { reason: 'pin_limit' } },
    });

    await rm(dataDir, { recursive: true, force: true });
    expect(state.files.length).toBeGreaterThan(0);
  });

  it('persists the fake-only state file and applies one-shot triggers after matching calls', async () => {
    const dataDir = await tempDir(join(tmpdir(), 'ztab-fake-drive-state-'));
    const stateFile = join(dataDir, 'drive-state.json');
    await writeDriveState(stateFile);
    await armDriveTrigger(stateFile, {
      after: { method: 'uploadContent', fileId: 'report-md' },
      then: { move: { id: 'draft-x', to: 'outside' } },
    });
    const drive = new FakeDriveProvider({ stateFile });

    await expect(moveDriveItem(stateFile, 'draft-x', 'drafts')).resolves.toMatchObject({ id: 'draft-x' });
    await expect(readDriveItem(stateFile, 'draft-x')).resolves.toMatchObject({ parents: ['drafts'] });
    await expect(
      drive.uploadContent({
        fileId: 'report-md',
        mimeType: 'text/markdown',
        contentBase64: Buffer.from('# Updated\n', 'utf8').toString('base64'),
      }),
    ).resolves.toMatchObject({ ok: true });
    await expect(readDriveItem(stateFile, 'draft-x')).resolves.toMatchObject({ parents: ['outside'] });
    const persisted = await readDriveState(stateFile);
    expect(persisted.triggers).toEqual([]);

    await rm(dataDir, { recursive: true, force: true });
  });

  it('reports every call to the configured sink', async () => {
    const sinkCalls: unknown[] = [];
    const drive = new FakeDriveProvider({
      onCall: (call) => {
        sinkCalls.push(call);
      },
    });

    await drive.getFile({ fileId: 'native-doc' });
    await drive.createFile({ name: 'Doc', parents: ['agents'], mimeType: DRIVE_DOC_MIME_TYPE });

    expect(sinkCalls).toEqual([
      { kind: 'getFile', args: { fileId: 'native-doc' } },
      expect.objectContaining({ kind: 'createFile' }),
    ]);
    expect(drive.callsOf('getFile')).toHaveLength(1);
  });

  it('starts from the seeded tree and creates the state file when it does not exist yet', async () => {
    const dataDir = await tempDir(join(tmpdir(), 'ztab-fake-drive-missing-'));
    const stateFile = join(dataDir, 'drive-state.json');
    const drive = new FakeDriveProvider({ stateFile });

    await expect(drive.getFile({ fileId: 'report-md' })).resolves.toMatchObject({ ok: true, value: { id: 'report-md' } });
    await expect(drive.updateMetadata({ fileId: 'draft-x', name: 'renamed' })).resolves.toMatchObject({ ok: true });

    await expect(readDriveItem(stateFile, 'draft-x')).resolves.toMatchObject({ name: 'renamed' });
    await rm(dataDir, { recursive: true, force: true });
  });

  it('requires a text source MIME type for conversion uploads', async () => {
    const drive = createFakeDriveProvider();

    await expect(
      drive.createFile({
        name: 'Converted',
        parents: ['agents'],
        mimeType: DRIVE_DOC_MIME_TYPE,
        contentBase64: Buffer.from('# Converted\n', 'utf8').toString('base64'),
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });

    await expect(
      drive.createFile({
        name: 'Converted',
        parents: ['agents'],
        mimeType: DRIVE_DOC_MIME_TYPE,
        sourceMimeType: 'text/markdown',
        contentBase64: Buffer.from('# Converted\n', 'utf8').toString('base64'),
      }),
    ).resolves.toMatchObject({ ok: true });
  });

  it('covers filtering, metadata variants, revisions and trigger branches', async () => {
    const dataDir = await tempDir(join(tmpdir(), 'ztab-fake-drive-branches-'));
    const stateFile = join(dataDir, 'drive-state.json');
    const seeded = seededFakeDriveState();
    await writeDriveState(stateFile, {
      ...seeded,
      files: [
        ...seeded.files,
        {
          id: 'empty-binary',
          name: 'empty.bin',
          mimeType: 'application/octet-stream',
          parents: ['agents'],
          trashed: false,
          explicitlyTrashed: false,
          shared: false,
          modifiedTime: '2026-09-22T08:14:00.000Z',
          revisions: [],
        },
        {
          id: 'versionless-doc',
          name: 'Versionless Doc',
          mimeType: DRIVE_DOC_MIME_TYPE,
          parents: ['agents'],
          trashed: false,
          explicitlyTrashed: false,
          shared: false,
          modifiedTime: '2026-09-22T08:15:00.000Z',
          docText: 'old\n',
        },
      ],
      triggers: [
        { after: { method: 'getFile', fileId: 'no-match' }, then: { trash: { id: 'draft-x' } } },
        { after: { method: 'listFiles', fileId: 'agents' }, then: { edit: { id: 'report-md', content: '# Triggered\n' } } },
        { after: { method: 'download', fileId: 'report-md' }, then: { trash: { id: 'empty-binary' } } },
        { after: { method: 'getRevision', fileId: 'draft-x' }, then: { trash: { id: 'missing-trigger-target' } } },
      ],
    });
    const drive = new FakeDriveProvider({ stateFile });

    expect(driveApiFromUnknown({})).toMatchObject({ ok: false, error: { code: 'provider_error' } });
    await expect(drive.getFile({ fileId: 'missing' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(drive.download({ fileId: 'missing' })).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(
      drive.listFiles({
        parentId: 'agents',
        nameContains: 'r',
        mimeType: DRIVE_FOLDER_MIME_TYPE,
        modifiedAfter: '2026-09-22T08:01:30.000Z',
        pageSize: 1,
      }),
    ).resolves.toMatchObject({ ok: true, value: { files: [expect.objectContaining({ id: 'reports' })] } });
    await expect(drive.listFiles({ parentId: 'agents', pageSize: 1, pageToken: '1' })).resolves.toMatchObject({
      ok: true,
      value: { files: [expect.objectContaining({ id: 'empty-binary' })] },
    });
    await expect(drive.download({ fileId: 'native-doc' })).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(drive.download({ fileId: 'reports' })).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(drive.download({ fileId: 'empty-binary' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    await expect(drive.download({ fileId: 'report-md' })).resolves.toMatchObject({ ok: true });
    await expect(readDriveItem(stateFile, 'empty-binary')).resolves.toMatchObject({
      trashed: true,
      explicitlyTrashed: true,
    });
    await expect(drive.exportFile({ fileId: 'report-md', exportMimeType: 'text/plain' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(drive.exportFile({ fileId: 'missing', exportMimeType: 'text/plain' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.copyFile({ fileId: 'missing', parents: ['agents'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.copyFile({ fileId: 'reports', parents: ['agents'] })).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
    await expect(drive.copyFile({ fileId: 'native-doc', parents: ['agents'], name: 'Doc copy' })).resolves.toMatchObject({
      ok: true,
      value: { name: 'Doc copy', version: 4 },
    });
    await expect(drive.copyFile({ fileId: 'draft-x', parents: ['agents'] })).resolves.toMatchObject({
      ok: true,
      value: { name: 'Copy of x' },
    });
    await expect(
      drive.updateMetadata({
        fileId: 'draft-x',
        name: 'renamed-x',
        addParents: ['reports'],
        removeParents: ['drafts'],
        trashed: true,
      }),
    ).resolves.toMatchObject({ ok: true, value: { name: 'renamed-x', parents: ['reports'], trashed: true } });
    await expect(drive.updateMetadata({ fileId: 'draft-x', trashed: false })).resolves.toMatchObject({
      ok: true,
      value: { trashed: false, explicitlyTrashed: false },
    });
    await expect(drive.updateMetadata({ fileId: 'draft-x' })).resolves.toMatchObject({
      ok: true,
      value: { parents: ['reports'], trashed: false },
    });
    await expect(drive.updateMetadata({ fileId: 'missing' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(
      drive.uploadContent({
        fileId: 'missing',
        mimeType: 'text/plain',
        contentBase64: Buffer.from('missing', 'utf8').toString('base64'),
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(
      drive.uploadContent({
        fileId: 'native-doc',
        mimeType: 'text/plain',
        contentBase64: Buffer.from('nope', 'utf8').toString('base64'),
      }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(
      drive.replaceDocContent({ fileId: 'native-doc', sourceMimeType: 'text/markdown', content: '# Doc\n' }),
    ).resolves.toMatchObject({ ok: true, value: { version: 4 } });
    await expect(
      drive.replaceDocContent({ fileId: 'versionless-doc', sourceMimeType: 'text/plain', content: 'new\n' }),
    ).resolves.toMatchObject({ ok: true, value: { version: 1 } });
    await expect(
      drive.replaceDocContent({ fileId: 'report-md', sourceMimeType: 'text/markdown', content: '# Nope\n' }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'wrong_target_kind' } } });
    await expect(
      drive.replaceDocContent({ fileId: 'missing', sourceMimeType: 'text/markdown', content: '# Missing\n' }),
    ).resolves.toMatchObject({ ok: false, error: { code: 'not_found' } });
    await expect(drive.getRevision({ fileId: 'draft-x', revisionId: 'rev-draft-x-1' })).resolves.toMatchObject({
      ok: true,
      value: { id: 'rev-draft-x-1' },
    });
    await expect(drive.getRevision({ fileId: 'draft-x', revisionId: 'missing-rev' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.getRevision({ fileId: 'missing', revisionId: 'missing-rev' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.getRevision({ fileId: 'native-doc', revisionId: 'missing-rev' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.downloadRevision({ fileId: 'draft-x', revisionId: 'rev-draft-x-1' })).resolves.toMatchObject({
      ok: true,
      value: { mimeType: 'text/plain' },
    });
    await expect(drive.downloadRevision({ fileId: 'missing', revisionId: 'missing-rev' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.pinRevision({ fileId: 'report-md', revisionId: 'rev-report-md-1' })).resolves.toMatchObject({
      ok: true,
      value: { keepForever: true },
    });
    await expect(drive.pinRevision({ fileId: 'draft-x', revisionId: 'rev-draft-x-1' })).resolves.toMatchObject({
      ok: true,
      value: { keepForever: true },
    });
    await expect(drive.pinRevision({ fileId: 'draft-x', revisionId: 'missing-rev' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.pinRevision({ fileId: 'native-doc', revisionId: 'missing-rev' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(drive.pinRevision({ fileId: 'missing', revisionId: 'missing-rev' })).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    const state = await readDriveState(stateFile);
    expect(state.triggers).toEqual([{ after: { method: 'getFile', fileId: 'no-match' }, then: { trash: { id: 'draft-x' } } }]);

    await rm(dataDir, { recursive: true, force: true });
  });

  it('keeps fake Drive call count equal to google.call audit events through a test-only descriptor', async () => {
    const drive = new FakeDriveProvider();
    const events: AuditAppendInput[] = [];
    const ctx = createProviderContext({
      auditEvents: {
        append: (event) => {
          events.push(event);
          return Promise.resolve(event);
        },
      },
      clock: { nowIso: () => '2026-09-22T08:00:00.000Z' },
      connection,
      ids: { nextId: () => `00000000-0000-4000-8000-00000000030${String(events.length + 2)}` },
      operationRecordId: '00000000-0000-4000-8000-000000000309',
      quota: unmeteredQuota,
      tokenSupplier: {
        withProviderClient: (provider, _connectionId, useClient) =>
          provider === 'drive'
            ? useClient(drive)
            : Promise.resolve({ ok: false, error: { code: 'provider_error', message: 'Unexpected provider' } }),
      },
    });

    await expect(testOnlyDriveDescriptor.handlers.execute(ctx, { fileId: 'agents' }, null)).resolves.toMatchObject({
      ok: true,
    });
    await expect(testOnlyDriveDescriptor.handlers.execute(ctx, { fileId: 'report-md' }, null)).resolves.toMatchObject({
      ok: true,
    });

    const googleCalls = events.filter((event) => event.action === 'google.call');
    expect(drive.calls).toHaveLength(googleCalls.length);
    expect(googleCalls.map((event) => event.callKind)).toEqual(['resolve', 'resolve']);
  });
});
