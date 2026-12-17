import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { err, ok, validation, type AppError, type Result } from '#core/domain/index.js';
import { checkContainment, createContainmentMemo, type ProviderCtx } from '#core/server/index.js';

import { createFakeDriveProvider } from '../../fake/drive.js';
import { fakeDriveStateSchema, seededFakeDriveState, type FakeDriveFile, type FakeDriveState } from '../../fake/drive-fixtures.js';
import { DriveApiPort, DRIVE_FOLDER_MIME_TYPE, type DriveFileMetadata } from '../../drive-api.js';
import { createDriveContainmentResolver } from './containment.js';

const now = '2026-09-22T08:00:00.000Z';

interface ProviderCtxOptions {
  auditFailure?: boolean;
  quotaFailure?: boolean;
}

class ThrowingDriveProvider extends DriveApiPort {
  getFile(): Promise<Result<DriveFileMetadata, AppError>> {
    throw new Error('boom');
  }
  listFiles(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  download(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  exportFile(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  createFile(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  copyFile(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  updateMetadata(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  uploadContent(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  replaceDocContent(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  getRevision(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  downloadRevision(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
  pinRevision(): Promise<Result<never, AppError>> {
    throw new Error('unused');
  }
}

const providerCtx = (
  drive: unknown = createFakeDriveProvider(),
  options: ProviderCtxOptions = {},
): { ctx: ProviderCtx; audits: unknown[]; quotas: number[] } => {
  const audits: unknown[] = [];
  const quotas: number[] = [];
  return {
    audits,
    quotas,
    ctx: {
      connection: {
        id: '00000000-0000-4000-8000-000000000001',
        label: 'personal',
        accountEmail: 'owner@example.com',
        providers: ['drive'],
        grantedScopes: ['https://www.googleapis.com/auth/drive'],
        accessTokenExpiresAt: null,
        status: 'active',
        createdAt: now,
        lastRefreshedAt: now,
        lastUsedAt: now,
      },
      tokenSupplier: {
        withProviderClient: (_provider, useClient) => useClient(drive),
      },
      audit: {
        providerCall: (event) => {
          audits.push(event);
          return Promise.resolve(options.auditFailure ? err(validation('audit failed')) : ok(undefined));
        },
      },
      quota: {
        consumeOutboundCall: () => {
          quotas.push(1);
          return Promise.resolve(options.quotaFailure ? err(validation('quota failed')) : ok(undefined));
        },
      },
    },
  };
};

const tempDrive = async (state: FakeDriveState) => {
  const dir = await mkdtemp(join(tmpdir(), 'ztab-drive-containment-'));
  const stateFile = join(dir, 'state.json');
  await writeFile(stateFile, `${JSON.stringify(fakeDriveStateSchema.parse(state), null, 2)}\n`, { mode: 0o600 });
  return { dir, drive: createFakeDriveProvider({ stateFile }) };
};

const chain = (resolver: ReturnType<typeof createDriveContainmentResolver>, ctx: ProviderCtx, id: string) =>
  resolver.chain(ctx, 'drive.parents', id, createContainmentMemo(30), now);

const fileObligation = (value: string, path = 'fileId') => ({
  path,
  relation: 'drive.parents',
  value,
  roots: ['agents'],
  self: 'denied' as const,
  allowShared: false,
});

const nextRandom = (seed: number) => {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
};

const pickOne = <Value>(values: readonly Value[], random: () => number): Value => {
  const value = values[Math.floor(random() * values.length)];
  if (value === undefined) throw new Error('empty values');
  return value;
};

const generatedFile = (input: {
  id: string;
  name: string;
  mimeType: string;
  parents: readonly string[];
  shared?: boolean | undefined;
}): FakeDriveFile => ({
  id: input.id,
  name: input.name,
  mimeType: input.mimeType,
  parents: input.parents,
  trashed: false,
  explicitlyTrashed: false,
  shared: input.shared ?? false,
  modifiedTime: now,
});

const generatedTree = (seed: number) => {
  const random = nextRandom(seed);
  const root = `grant-root-${seed}`;
  const outside = `outside-root-${seed}`;
  const inside = [`inside-${seed}-a`, `inside-${seed}-b`, `inside-${seed}-c`];
  const shared = `shared-${seed}`;
  const outsideFolders = [`outside-${seed}-a`, `outside-${seed}-b`];
  const leaves = Array.from({ length: 6 }, (_value, index) => `leaf-${seed}-${index}`);
  const parents = new Map<string, string | null>([
    ['drive-root', null],
    [root, 'drive-root'],
    [outside, 'drive-root'],
    [inside[0] ?? '', root],
    [inside[1] ?? '', inside[0] ?? root],
    [inside[2] ?? '', pickOne([root, inside[0] ?? root], random)],
    [shared, root],
    [outsideFolders[0] ?? '', outside],
    [outsideFolders[1] ?? '', outsideFolders[0] ?? outside],
  ]);
  for (const leaf of leaves) parents.set(leaf, pickOne([inside[0] ?? root, inside[1] ?? root, inside[2] ?? root, shared], random));
  parents.set(leaves[0] ?? '', inside[0] ?? root);
  parents.set(leaves[1] ?? '', inside[1] ?? root);
  parents.set(leaves[2] ?? '', inside[2] ?? root);
  parents.set(leaves[3] ?? '', shared);
  const files: FakeDriveFile[] = [
    generatedFile({ id: 'drive-root', name: 'My Drive', mimeType: DRIVE_FOLDER_MIME_TYPE, parents: [] }),
    generatedFile({ id: root, name: root, mimeType: DRIVE_FOLDER_MIME_TYPE, parents: ['drive-root'] }),
    generatedFile({ id: outside, name: outside, mimeType: DRIVE_FOLDER_MIME_TYPE, parents: ['drive-root'] }),
    ...inside.map((id) => generatedFile({ id, name: id, mimeType: DRIVE_FOLDER_MIME_TYPE, parents: [parents.get(id) ?? root] })),
    generatedFile({ id: shared, name: shared, mimeType: DRIVE_FOLDER_MIME_TYPE, parents: [root], shared: true }),
    ...outsideFolders.map((id) => generatedFile({ id, name: id, mimeType: DRIVE_FOLDER_MIME_TYPE, parents: [parents.get(id) ?? outside] })),
    ...leaves.map((id) => generatedFile({ id, name: id, mimeType: 'text/plain', parents: [parents.get(id) ?? root] })),
  ];
  return {
    inside,
    leaves,
    outsideFolders,
    parents,
    root,
    shared,
    state: { files, triggers: [], nextId: 1, nextRevisionId: 1, now } satisfies FakeDriveState,
  };
};

const chainFromParents = (parents: ReadonlyMap<string, string | null>, id: string): readonly string[] => {
  const ids: string[] = [];
  const seen = new Set<string>();
  let current: string | null = id;
  while (current !== null && !seen.has(current)) {
    ids.push(current);
    seen.add(current);
    current = parents.get(current) ?? null;
  }
  return ids;
};

describe('createDriveContainmentResolver', () => {
  it('walks single-parent Drive ancestry, computes shared hops and audits every hop', async () => {
    const resolver = createDriveContainmentResolver({ maxDepth: 32 });
    const state = providerCtx();
    const reportChain = await chain(resolver, state.ctx, 'report-md');

    expect(reportChain).toEqual(ok({ kind: 'resolved', ids: ['report-md', 'reports', 'agents', 'drive-root'], names: ['report.md', 'Reports', 'Agents', 'My Drive'], sharedHop: null }));
    await expect(chain(resolver, state.ctx, 'shared')).resolves.toEqual(
      ok({ kind: 'resolved', ids: ['shared', 'agents', 'drive-root'], names: ['Shared', 'Agents', 'My Drive'], sharedHop: 'shared' }),
    );
    expect(state.quotas.length).toBe(7);
    expect(state.audits[0]).toMatchObject({
      callKind: 'resolve',
      request: { method: 'files.get', fileId: 'report-md', fields: 'id,name,parents,driveId,mimeType,trashed,shared' },
    });
  });

  it('refuses shared drives, multiple parents, cycles and excessive depth', async () => {
    const resolver = createDriveContainmentResolver({ maxDepth: 32 });
    const state = providerCtx();

    await expect(chain(resolver, state.ctx, 'shared-drive-item')).resolves.toEqual(
      ok({ kind: 'refused', reason: 'shared_drive' }),
    );
    await expect(chain(resolver, state.ctx, 'legacy-multiparent')).resolves.toEqual(
      ok({ kind: 'refused', reason: 'ambiguous' }),
    );

    const cycled = seededFakeDriveState();
    const cycleState = {
      ...cycled,
      files: cycled.files.map((file) => (file.id === 'agents' ? { ...file, parents: ['reports'] } : file)),
    };
    const cycle = await tempDrive(cycleState);
    try {
      await expect(
        chain(resolver, providerCtx(cycle.drive).ctx, 'report-md'),
      ).resolves.toEqual(ok({ kind: 'refused', reason: 'ambiguous' }));
    } finally {
      await rm(cycle.dir, { recursive: true, force: true });
    }

    const shallowResolver = createDriveContainmentResolver({ maxDepth: 2 });
    await expect(chain(shallowResolver, state.ctx, 'report-md')).resolves.toEqual(
      ok({ kind: 'refused', reason: 'depth_exceeded' }),
    );
  });

  it('canonicalises roots, rejects aliases by exposing the canonical id and reads leaf pre-state', async () => {
    const resolver = createDriveContainmentResolver({ maxDepth: 32 });
    const state = providerCtx();

    await expect(resolver.canonicalRoot?.(state.ctx, 'drive.parents', 'reports')).resolves.toEqual(
      ok({ canonicalId: 'reports', container: true, shared: false }),
    );
    await expect(resolver.canonicalRoot?.(state.ctx, 'drive.parents', 'root')).resolves.toEqual(
      ok({ canonicalId: 'drive-root', container: true, shared: false }),
    );
    await expect(resolver.canonicalRoot?.(state.ctx, 'drive.parents', 'my-drive')).resolves.toEqual(
      ok({ canonicalId: 'drive-root', container: true, shared: false }),
    );
    await expect(resolver.canonicalRoot?.(state.ctx, 'drive.parents', 'report-md')).resolves.toEqual(
      ok({ canonicalId: 'report-md', container: false, shared: false }),
    );
    await expect(resolver.canonicalRoot?.(state.ctx, 'drive.parents', 'shared')).resolves.toEqual(
      ok({ canonicalId: 'shared', container: true, shared: true }),
    );

    const seeded = resolver.seedFromPre?.('drive.parents', {
      leaf: { id: 'report-md', parents: ['reports'], mimeType: 'text/markdown', trashed: false, shared: false },
    }, fileObligation('report-md'));
    expect(seeded).toEqual({ id: 'report-md', parents: ['reports'], mimeType: 'text/markdown', trashed: false, shared: false });
    const sharedSeeded = resolver.seedFromPre?.('drive.parents', {
      leaf: { id: 'shared', parents: ['agents'], mimeType: 'application/vnd.google-apps.folder', trashed: false, shared: true },
    }, fileObligation('shared'));
    expect(sharedSeeded).toEqual({ id: 'shared', parents: ['agents'], mimeType: 'application/vnd.google-apps.folder', trashed: false, shared: true });
    const rootSeeded = resolver.seedFromPre?.('drive.parents', {
      leaf: { id: 'drive-root', parents: [], mimeType: 'application/vnd.google-apps.folder', trashed: false, shared: false },
    }, fileObligation('drive-root'));
    expect(rootSeeded).toEqual({ id: 'drive-root', parents: [], mimeType: 'application/vnd.google-apps.folder', trashed: false, shared: false });
  });

  it('treats a pre-state seed as the leaf only and memoizes ancestor chains', async () => {
    const resolver = createDriveContainmentResolver({ maxDepth: 32 });
    const state = providerCtx();
    const memo = createContainmentMemo(30);
    const seededLeaf = {
      id: 'report-md',
      parents: ['reports'],
      mimeType: 'text/markdown',
      trashed: false,
      shared: false,
    };

    await expect(resolver.chain(state.ctx, 'drive.parents', 'report-md', memo, now, seededLeaf)).resolves.toEqual(
      ok({ kind: 'resolved', ids: ['report-md', 'reports', 'agents', 'drive-root'], names: ['report-md', 'Reports', 'Agents', 'My Drive'], sharedHop: null }),
    );
    expect(state.quotas).toHaveLength(3);

    await expect(resolver.chain(state.ctx, 'drive.parents', 'draft-x', memo, now)).resolves.toEqual(
      ok({ kind: 'resolved', ids: ['draft-x', 'drafts', 'agents', 'drive-root'], names: ['x', 'Drafts', 'Agents', 'My Drive'], sharedHop: null }),
    );
    expect(state.quotas).toHaveLength(5);

    await expect(resolver.chain(state.ctx, 'drive.parents', 'report-md', memo, now)).resolves.toEqual(
      ok({ kind: 'resolved', ids: ['report-md', 'reports', 'agents', 'drive-root'], names: ['report.md', 'Reports', 'Agents', 'My Drive'], sharedHop: null }),
    );
    expect(state.quotas).toHaveLength(6);
  });

  it('keeps the shared ancestor hop when a sibling chain is completed from the memo', async () => {
    const seeded = seededFakeDriveState();
    const siblings = ['team-a', 'team-b'].map((id) => ({
      id,
      name: id,
      mimeType: 'text/plain',
      parents: ['shared'],
      trashed: false,
      explicitlyTrashed: false,
      shared: false,
      modifiedTime: now,
    }));
    const drive = await tempDrive({ ...seeded, files: [...seeded.files, ...siblings] });
    try {
      const resolver = createDriveContainmentResolver({ maxDepth: 32 });
      const state = providerCtx(drive.drive);
      const memo = createContainmentMemo(30);

      await expect(resolver.chain(state.ctx, 'drive.parents', 'team-a', memo, now)).resolves.toEqual(
        ok({ kind: 'resolved', ids: ['team-a', 'shared', 'agents', 'drive-root'], names: ['team-a', 'Shared', 'Agents', 'My Drive'], sharedHop: 'shared' }),
      );
      await expect(resolver.chain(state.ctx, 'drive.parents', 'team-b', memo, now)).resolves.toEqual(
        ok({ kind: 'resolved', ids: ['team-b', 'shared', 'agents', 'drive-root'], names: ['team-b', 'Shared', 'Agents', 'My Drive'], sharedHop: 'shared' }),
      );
      expect(state.quotas).toHaveLength(5);
    } finally {
      await rm(drive.dir, { recursive: true, force: true });
    }
  });

  it('guards generated updateMetadata writes after leaf and ancestor moves', async () => {
    const resolver = createDriveContainmentResolver({ maxDepth: 32 });
    for (const seed of Array.from({ length: 8 }, (_value, index) => index + 1)) {
      const tree = generatedTree(seed);
      const temp = await tempDrive(tree.state);
      try {
        const ctx = providerCtx(temp.drive).ctx;
        const initial = await resolver.chain(ctx, 'drive.parents', tree.leaves[0] ?? '', createContainmentMemo(30), now);
        expect(initial.ok).toBe(true);
        if (!initial.ok || initial.value.kind !== 'resolved') throw new Error('expected contained generated leaf');
        expect(initial.value.ids).toContain(tree.root);

        const moveLeaf = tree.leaves[1] ?? '';
        const moveAncestor = tree.inside[2] ?? '';
        const moveSharedLeaf = tree.leaves[3] ?? '';
        await expect(
          temp.drive.updateMetadata({
            fileId: moveLeaf,
            removeParents: [tree.parents.get(moveLeaf) ?? tree.root],
            addParents: [tree.outsideFolders[0] ?? ''],
          }),
        ).resolves.toMatchObject({ ok: true });
        tree.parents.set(moveLeaf, tree.outsideFolders[0] ?? null);
        await expect(
          temp.drive.updateMetadata({
            fileId: moveAncestor,
            removeParents: [tree.parents.get(moveAncestor) ?? tree.root],
            addParents: [tree.outsideFolders[1] ?? ''],
          }),
        ).resolves.toMatchObject({ ok: true });
        tree.parents.set(moveAncestor, tree.outsideFolders[1] ?? null);
        await expect(
          temp.drive.updateMetadata({
            fileId: moveSharedLeaf,
            removeParents: [tree.parents.get(moveSharedLeaf) ?? tree.shared],
            addParents: [tree.shared],
          }),
        ).resolves.toMatchObject({ ok: true });
        tree.parents.set(moveSharedLeaf, tree.shared);

        const executed = new Set<string>();
        const allowed = new Set<string>();
        const allowShared = new Set([tree.leaves[4] ?? '']);
        for (const leaf of tree.leaves) {
          const ids = chainFromParents(tree.parents, leaf);
          const expected = ids.includes(tree.root) && (!ids.includes(tree.shared) || allowShared.has(leaf));
          if (expected) allowed.add(leaf);
          const checked = await checkContainment(
            { clock: { nowIso: () => now }, containmentMemoSeconds: 30, resolver },
            {
              providerCtx: ctx,
              executionMode: 'auto',
              readOnly: false,
              preState: { leaf: { id: leaf, parents: [tree.parents.get(leaf) ?? tree.root], mimeType: 'text/plain', trashed: false, shared: false } },
            },
            [{
              path: 'fileId',
              relation: 'drive.parents',
              value: leaf,
              roots: [tree.root],
              self: 'allowed',
              allowShared: allowShared.has(leaf),
            }],
            'execution',
            createContainmentMemo(30),
          );
          if (checked.ok) {
            await expect(temp.drive.updateMetadata({ fileId: leaf, name: `executed-${leaf}` })).resolves.toMatchObject({ ok: true });
            executed.add(leaf);
          }
        }

        expect(executed).toEqual(allowed);
        expect(executed.has(moveLeaf)).toBe(false);
        expect(executed.has(moveSharedLeaf)).toBe(false);
        expect(executed.size).toBeGreaterThan(0);
      } finally {
        await rm(temp.dir, { recursive: true, force: true });
      }
    }
  });

  it('normalizes resolver boundary failures and ignores unusable seed material', async () => {
    const resolver = createDriveContainmentResolver({ maxDepth: 1 });
    const unsupported = await resolver.chain(providerCtx().ctx, 'other.relation', 'report-md', createContainmentMemo(30), now);
    expect(unsupported).toMatchObject({ ok: false, error: { code: 'validation' } });
    await expect(resolver.canonicalRoot?.(providerCtx().ctx, 'other.relation', 'reports')).resolves.toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });

    expect(resolver.seedFromPre?.('other.relation', {}, fileObligation('report-md'))).toBeNull();
    expect(resolver.seedFromPre?.('drive.parents', {}, fileObligation('report-md'))).toBeNull();
    expect(
      resolver.seedFromPre?.('drive.parents', {
        leaf: {
          id: 'shared-drive-item',
          parents: [],
          driveId: 'shared-drive',
          mimeType: 'text/plain',
          trashed: false,
          shared: false,
        },
      }, fileObligation('shared-drive-item')),
    ).toEqual({
      id: 'shared-drive-item',
      parents: [],
      driveId: 'shared-drive',
      mimeType: 'text/plain',
      trashed: false,
      shared: false,
    });
    expect(
      resolver.seedFromPre?.('drive.parents', {
        leaf: { id: 'legacy-multiparent', parents: ['a', 'b'], mimeType: 'text/plain', trashed: false, shared: false },
      }, fileObligation('legacy-multiparent')),
    ).toEqual({ id: 'legacy-multiparent', parents: ['a', 'b'], mimeType: 'text/plain', trashed: false, shared: false });
    expect(
      resolver.seedFromPre?.('drive.parents', {
        leaf: { id: 'report-md', parents: ['reports'], mimeType: 'text/markdown', trashed: false, shared: false },
      }, fileObligation('report-md')),
    ).toEqual({ id: 'report-md', parents: ['reports'], mimeType: 'text/markdown', trashed: false, shared: false });

    await expect(resolver.canonicalRoot?.(providerCtx().ctx, 'drive.parents', 'missing-file')).resolves.toMatchObject({
      ok: false,
      error: { code: 'not_found' },
    });
    await expect(resolver.canonicalRoot?.(providerCtx().ctx, 'drive.parents', 'shared-drive-item')).resolves.toMatchObject({
      ok: false,
      error: { details: { reason: 'containment_refused' } },
    });

    const missingClient = providerCtx({});
    await expect(chain(resolver, missingClient.ctx, 'report-md')).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    expect(missingClient.audits).toHaveLength(0);

    const quotaFailure = providerCtx(createFakeDriveProvider(), { quotaFailure: true });
    await expect(chain(resolver, quotaFailure.ctx, 'report-md')).resolves.toMatchObject({
      ok: false,
      error: { message: 'quota failed' },
    });
    expect(quotaFailure.audits).toHaveLength(0);

    const throwing = providerCtx(new ThrowingDriveProvider());
    await expect(chain(resolver, throwing.ctx, 'report-md')).resolves.toMatchObject({
      ok: false,
      error: { code: 'provider_error' },
    });
    expect(throwing.audits).toMatchObject([{ response: { error: { code: 'provider_error' } } }]);

    const auditFailure = providerCtx(createFakeDriveProvider(), { auditFailure: true });
    await expect(chain(resolver, auditFailure.ctx, 'report-md')).resolves.toMatchObject({
      ok: false,
      error: { message: 'audit failed' },
    });
    expect(auditFailure.audits).toHaveLength(1);
  });
});
