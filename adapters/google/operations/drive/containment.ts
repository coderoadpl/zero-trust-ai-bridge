import { z } from 'zod';

import {
  err,
  jsonValueSchema,
  ok,
  validation,
  type AppError,
  type JsonObject,
  type JsonValue,
  type Result,
} from '#core/domain/index.js';
import type { ContainmentChain, ContainmentMemo, ContainmentResolverPort, ProviderCtx } from '#core/server/index.js';

import { DRIVE_FOLDER_MIME_TYPE, driveApiFromUnknown, type DriveApiPort, type DriveFileMetadata } from '../../drive-api.js';
import { mapGoogleFailure } from '../../errors.js';

const DRIVE_PARENTS_RELATION = 'drive.parents';
const CONTAINMENT_FIELDS = 'id,name,parents,driveId,mimeType,trashed,shared';

interface DriveContainmentResolverOptions {
  maxDepth: number;
}

const driveLeafSchema = z.object({
  id: z.string(),
  name: z.string().optional(),
  parents: z.string().array(),
  driveId: z.string().optional(),
  mimeType: z.string(),
  trashed: z.boolean(),
  shared: z.boolean(),
});

const drivePreStateSchema = z.strictObject({
  leaf: driveLeafSchema,
});

const jsonResponse = (value: unknown): JsonValue => jsonValueSchema.parse(value);

type DriveLeaf = z.output<typeof driveLeafSchema>;

const resolveRequest = (id: string): JsonObject => ({ method: 'files.get', fileId: id, fields: CONTAINMENT_FIELDS });

const aliasTarget = (id: string): string => (id === 'my-drive' ? 'root' : id);

const driveResolveCall = async (
  ctx: ProviderCtx,
  id: string,
  run: (api: DriveApiPort, targetId: string) => Promise<Result<DriveFileMetadata, AppError>>,
): Promise<Result<DriveFileMetadata, AppError>> =>
  ctx.tokenSupplier.withProviderClient('drive', async (client) => {
    const api = driveApiFromUnknown(client);
    if (!api.ok) return api;
    const quota = await ctx.quota.consumeOutboundCall();
    if (!quota.ok) return quota;
    let outcome: Result<DriveFileMetadata, AppError>;
    try {
      outcome = await run(api.value, aliasTarget(id));
    } catch (cause) {
      outcome = err(mapGoogleFailure(cause));
    }
    const audited = await ctx.audit.providerCall({
      callKind: 'resolve',
      request: resolveRequest(id),
      response: outcome.ok ? jsonResponse(outcome.value) : { error: { code: outcome.error.code, message: outcome.error.message } },
    });
    if (!audited.ok) return audited;
    return outcome;
  });

const refused = (reason: Extract<ContainmentChain, { kind: 'refused' }>['reason']): Result<ContainmentChain, AppError> =>
  ok({ kind: 'refused', reason });

const parseHop = (value: unknown): Result<DriveLeaf, AppError> => {
  const parsed = driveLeafSchema.safeParse(value);
  if (!parsed.success) return err(validation('Containment hop is invalid', parsed.error.issues));
  return ok(parsed.data);
};

const hopRefusal = (leaf: DriveLeaf): ContainmentChain | null => {
  if (leaf.driveId !== undefined) return { kind: 'refused', reason: 'shared_drive' };
  if (leaf.parents.length > 1) return { kind: 'refused', reason: 'ambiguous' };
  return null;
};

const parsedOrSeed = (seed: JsonValue): Result<DriveLeaf, AppError> => parseHop(seed);

const memoKey = (ctx: ProviderCtx, relation: string, id: string, nowIso: string) => ({
  connectionId: ctx.connection.id,
  relation,
  id,
  nowIso,
});

const resolvedChain = (
  ids: readonly string[],
  names: readonly string[],
  sharedIds: ReadonlySet<string>,
): Extract<ContainmentChain, { kind: 'resolved' }> => ({
  kind: 'resolved',
  ids,
  names,
  sharedHop: ids.find((id) => sharedIds.has(id)) ?? null,
});

const memoizeAncestorChains = (
  memo: ContainmentMemo,
  ctx: ProviderCtx,
  relation: string,
  ids: readonly string[],
  names: readonly string[],
  sharedIds: ReadonlySet<string>,
  nowIso: string,
): void => {
  for (let index = 1; index < ids.length; index += 1) {
    const id = ids[index];
    if (id !== undefined) {
      memo.set({ ...memoKey(ctx, relation, id, nowIso), chain: resolvedChain(ids.slice(index), names.slice(index), sharedIds) });
    }
  }
};

const canonicalRoot = async (
  ctx: ProviderCtx,
  relation: string,
  id: string,
): Promise<Result<{ canonicalId: string; container: boolean; shared: boolean }, AppError>> => {
  if (relation !== DRIVE_PARENTS_RELATION) return err(validation('Unsupported containment relation'));
  const root = await driveResolveCall(ctx, id, (api, targetId) => api.getFile({ fileId: targetId }));
  if (!root.ok) return root;
  if (root.value.driveId !== undefined) return err(validation('Containment root is in a shared drive', { reason: 'containment_refused' }));
  return ok({
    canonicalId: root.value.id,
    container: root.value.mimeType === DRIVE_FOLDER_MIME_TYPE,
    shared: root.value.shared,
  });
};

export const createDriveContainmentResolver = (
  options: DriveContainmentResolverOptions,
): ContainmentResolverPort => ({
  canonicalRoot,
  seedFromPre: (relation, pre, obligation) => {
    if (relation !== DRIVE_PARENTS_RELATION) return null;
    if (obligation.path !== 'fileId') return null;
    const parsed = drivePreStateSchema.safeParse(pre);
    if (!parsed.success) return null;
    return parsed.data.leaf.id === obligation.value ? jsonResponse(parsed.data.leaf) : null;
  },
  chain: async (ctx: ProviderCtx, relation: string, id: string, memo: ContainmentMemo, nowIso: string, seededLeaf) => {
    if (relation !== DRIVE_PARENTS_RELATION) return err(validation('Unsupported containment relation'));
    const ids: string[] = [];
    const names: string[] = [];
    const sharedIds = new Set<string>();
    const seen = new Set<string>();
    let current = id;
    let seeded = seededLeaf;
    for (;;) {
      if (ids.length >= options.maxDepth) return refused('depth_exceeded');
      if (ids.length > 0) {
        const cached = memo.get(memoKey(ctx, relation, current, nowIso));
        if (cached !== null) {
          if (cached.kind === 'refused') return ok(cached);
          if (ids.length + cached.ids.length > options.maxDepth) return refused('depth_exceeded');
          const chain = resolvedChain([...ids, ...cached.ids], [...names, ...(cached.names ?? cached.ids)], sharedIds);
          return ok({ ...chain, sharedHop: chain.sharedHop ?? cached.sharedHop });
        }
      }
      const hopResult =
        seeded === undefined
          ? await driveResolveCall(ctx, current, (api, targetId) => api.getFile({ fileId: targetId }))
          : parsedOrSeed(seeded);
      seeded = undefined;
      if (!hopResult.ok) return hopResult;
      const hop = parseHop(hopResult.value);
      if (!hop.ok) return hop;
      const refusal = hopRefusal(hop.value);
      if (refusal !== null) return ok(refusal);
      if (seen.has(hop.value.id)) return refused('ambiguous');
      seen.add(hop.value.id);
      ids.push(hop.value.id);
      names.push(hop.value.name ?? hop.value.id);
      if (hop.value.shared) sharedIds.add(hop.value.id);
      if (hop.value.parents.length === 0) {
        memoizeAncestorChains(memo, ctx, relation, ids, names, sharedIds, nowIso);
        return ok(resolvedChain(ids, names, sharedIds));
      }
      const [parent] = hop.value.parents;
      current = z.string().parse(parent);
    }
  },
});
