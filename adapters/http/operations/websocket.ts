import { randomUUID } from 'node:crypto';

import {
  approvalInvalid,
  canonicalize,
  constraintViolation,
  err,
  forbidden,
  jsonObjectSchema,
  notFound,
  ok,
  rateLimited,
  staleTarget,
  websocketRule,
  type AppError,
  type JsonObject,
  type Result,
  type Secret,
} from '#core/domain/index.js';
import { httpWebsocketMeta } from '#core/domain/operations/http/index.js';
import { secretsCustodyHandlers, type OperationHandlers, type SecretsOperationDescriptor, type SecretsProviderCtx } from '#core/server/index.js';

export interface WebsocketPermit {
  secretId: string;
  configVersion: number;
  origin: string;
  path: string;
}

export const createWebsocketPermits = (now: () => number = Date.now) => {
  const permits = new Map<string, { permit: WebsocketPermit; expires: number }>();
  const prune = (): void => {
    const time = now();
    for (const [id, entry] of permits) {
      if (entry.expires <= time) permits.delete(id);
      else break;
    }
  };
  return {
    issue: (permit: WebsocketPermit): Result<{ receipt: string }, AppError> => {
      prune();
      if (permits.size >= 1024) return err(rateLimited('Too many unused WebSocket approvals'));
      const receipt = randomUUID();
      permits.set(receipt, { permit, expires: now() + 120_000 });
      return ok({ receipt });
    },
    claim: (receipt: string): Result<WebsocketPermit, AppError> => {
      prune();
      const entry = permits.get(receipt);
      if (entry === undefined) return err(approvalInvalid('WebSocket approval was already used, expired or is not on this server'));
      permits.delete(receipt);
      return ok(entry.permit);
    },
  };
};

const resolve = async (ctx: SecretsProviderCtx, raw: JsonObject): Promise<Result<{ secret: Secret; permit: WebsocketPermit }, AppError>> => {
  const input = httpWebsocketMeta.input.parse(raw);
  const pool = await ctx.secrets.findPoolByName(input.pool);
  const state = pool === null ? null : await ctx.secrets.findByName({ poolId: pool.id, name: input.secret });
  if (state === null) return err(notFound('Secret not found'));
  const { secret } = state;
  if (secret.revokedAt !== null || !state.versions.some((version) => version.version === secret.currentVersion && version.destroyedAt === null)) {
    return err(forbidden('Secret has no usable version'));
  }
  if (websocketRule(secret, input) === undefined || secret.placement.kind === 'basic') {
    return err(constraintViolation('The secret does not allow this Home Assistant WebSocket origin and path'));
  }
  return ok({ secret, permit: { secretId: secret.id, configVersion: secret.configVersion, origin: input.origin, path: input.path } });
};

export const createWebsocketOperation = (permits: ReturnType<typeof createWebsocketPermits>): SecretsOperationDescriptor => {
  const handlers: OperationHandlers<SecretsProviderCtx> = {
    resourceSelector: (raw) => {
      const input = httpWebsocketMeta.input.parse(raw);
      return [`secret:${input.pool}/${input.secret}`, `origin:${input.origin}`];
    },
    captureState: async (ctx, raw) => {
      const resolved = await resolve(ctx, raw);
      return resolved.ok ? ok(jsonObjectSchema.parse(resolved.value.permit)) : resolved;
    },
    execute: async (ctx, raw, pre) => {
      const resolved = await resolve(ctx, raw);
      if (!resolved.ok) return resolved;
      const { secret, permit } = resolved.value;
      if (canonicalize(jsonObjectSchema.parse(permit)) !== canonicalize(pre)) return err(staleTarget('The secret binding changed'));
      const quota = await ctx.quota.consumeSecretCall(secret);
      if (!quota.ok) return quota;
      return permits.issue(permit);
    },
    preview: async (ctx, raw) => {
      const resolved = await resolve(ctx, raw);
      if (!resolved.ok) return resolved;
      const { origin, path } = resolved.value.permit;
      return ok({
        block: { kind: 'text', label: 'Destination', value: `${origin}${path}` },
        untrusted: [],
      });
    },
    autoAllowed: async (ctx, raw) => {
      const resolved = await resolve(ctx, raw);
      return resolved.ok ? ok(resolved.value.secret.approvalPolicy === 'auto') : resolved;
    },
  };
  return { meta: httpWebsocketMeta, handlers: secretsCustodyHandlers(handlers) };
};
