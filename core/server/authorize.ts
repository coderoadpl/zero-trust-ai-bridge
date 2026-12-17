import {
  CAPABILITY_MATRIX,
  err,
  forbidden,
  ok,
  type Actor,
  type AppError,
  type Capability,
  type Result,
} from '#core/domain/index.js';

export interface UseCaseContext {
  actor: Actor;
}

export const authorize = (ctx: UseCaseContext, capability: Capability): Result<void, AppError> =>
  CAPABILITY_MATRIX[capability].some((kind) => kind === ctx.actor.kind)
    ? ok(undefined)
    : err(forbidden(`Actor ${ctx.actor.kind} cannot ${capability}`));

export const authorizeAgent = (
  ctx: UseCaseContext,
  capability: Capability,
): Result<Extract<Actor, { kind: 'agent' }>, AppError> => {
  const allowed = authorize(ctx, capability);
  if (!allowed.ok) return allowed;
  return ctx.actor.kind === 'agent'
    ? ok(ctx.actor)
    : err(forbidden(`Actor ${ctx.actor.kind} cannot ${capability}`));
};

export const authorizeOwner = (
  ctx: UseCaseContext,
  capability: Capability,
): Result<Extract<Actor, { kind: 'owner' }>, AppError> => {
  const allowed = authorize(ctx, capability);
  if (!allowed.ok) return allowed;
  return ctx.actor.kind === 'owner'
    ? ok(ctx.actor)
    : err(forbidden(`Actor ${ctx.actor.kind} cannot ${capability}`));
};
