import type { OperationsCatalogOutput } from '#core/contract/index.js';
import { ok, type AppError, type Result } from '#core/domain/index.js';

import { authorize, type UseCaseContext } from '../authorize.js';
import type { OperationRegistryPort } from '../ports.js';

export interface RegistryDeps {
  registry: OperationRegistryPort;
}

export const operationsCatalog = (
  deps: RegistryDeps,
  ctx: UseCaseContext,
): Result<OperationsCatalogOutput, AppError> => {
  const allowed = authorize(ctx, 'registry:read');
  if (!allowed.ok) return allowed;
  return ok(deps.registry.listOperations());
};
