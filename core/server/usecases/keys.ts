import type { KeysRotateInput, KeysRotateOutput } from '#core/contract/index.js';
import { err, validation, type AppError, type Result } from '#core/domain/index.js';

import { authorizeOwner, type UseCaseContext } from '../authorize.js';
import type { KeyRotationPort } from '../ports.js';

export interface KeyRotationDeps {
  keyRotation: KeyRotationPort;
}

export const rotateKeys = async (
  deps: KeyRotationDeps,
  ctx: UseCaseContext,
  input: KeysRotateInput,
): Promise<Result<KeysRotateOutput, AppError>> => {
  const owner = authorizeOwner(ctx, 'keys:manage');
  if (!owner.ok) return owner;
  if (input.dryRun !== true && input.confirmEnvUpdate !== true) {
    return err(validation('Non-dry-run key rotation requires confirmEnvUpdate'));
  }
  return deps.keyRotation.rotate({ actor: owner.value, newMasterKeyBase64: input.newKey, dryRun: input.dryRun === true });
};
