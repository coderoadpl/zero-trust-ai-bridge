import { z } from 'zod';

import type { Credential } from './credential.js';
import { approvalRequired, type AppError } from './errors.js';
import type { Secret } from './secret.js';

export const EffectiveApprovalSchema = z.enum(['auto', 'owner', 'refused']);

type SecretCallDecision =
  | { effectiveApproval: 'auto' }
  | { effectiveApproval: 'owner' }
  | { effectiveApproval: 'refused'; reason: 'high_risk_auto_off' | 'secret_policy_batch' };

export const decideSecretCall = (
  credential: Pick<Credential, 'executionMode' | 'allowHighRiskAuto'>,
  approvalPolicy: Secret['approvalPolicy'],
): SecretCallDecision => {
  if (credential.executionMode === 'approval') return { effectiveApproval: 'owner' };
  if (!credential.allowHighRiskAuto) return { effectiveApproval: 'refused', reason: 'high_risk_auto_off' };
  return approvalPolicy === 'auto' ? { effectiveApproval: 'auto' } : { effectiveApproval: 'refused', reason: 'secret_policy_batch' };
};

export const secretCallRefusal = (decision: Extract<SecretCallDecision, { effectiveApproval: 'refused' }>): AppError =>
  decision.reason === 'high_risk_auto_off'
    ? approvalRequired('Operation requires owner approval')
    : approvalRequired('The secret requires owner approval', { reason: 'secret_policy_batch' });
