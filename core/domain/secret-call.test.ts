import { describe, expect, it } from 'vitest';

import { decideSecretCall, secretCallRefusal } from './secret-call.js';

describe('decideSecretCall', () => {
  it.each([
    ['approval', false, 'batch', { effectiveApproval: 'owner' }],
    ['approval', false, 'auto', { effectiveApproval: 'owner' }],
    ['approval', true, 'batch', { effectiveApproval: 'owner' }],
    ['approval', true, 'auto', { effectiveApproval: 'owner' }],
    ['auto', false, 'batch', { effectiveApproval: 'refused', reason: 'high_risk_auto_off' }],
    ['auto', false, 'auto', { effectiveApproval: 'refused', reason: 'high_risk_auto_off' }],
    ['auto', true, 'batch', { effectiveApproval: 'refused', reason: 'secret_policy_batch' }],
    ['auto', true, 'auto', { effectiveApproval: 'auto' }],
  ] as const)('executionMode %s, allowHighRiskAuto %s, approvalPolicy %s', (executionMode, allowHighRiskAuto, approvalPolicy, decision) => {
    expect(decideSecretCall({ executionMode, allowHighRiskAuto }, approvalPolicy)).toEqual(decision);
  });

  it('refuses with the exact errors submit gives today', () => {
    expect(secretCallRefusal({ effectiveApproval: 'refused', reason: 'high_risk_auto_off' })).toEqual({
      code: 'approval_required',
      message: 'Operation requires owner approval',
    });
    expect(secretCallRefusal({ effectiveApproval: 'refused', reason: 'secret_policy_batch' })).toEqual({
      code: 'approval_required',
      message: 'The secret requires owner approval',
      details: { reason: 'secret_policy_batch' },
    });
  });
});
