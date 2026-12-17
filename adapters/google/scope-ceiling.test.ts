import { describe, expect, it } from 'vitest';

import { GMAIL_SCOPE_COVERAGE } from '#core/domain/operations/gmail/scopes.js';
import { minimalCoveringScopes } from '#core/server/index.js';

import { gmailOperationDescriptors } from './operations/gmail/index.js';

const registryScopes = gmailOperationDescriptors.flatMap((descriptor) => [...descriptor.meta.scopes]);

describe('owner-level scope ceiling', () => {
  it('collapses the catalog scopes to gmail.modify plus gmail.send', () => {
    expect(minimalCoveringScopes(registryScopes, GMAIL_SCOPE_COVERAGE)).toEqual({
      ok: true,
      value: ['https://www.googleapis.com/auth/gmail.modify', 'https://www.googleapis.com/auth/gmail.send'],
    });
  });

  it('never asks for the permanent-delete scope', () => {
    expect(registryScopes).not.toContain('https://mail.google.com/');
    expect(minimalCoveringScopes([...registryScopes, 'https://mail.google.com/'], GMAIL_SCOPE_COVERAGE)).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });
});
