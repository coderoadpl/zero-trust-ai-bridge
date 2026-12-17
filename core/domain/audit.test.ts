import { describe, expect, it } from 'vitest';

import { auditActionSchema, AuditEventSchema, auditSubjectSchema } from './index.js';

const id = '00000000-0000-4000-8000-000000000001';

const event = (action: string, callKind: string | null) => ({
  id,
  seq: 1,
  at: '2026-11-13T08:00:00.000Z',
  actor: { kind: 'system' },
  action,
  subject: { secretId: id },
  callKind,
  payload: null,
  payloadHash: 'payload-hash',
  prevHash: 'previous-hash',
  hash: 'event-hash',
});

describe('secret audit vocabulary', () => {
  it('knows every secret action and the outbound http call', () => {
    expect(auditActionSchema.options).toEqual(
      expect.arrayContaining([
        'secret.pool_created',
        'secret.pool_deleted',
        'secret.created',
        'secret.config_changed',
        'secret.rotated',
        'secret.rolled_back',
        'secret.revoked',
        'secret.version_destroyed',
        'http.call',
      ]),
    );
    expect(auditSubjectSchema.parse({ secretId: id })).toEqual({ secretId: id });
    expect(auditSubjectSchema.safeParse({ secretId: 'pool/name' }).success).toBe(false);
  });

  it.each([
    ['http.call', 'execute', true],
    ['http.call', 'probe', true],
    ['http.call', 'refresh', false],
    ['http.call', 'capture', false],
    ['http.call', null, false],
    ['google.call', 'refresh', true],
    ['google.call', null, false],
    ['secret.created', null, true],
    ['secret.version_destroyed', 'execute', false],
  ])('pairs %s with call kind %j: %s', (action, callKind, valid) => {
    expect(AuditEventSchema.safeParse(event(action, callKind)).success).toBe(valid);
  });
});
