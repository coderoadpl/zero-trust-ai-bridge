import { describe, expect, it } from 'vitest';

import { ok, type AuditAction } from '#core/domain/index.js';

import type { UseCaseContext } from '../authorize.js';
import type { AuditEventPlaintext } from '../ports.js';
import { listAuditEvents, verifyAuditChain } from './audit.js';

const event = (seq: number, at: string, action: AuditAction = 'credential.issued'): AuditEventPlaintext => ({
  id: `00000000-0000-4000-8000-${String(seq).padStart(12, '0')}`,
  seq,
  at,
  actor: { kind: 'owner', authId: null },
  action,
  subject: {},
  callKind: null,
  payload: { seq },
  payloadHash: `payload-${String(seq)}`,
  prevHash: `prev-${String(seq)}`,
  hash: `hash-${String(seq)}`,
});

const owner: UseCaseContext = { actor: { kind: 'owner', authId: null } };
const agent: UseCaseContext = {
  actor: {
    kind: 'agent',
    credential: {
      id: '00000000-0000-4000-8000-000000000001',
      name: 'agent',
      connectionId: '00000000-0000-4000-8000-000000000002',
      secretHash: 'hash',
      executionMode: 'approval',
      grants: [],
      expiresAt: null,
      rateLimit: { requestsPerMinute: 600, googleCallsPerMinute: 1200, googleCallsPerDay: 20_000 },
      allowHighRiskAuto: false,
      revokedAt: null,
      createdAt: '2026-09-22T08:00:00.000Z',
      lastUsedAt: '2026-09-22T08:00:00.000Z',
    },
  },
};

describe('audit use-cases', () => {
  const events = [
    event(1, '2026-09-22T08:00:00.000Z'),
    event(2, '2026-09-22T09:00:00.000Z', 'connection.created'),
    event(3, '2026-09-22T10:00:00.000Z', 'credential.revoked'),
  ];
  const deps = {
    auditEvents: {
      append: () => Promise.reject(new Error('unused')),
      findById: () => Promise.resolve(null),
      findBySeq: (seq: number) => Promise.resolve(events.find((item) => item.seq === seq) ?? null),
      list: () => Promise.resolve(events),
      verifyChain: () => Promise.resolve(ok({ seq: 3, hash: 'head' })),
    },
  };

  it('lists audit events after a cursor and since timestamp with a next cursor', async () => {
    await expect(
      listAuditEvents(deps, owner, { cursor: 1, since: '2026-09-22T08:30:00.000Z', limit: 1 }),
    ).resolves.toEqual({
      ok: true,
      value: { events: [events[1]], nextCursor: 2 },
    });
  });

  it('returns a null next cursor at the end of the page', async () => {
    await expect(listAuditEvents(deps, owner, { limit: 10 })).resolves.toEqual({
      ok: true,
      value: { events, nextCursor: null },
    });
  });

  it('returns a null cursor for an empty page before available events', async () => {
    await expect(listAuditEvents(deps, owner, { limit: 0 })).resolves.toEqual({
      ok: true,
      value: { events: [], nextCursor: null },
    });
  });

  it('filters out events before the since timestamp', async () => {
    await expect(listAuditEvents(deps, owner, { since: '2026-09-22T10:30:00.000Z', limit: 10 })).resolves.toEqual({
      ok: true,
      value: { events: [], nextCursor: null },
    });
  });

  it('keeps audit read access owner-only', async () => {
    await expect(listAuditEvents(deps, agent, { limit: 10 })).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
    await expect(verifyAuditChain(deps, agent)).resolves.toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });

  it('returns the hash at an anchored sequence during verification', async () => {
    await expect(verifyAuditChain(deps, owner)).resolves.toEqual({
      ok: true,
      value: { seq: 3, hash: 'head' },
    });
    await expect(verifyAuditChain(deps, owner, { atSeq: 2 })).resolves.toEqual({
      ok: true,
      value: { seq: 3, hash: 'head', hashAtSeq: 'hash-2' },
    });
    await expect(verifyAuditChain(deps, owner, { atSeq: 99 })).resolves.toEqual({
      ok: true,
      value: { seq: 3, hash: 'head', hashAtSeq: null },
    });
  });
});
