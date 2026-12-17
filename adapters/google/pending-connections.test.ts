import { describe, expect, it } from 'vitest';

import type { PendingConnection } from '#core/server/index.js';

import { createInMemoryPendingConnections } from './pending-connections.js';

const pending = (overrides: Partial<PendingConnection> = {}): PendingConnection => ({
  id: '00000000-0000-4000-8000-000000000001',
  label: 'personal',
  providers: ['gmail'],
  connectionId: null,
  state: 'state-nonce',
  codeVerifier: 'code-verifier',
  redirectPort: 47_123,
  expiresAt: '2026-09-22T08:10:00.000Z',
  ...overrides,
});

const now = '2026-09-22T08:00:00.000Z';

describe('createInMemoryPendingConnections', () => {
  it('hands a pending flow back exactly once', async () => {
    const store = createInMemoryPendingConnections();
    await store.put(pending(), now);

    await expect(store.take(pending().id, now)).resolves.toEqual(pending());
    await expect(store.take(pending().id, now)).resolves.toBeNull();
  });

  it('drops an abandoned flow on the next put, without anyone claiming it', async () => {
    const store = createInMemoryPendingConnections();
    await store.put(pending(), now);
    expect(store.size).toBe(1);

    await store.put(pending({ id: '00000000-0000-4000-8000-000000000002' }), '2026-09-22T08:10:00.000Z');

    expect(store.size).toBe(1);
  });

  it('caps the flows it holds by dropping the oldest', async () => {
    const store = createInMemoryPendingConnections();
    const idAt = (index: number) => `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`;
    for (let index = 1; index <= 33; index += 1) await store.put(pending({ id: idAt(index) }), now);

    expect(store.size).toBe(32);
    await expect(store.take(idAt(1), now)).resolves.toBeNull();
    await expect(store.take(idAt(2), now)).resolves.not.toBeNull();
    await expect(store.take(idAt(33), now)).resolves.not.toBeNull();
  });

  it('returns null for an unknown flow', async () => {
    const store = createInMemoryPendingConnections();

    await expect(store.take(pending().id, now)).resolves.toBeNull();
  });

  it('drops flows that outlived their window, including the ones nobody claims', async () => {
    const store = createInMemoryPendingConnections();
    await store.put(pending(), now);
    await store.put(pending({ id: '00000000-0000-4000-8000-000000000002' }), now);

    await expect(store.take(pending().id, '2026-09-22T08:10:00.000Z')).resolves.toBeNull();
    await expect(store.take('00000000-0000-4000-8000-000000000002', now)).resolves.toBeNull();
  });
});
