import type { PendingConnection, PendingConnectionStorePort } from '#core/server/index.js';

const MAX_PENDING_FLOWS = 32;

export const createInMemoryPendingConnections = (): PendingConnectionStorePort & { readonly size: number } => {
  const entries = new Map<string, PendingConnection>();

  const purgeExpired = (nowIso: string): void => {
    for (const [id, entry] of entries) {
      if (Date.parse(entry.expiresAt) <= Date.parse(nowIso)) entries.delete(id);
    }
  };

  const dropOldestOverCap = (): void => {
    for (const [id] of entries) {
      if (entries.size < MAX_PENDING_FLOWS) break;
      entries.delete(id);
    }
  };

  return {
    get size() {
      return entries.size;
    },
    put: (entry, nowIso) => {
      purgeExpired(nowIso);
      dropOldestOverCap();
      entries.set(entry.id, { ...entry, providers: [...entry.providers] });
      return Promise.resolve();
    },
    take: (pendingId, nowIso) => {
      purgeExpired(nowIso);
      const entry = entries.get(pendingId) ?? null;
      entries.delete(pendingId);
      return Promise.resolve(entry);
    },
  };
};
