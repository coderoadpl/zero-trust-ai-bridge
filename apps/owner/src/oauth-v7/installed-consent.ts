import type { V7OAuthGenerationAuthority, V7OAuthResult } from '#core/contract/v7-oauth.ts';

import { runV7GoogleConsent } from './consent.ts';
import type { V7OAuthGenerationStore } from './generation-store.ts';

type ConsentPorts = Parameters<typeof runV7GoogleConsent>[2];
type InstalledStore = {
  reserve(approved: V7OAuthGenerationAuthority, attempt: { signal: AbortSignal; deadline: number }):
    Promise<V7OAuthResult<V7OAuthGenerationStore>>;
};

export const runV7InstalledGoogleConsent = (
  desktop: unknown, approved: V7OAuthGenerationAuthority, ports: Omit<ConsentPorts, 'generationStore'>,
  store: InstalledStore, timeoutMs = 120_000,
) => {
  const deadline = performance.now() + timeoutMs;
  const expired = (signal: AbortSignal) => signal.aborted || performance.now() >= deadline;
  let issuance: V7OAuthGenerationStore;
  return runV7GoogleConsent(desktop, approved, {
    listen: (receive) => ports.listen(receive),
    openBrowser: (url, signal) => ports.openBrowser(url, signal),
    async exchange(attempt) {
      const reserved = await store.reserve(approved, { signal: attempt.signal, deadline });
      if (!reserved.ok || expired(attempt.signal)) return undefined;
      issuance = reserved.value;
      const reply = await ports.exchange(attempt);
      if (expired(attempt.signal)) {
        reply?.refresh.fill(0);
        return undefined;
      }
      return reply;
    },
    generationStore: {
      async issue(authority, refresh) {
        try {
          return await issuance.issue(authority, refresh);
        } finally {
          refresh.fill(0);
        }
      },
    },
  }, timeoutMs);
};
