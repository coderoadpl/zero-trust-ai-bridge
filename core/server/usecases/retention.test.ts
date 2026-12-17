import { describe, expect, it, vi } from 'vitest';

import { sweepLedgerRetention } from './retention.js';

describe('ledger retention use-cases', () => {
  it('does nothing when retention is configured to keep forever', async () => {
    const sweepRetention = vi.fn(() => Promise.resolve({ records: 1, inputs: 1, preStates: 1, results: 1 }));

    await expect(
      sweepLedgerRetention(
        {
          ledgerRetentionDays: 0,
          maintenance: {
            countEncryptedBlobs: () => Promise.reject(new Error('unused')),
            rotateEncryptedBlobs: () => Promise.reject(new Error('unused')),
            sweepRetention,
          },
        },
        '2026-09-24T08:00:00.000Z',
      ),
    ).resolves.toEqual({ records: 0, inputs: 0, preStates: 0, results: 0 });
    expect(sweepRetention).not.toHaveBeenCalled();
  });

  it('computes the retention cutoff and delegates the purge', async () => {
    const sweepRetention = vi.fn(() => Promise.resolve({ records: 1, inputs: 1, preStates: 1, results: 1 }));

    await expect(
      sweepLedgerRetention(
        {
          ledgerRetentionDays: 7,
          maintenance: {
            countEncryptedBlobs: () => Promise.reject(new Error('unused')),
            rotateEncryptedBlobs: () => Promise.reject(new Error('unused')),
            sweepRetention,
          },
        },
        '2026-09-24T08:00:00.000Z',
      ),
    ).resolves.toEqual({ records: 1, inputs: 1, preStates: 1, results: 1 });
    expect(sweepRetention).toHaveBeenCalledWith({
      purgeBeforeIso: '2026-09-17T08:00:00.000Z',
      purgedAt: '2026-09-24T08:00:00.000Z',
    });
  });
});
