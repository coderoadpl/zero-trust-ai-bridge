import type { LedgerRepositories } from '../ports.js';

interface RetentionDeps {
  ledgerRetentionDays: number;
  maintenance: LedgerRepositories['maintenance'];
}

const daysToMilliseconds = (days: number): number => days * 24 * 60 * 60 * 1000;

export const sweepLedgerRetention = async (deps: RetentionDeps, nowIso: string) => {
  if (deps.ledgerRetentionDays === 0) {
    return { records: 0, inputs: 0, preStates: 0, results: 0 };
  }
  const purgeBeforeIso = new Date(Date.parse(nowIso) - daysToMilliseconds(deps.ledgerRetentionDays)).toISOString();
  return deps.maintenance.sweepRetention({ purgeBeforeIso, purgedAt: nowIso });
};
