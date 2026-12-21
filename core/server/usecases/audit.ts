import type { AuditListInput, AuditListOutput, AuditVerifyInput, AuditVerifyOutput } from '#core/contract/index.js';
import type { AppError, Result } from '#core/domain/index.js';

import { authorize, type UseCaseContext } from '../authorize.js';
import type { LedgerRepositories } from '../ports.js';

export interface AuditDeps {
  auditEvents: LedgerRepositories['auditEvents'];
}

export const verifyAuditChain = async (
  deps: AuditDeps,
  ctx: UseCaseContext,
  input: AuditVerifyInput = {},
): Promise<Result<AuditVerifyOutput, AppError>> => {
  const allowed = authorize(ctx, 'audit:read');
  if (!allowed.ok) return allowed;
  const verified = await deps.auditEvents.verifyChain();
  if (!verified.ok || input.atSeq === undefined) return verified;
  const row = await deps.auditEvents.findBySeq(input.atSeq);
  return { ok: true, value: { ...verified.value, hashAtSeq: row?.hash ?? null } };
};

export const listAuditEvents = async (
  deps: AuditDeps,
  ctx: UseCaseContext,
  input: AuditListInput,
): Promise<Result<AuditListOutput, AppError>> => {
  const allowed = authorize(ctx, 'audit:read');
  if (!allowed.ok) return allowed;
  const cursor = input.cursor ?? 0;
  const candidates = await deps.auditEvents.list({
    afterSeq: cursor,
    limit: input.limit + 1,
    ...(input.since === undefined ? {} : { since: input.since }),
  });
  const events = candidates.filter((event) => {
    if (event.seq <= cursor) return false;
    return input.since === undefined || Date.parse(event.at) >= Date.parse(input.since);
  });
  const page = events.slice(0, input.limit);
  const next = events.at(input.limit);
  return { ok: true, value: { events: page, nextCursor: next === undefined ? null : page.at(-1)?.seq ?? null } };
};
