import { err, ok, validation, type AppError, type Result } from '#core/domain/index.js';

export type ScopeCoverage = Readonly<Record<string, readonly string[]>>;

export const DENIED_SCOPES: ReadonlySet<string> = new Set(['https://mail.google.com/']);

const covers = (candidate: string, scope: string, coverage: ScopeCoverage): boolean =>
  candidate === scope || (coverage[candidate] ?? []).includes(scope);

export const scopesSatisfied = (
  granted: readonly string[],
  required: readonly string[],
  coverage: ScopeCoverage,
): boolean => required.every((scope) => granted.some((held) => covers(held, scope, coverage)));

const sortedUnique = (values: readonly string[]): readonly string[] =>
  [...new Set(values)].sort((left, right) => left.localeCompare(right));

export const minimalCoveringScopes = (
  required: readonly string[],
  coverage: ScopeCoverage,
): Result<readonly string[], AppError> => {
  const candidates = sortedUnique(required);
  const denied = candidates.filter((scope) => DENIED_SCOPES.has(scope));
  if (denied.length > 0) {
    return err(validation('Scope is on the permanent denylist', { scopes: denied }));
  }
  const chosen: string[] = [];
  for (const candidate of candidates) {
    if (chosen.some((kept) => covers(kept, candidate, coverage))) continue;
    const surviving = chosen.filter((kept) => !covers(candidate, kept, coverage));
    chosen.length = 0;
    chosen.push(...surviving, candidate);
  }
  return ok(sortedUnique(chosen));
};
