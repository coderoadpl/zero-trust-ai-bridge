import { z } from 'zod';

import { err, ok, type Result } from './result.js';
import { validation, type AppError } from './errors.js';
import { homeAssistantMessageTypesSchema, supportsHomeAssistantMessageTypes } from './home-assistant.js';

export const CONSTRAINT_PATTERN_MAX_LENGTH = 256;
const CONSTRAINT_PATTERN_INPUT_MAX_LENGTH = 512;

const jsonScalarSchema = z.union([z.string(), z.number(), z.boolean(), z.null()]);
export const CONTAINMENT_WAIVER_KEY = 'containmentWaived';
const WAIVER_ALLOW_SHARED_KEY = 'allowShared';

const constraintBaseSchema = z
  .object({
    required: z.boolean().optional(),
  })
  .strict();

const exactConstraintSchema = constraintBaseSchema.extend({
  kind: z.literal('exact'),
  value: jsonScalarSchema,
});

const oneOfConstraintSchema = constraintBaseSchema.extend({
  kind: z.literal('one_of'),
  values: jsonScalarSchema.array(),
});

const patternConstraintSchema = constraintBaseSchema.extend({
  kind: z.literal('pattern'),
  regex: z.string().min(1).max(CONSTRAINT_PATTERN_MAX_LENGTH),
  flags: z.string().optional(),
});

const rangeConstraintSchema = constraintBaseSchema.extend({
  kind: z.literal('range'),
  min: z.number().optional(),
  max: z.number().optional(),
});

const withinConstraintSchema = constraintBaseSchema.extend({
  kind: z.literal('within'),
  roots: z.string().min(1).max(256).array().min(1).max(20),
  allowShared: z.boolean().default(false),
});

export const ArgPathSchema = z
  .string()
  .min(1)
  .refine((path) => !path.includes('.') && !path.includes('[') && !path.includes(']'));

export const ConstraintSchema = z.discriminatedUnion('kind', [
  exactConstraintSchema,
  oneOfConstraintSchema,
  patternConstraintSchema,
  rangeConstraintSchema,
  withinConstraintSchema,
]);

export const ConstraintGrantSchema = z
  .object({
    operationId: z.string().min(1),
    constraints: z.record(ArgPathSchema, ConstraintSchema),
    [CONTAINMENT_WAIVER_KEY]: z.boolean().optional(),
    [WAIVER_ALLOW_SHARED_KEY]: z.boolean().optional(),
    messageTypes: homeAssistantMessageTypesSchema.optional(),
  })
  .strict()
  .refine((grant) => grant.messageTypes === undefined || supportsHomeAssistantMessageTypes(grant.operationId), { path: ['messageTypes'], message: 'Operation does not support a message allowlist' });

const containmentMetaSchema = z
  .object({
    relation: z.string().min(1),
    self: z.enum(['allowed', 'denied']),
    required: z.boolean(),
  })
  .strict();

const constraintPathMetaSchema = z
  .object({
    path: ArgPathSchema,
    absenceWidens: z.boolean().optional(),
    absenceWidening: z.string().min(1).optional(),
    advisory: z.string().min(1).optional(),
    containment: containmentMetaSchema.optional(),
    mustConstrain: z.boolean().optional(),
    namedValues: z.string().min(1).array().min(1).optional(),
  })
  .strict();

const ConstraintDescriptorMetaSchema = z
  .object({
    constrainable: constraintPathMetaSchema.array(),
  })
  .strict();

export type ArgPath = z.infer<typeof ArgPathSchema>;

export type ConstraintGrant = z.infer<typeof ConstraintGrantSchema>;

export type ConstraintDescriptorMeta = z.infer<typeof ConstraintDescriptorMetaSchema>;

type ConstraintKind = Constraint['kind'];

export type Constraint = z.infer<typeof ConstraintSchema>;

type JsonScalar = z.infer<typeof jsonScalarSchema>;

export type ConstraintViolationReason =
  | 'unconstrained_present'
  | 'required_absent'
  | 'type_mismatch'
  | 'exact_mismatch'
  | 'one_of_mismatch'
  | 'pattern_mismatch'
  | 'range_under_min'
  | 'range_over_max'
  | 'pattern_input_too_long'
  | 'unknown_constrained_path'
  | 'containment_pending';

type ConstraintWarningReason = 'absence_widens_without_required' | 'unconstrained_grant' | 'advisory_constraint';

export interface ConstraintViolation {
  path: ArgPath;
  kind: ConstraintKind | 'unconstrained';
  reason: ConstraintViolationReason;
  value?: unknown;
}

interface ConstraintWarning {
  path: ArgPath;
  reason: ConstraintWarningReason;
  message: string;
}

type CompiledConstraint =
  | Extract<Constraint, { kind: 'exact' }>
  | Extract<Constraint, { kind: 'one_of' }>
  | Extract<Constraint, { kind: 'range' }>
  | Extract<Constraint, { kind: 'within' }>
  | (Extract<Constraint, { kind: 'pattern' }> & { compiled: ConstraintPattern });
type ScalarCompiledConstraint = Exclude<CompiledConstraint, Extract<Constraint, { kind: 'within' }>>;

interface ConstraintPattern {
  test: (input: string) => boolean;
}

export interface ConstraintPatternEngine {
  compile: (input: { regex: string; flags: string | undefined }) => Result<ConstraintPattern, AppError>;
}

export interface CompiledGrant {
  operationId: string;
  constraints: Record<ArgPath, CompiledConstraint>;
  [CONTAINMENT_WAIVER_KEY]?: boolean;
  [WAIVER_ALLOW_SHARED_KEY]?: boolean;
}

export interface CompiledGrantResult {
  grant: CompiledGrant;
  warnings: ConstraintWarning[];
}

export interface ContainmentObligation {
  path: ArgPath;
  relation: string;
  value: string;
  roots: readonly string[] | 'anywhere';
  self: 'allowed' | 'denied';
  allowShared: boolean;
}

export const grantWaiverFields = (grant: {
  [CONTAINMENT_WAIVER_KEY]?: boolean | undefined;
  [WAIVER_ALLOW_SHARED_KEY]?: boolean | undefined;
}): { [CONTAINMENT_WAIVER_KEY]?: true; [WAIVER_ALLOW_SHARED_KEY]?: true } => ({
  ...(grant[CONTAINMENT_WAIVER_KEY] === true ? { [CONTAINMENT_WAIVER_KEY]: true } : {}),
  ...(grant[WAIVER_ALLOW_SHARED_KEY] === true ? { [WAIVER_ALLOW_SHARED_KEY]: true } : {}),
});

const isSafePatternFlags = (flags: string | undefined): boolean => {
  if (flags === undefined) return true;
  const seen = new Set<string>();
  for (const flag of flags) {
    if (flag !== 'i') return false;
    if (seen.has(flag)) return false;
    seen.add(flag);
  }
  return true;
};

const startsWithAnchor = (regex: string): boolean => regex.startsWith('^');
const endsWithAnchor = (regex: string): boolean => {
  if (!regex.endsWith('$')) return false;
  let backslashes = 0;
  for (let index = regex.length - 2; index >= 0 && regex[index] === '\\'; index -= 1) backslashes += 1;
  return backslashes % 2 === 0;
};

const compilePatternConstraint = (
  constraint: Extract<Constraint, { kind: 'pattern' }>,
  patternEngine: ConstraintPatternEngine,
): Result<CompiledConstraint, AppError> => {
  if (!isSafePatternFlags(constraint.flags)) {
    return err(validation('Constraint pattern flags may only contain i', { kind: 'pattern' }));
  }
  if (startsWithAnchor(constraint.regex) || endsWithAnchor(constraint.regex)) {
    return err(
      validation('Pattern is applied whole-string; remove the leading ^ / trailing $ anchor', { kind: 'pattern' }),
    );
  }
  const compiled = patternEngine.compile({ regex: `^(?:${constraint.regex})$`, flags: constraint.flags });
  return compiled.ok ? ok({ ...constraint, compiled: compiled.value }) : compiled;
};

const compileConstraint = (constraint: Constraint, patternEngine: ConstraintPatternEngine): Result<CompiledConstraint, AppError> =>
  constraint.kind === 'pattern' ? compilePatternConstraint(constraint, patternEngine) : ok(constraint);

const absenceWarning = (path: ArgPath, absenceWidening: string | undefined): ConstraintWarning => ({
  path,
  reason: 'absence_widens_without_required',
  message:
    absenceWidening === undefined
      ? `${path} constrained but not required; an input omitting ${path} widens scope`
      : `${path} constrained but not required; ${absenceWidening}`,
});

const unconstrainedWarning = (path: ArgPath): ConstraintWarning => ({
  path,
  reason: 'unconstrained_grant',
  message: `${path} is constrainable but the grant leaves it unconstrained; the credential may set any value`,
});

const advisoryWarning = (path: ArgPath, advisory: string): ConstraintWarning => ({
  path,
  reason: 'advisory_constraint',
  message: `${path} is advisory only; ${advisory}`,
});

const validateUniqueConstrainablePaths = (meta: ConstraintDescriptorMeta): Result<void, AppError> => {
  const seen = new Set<ArgPath>();
  for (const item of meta.constrainable) {
    if (seen.has(item.path)) {
      return err(validation('Operation descriptor repeats a constrainable path', { path: item.path }));
    }
    seen.add(item.path);
  }
  return ok(undefined);
};

const matchNamedValues = (constraint: Constraint, allowed: readonly string[]): boolean => {
  const values = constraint.kind === "exact" ? [constraint.value] : constraint.kind === "one_of" ? constraint.values : [];
  return values.length > 0 && values.every((value) => typeof value === "string" && allowed.includes(value));
};

export const compileGrantConstraints = (
  rawGrant: ConstraintGrant,
  rawMeta: ConstraintDescriptorMeta,
  patternEngine: ConstraintPatternEngine,
): Result<CompiledGrantResult, AppError> => {
  const grant = ConstraintGrantSchema.safeParse(rawGrant);
  if (!grant.success) return err(validation('Invalid grant constraints', grant.error.issues));
  const meta = ConstraintDescriptorMetaSchema.safeParse(rawMeta);
  if (!meta.success) return err(validation('Invalid constraint descriptor metadata', meta.error.issues));
  const uniquePaths = validateUniqueConstrainablePaths(meta.data);
  if (!uniquePaths.ok) return uniquePaths;
  if (grant.data[WAIVER_ALLOW_SHARED_KEY] === true && grant.data[CONTAINMENT_WAIVER_KEY] !== true) {
    return err(
      validation('A grant-level allowShared requires the containment waiver; set allowShared on the within constraint instead', {
        reason: 'allow_shared_without_waiver',
      }),
    );
  }

  const metaByPath = new Map(meta.data.constrainable.map((item) => [item.path, item]));
  const compiledConstraints: Record<ArgPath, CompiledConstraint> = {};
  const warnings: ConstraintWarning[] = [];

  if (Object.keys(grant.data.constraints).length === 0) {
    warnings.push(...meta.data.constrainable.map((item) => unconstrainedWarning(item.path)));
  }

  for (const [path, constraint] of Object.entries(grant.data.constraints)) {
    const pathMeta = metaByPath.get(path);
    if (pathMeta === undefined) {
      return err(validation('Constraint path is not declared constrainable by the operation descriptor', { path }));
    }
    if (constraint.kind === 'within' && pathMeta.containment === undefined) {
      return err(validation('Constraint path does not support containment', { path }));
    }
    if (pathMeta.namedValues !== undefined && !matchNamedValues(constraint, pathMeta.namedValues)) {
      return err(validation("Constraint must name admitted values explicitly", { path, reason: "named_values_required" }));
    }
    const compiled = compileConstraint(constraint, patternEngine);
    if (!compiled.ok) return compiled;
    compiledConstraints[path] = compiled.value;
    if (pathMeta.absenceWidens === true && constraint.required !== true) {
      warnings.push(absenceWarning(path, pathMeta.absenceWidening));
    }
    if (pathMeta.advisory !== undefined) {
      warnings.push(advisoryWarning(path, pathMeta.advisory));
    }
  }
  for (const item of meta.data.constrainable) {
    if (item.mustConstrain === true && compiledConstraints[item.path]?.required !== true) {
      return err(validation('Constraint path must carry a required constraint', { path: item.path, reason: 'secret_scope_required' }));
    }
  }
  if (grant.data[CONTAINMENT_WAIVER_KEY] !== true) {
    for (const item of meta.data.constrainable) {
      if (item.containment?.required !== true) continue;
      const constraint = compiledConstraints[item.path];
      if (constraint?.kind !== 'within' || (item.absenceWidens === true && constraint.required !== true)) {
        return err(validation('Containment constraint is required', { path: item.path, reason: 'containment_required' }));
      }
    }
  }

  return ok({
    grant: {
      operationId: grant.data.operationId,
      constraints: compiledConstraints,
      ...grantWaiverFields(grant.data),
    },
    warnings,
  });
};

const isScalar = (value: unknown): value is JsonScalar => jsonScalarSchema.safeParse(value).success;

const valuesFor = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : [value]);

const violation = (
  path: ArgPath,
  kind: ConstraintViolation['kind'],
  reason: ConstraintViolationReason,
  value?: unknown,
): Result<void, ConstraintViolation> =>
  err(value === undefined ? { path, kind, reason } : { path, kind, reason, value });

const evaluateExact = (
  path: ArgPath,
  constraint: Extract<Constraint, { kind: 'exact' }>,
  value: unknown,
): Result<void, ConstraintViolation> => {
  if (!isScalar(value)) return violation(path, constraint.kind, 'type_mismatch', value);
  return Object.is(value, constraint.value) ? ok(undefined) : violation(path, constraint.kind, 'exact_mismatch', value);
};

const evaluateOneOf = (
  path: ArgPath,
  constraint: Extract<Constraint, { kind: 'one_of' }>,
  value: unknown,
): Result<void, ConstraintViolation> => {
  if (!isScalar(value)) return violation(path, constraint.kind, 'type_mismatch', value);
  return constraint.values.some((allowed) => Object.is(allowed, value))
    ? ok(undefined)
    : violation(path, constraint.kind, 'one_of_mismatch', value);
};

const evaluatePattern = (
  path: ArgPath,
  constraint: Extract<CompiledConstraint, { kind: 'pattern' }>,
  value: unknown,
): Result<void, ConstraintViolation> => {
  if (typeof value !== 'string') return violation(path, constraint.kind, 'type_mismatch', value);
  if (value.length > CONSTRAINT_PATTERN_INPUT_MAX_LENGTH) {
    return violation(path, constraint.kind, 'pattern_input_too_long', value);
  }
  return constraint.compiled.test(value) ? ok(undefined) : violation(path, constraint.kind, 'pattern_mismatch', value);
};

const evaluateRange = (
  path: ArgPath,
  constraint: Extract<Constraint, { kind: 'range' }>,
  value: unknown,
): Result<void, ConstraintViolation> => {
  if (typeof value !== 'number') return violation(path, constraint.kind, 'type_mismatch', value);
  if (constraint.min !== undefined && value < constraint.min) {
    return violation(path, constraint.kind, 'range_under_min', value);
  }
  if (constraint.max !== undefined && value > constraint.max) {
    return violation(path, constraint.kind, 'range_over_max', value);
  }
  return ok(undefined);
};

const evaluateValue = (
  path: ArgPath,
  constraint: ScalarCompiledConstraint,
  value: unknown,
): Result<void, ConstraintViolation> => {
  if (constraint.kind === 'exact') return evaluateExact(path, constraint, value);
  if (constraint.kind === 'one_of') return evaluateOneOf(path, constraint, value);
  if (constraint.kind === 'pattern') return evaluatePattern(path, constraint, value);
  return evaluateRange(path, constraint, value);
};

const evaluatePresentValue = (
  path: ArgPath,
  constraint: ScalarCompiledConstraint,
  value: unknown,
): Result<void, ConstraintViolation> => {
  for (const item of valuesFor(value)) {
    const itemResult = evaluateValue(path, constraint, item);
    if (!itemResult.ok) return itemResult;
  }
  return ok(undefined);
};

export const evaluate = (
  grant: CompiledGrant,
  meta: ConstraintDescriptorMeta,
  input: Record<string, unknown>,
): Result<void, ConstraintViolation> => {
  if (Object.keys(grant.constraints).length === 0) return ok(undefined);

  const constrainablePaths = new Set(meta.constrainable.map((item) => item.path));
  for (const path of Object.keys(grant.constraints)) {
    if (!constrainablePaths.has(path)) {
      return violation(path, 'unconstrained', 'unknown_constrained_path');
    }
  }

  for (const item of meta.constrainable) {
    const present = Object.hasOwn(input, item.path);
    const constraint = grant.constraints[item.path];
    if (present && constraint === undefined) {
      return violation(item.path, 'unconstrained', 'unconstrained_present', input[item.path]);
    }
    if (!present && constraint?.required === true) {
      return violation(item.path, constraint.kind, 'required_absent');
    }
    if (present && constraint !== undefined) {
      const result = constraint.kind === 'within' ? evaluateWithinPresence(item.path, constraint, input[item.path]) : evaluatePresentValue(item.path, constraint, input[item.path]);
      if (!result.ok) return result;
    }
  }

  return ok(undefined);
};

const evaluateWithinPresence = (
  path: ArgPath,
  constraint: Extract<Constraint, { kind: 'within' }>,
  value: unknown,
): Result<void, ConstraintViolation> => {
  for (const item of valuesFor(value)) {
    if (typeof item !== 'string') return violation(path, constraint.kind, 'type_mismatch', item);
  }
  return ok(undefined);
};

export const containmentObligations = (
  grant: CompiledGrant,
  meta: ConstraintDescriptorMeta,
  input: Record<string, unknown>,
): readonly ContainmentObligation[] => {
  const obligations: ContainmentObligation[] = [];
  const metaByPath = new Map(meta.constrainable.map((item) => [item.path, item]));
  for (const [path, constraint] of Object.entries(grant.constraints)) {
    if (constraint.kind !== 'within') continue;
    const pathMeta = metaByPath.get(path);
    if (pathMeta?.containment === undefined || !Object.hasOwn(input, path)) continue;
    for (const value of valuesFor(input[path])) {
      if (typeof value === 'string') {
        obligations.push({
          path,
          relation: pathMeta.containment.relation,
          value,
          roots: constraint.roots,
          self: pathMeta.containment.self,
          allowShared: constraint.allowShared,
        });
      }
    }
  }
  return obligations;
};

export const waivedContainmentObligations = (
  grant: CompiledGrant,
  meta: ConstraintDescriptorMeta,
  input: Record<string, unknown>,
): readonly ContainmentObligation[] => {
  if (grant[CONTAINMENT_WAIVER_KEY] !== true) return [];
  const obligations: ContainmentObligation[] = [];
  for (const item of meta.constrainable) {
    if (item.containment === undefined || grant.constraints[item.path]?.kind === 'within') continue;
    if (!Object.hasOwn(input, item.path)) continue;
    for (const value of valuesFor(input[item.path])) {
      if (typeof value === 'string') {
        obligations.push({
          path: item.path,
          relation: item.containment.relation,
          value,
          roots: 'anywhere',
          self: item.containment.self,
          allowShared: grant[WAIVER_ALLOW_SHARED_KEY] === true,
        });
      }
    }
  }
  return obligations;
};
