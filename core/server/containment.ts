import {
  constraintViolation,
  containmentObligations,
  ok,
  staleTarget,
  waivedContainmentObligations,
  type AppError,
  type CompiledGrant,
  type ContainmentObligation,
  type JsonValue,
  type OperationMeta,
  type Result,
} from '#core/domain/index.js';

import { createProviderContext, unmeteredQuota } from './provider-context.js';
import type {
  AuditAppendInput,
  Clock,
  ContainmentChain,
  ContainmentMemo,
  ContainmentResolverPort,
  GoogleConnectionPlaintext,
  IdGenerator,
  OperationRecordPlaintext,
  ProviderCtx,
  TokenSupplierPort,
} from './ports.js';

type ContainmentPhase = 'proposal' | 'read' | 'preview' | 'execution';

interface CheckContainmentDeps {
  clock: Clock;
  containmentMemoSeconds: number;
  resolver: ContainmentResolverPort;
}

interface CheckContainmentContext {
  providerCtx: ProviderCtx;
  executionMode: 'auto' | 'approval';
  readOnly: boolean;
  preState?: JsonValue | null;
}

interface OwnerProviderContextInput {
  auditEvents: {
    append: (event: AuditAppendInput) => Promise<unknown>;
  };
  clock: Clock;
  connection: GoogleConnectionPlaintext;
  ids: IdGenerator;
  operationRecordId: OperationRecordPlaintext['id'] | null;
  tokenSupplier: TokenSupplierPort;
}

interface MemoEntry {
  storedAt: number;
  chain: ContainmentChain;
}

export const createContainmentMemo = (ttlSeconds: number): ContainmentMemo => {
  const entries = new Map<string, MemoEntry>();
  const key = (input: { connectionId: string; relation: string; id: string }) =>
    `${input.connectionId}\u0000${input.relation}\u0000${input.id}`;
  return {
    get: (input) => {
      const entry = entries.get(key(input));
      if (entry === undefined) return null;
      if (Date.parse(input.nowIso) - entry.storedAt > ttlSeconds * 1000) return null;
      return entry.chain;
    },
    set: (input) => {
      entries.set(key(input), { storedAt: Date.parse(input.nowIso), chain: input.chain });
    },
  };
};

export const ownerProviderCtx = (input: OwnerProviderContextInput): ProviderCtx =>
  createProviderContext({
    auditEvents: input.auditEvents,
    clock: input.clock,
    connection: input.connection,
    ids: input.ids,
    operationRecordId: input.operationRecordId,
    quota: unmeteredQuota,
    tokenSupplier: input.tokenSupplier,
  });

export const grantContainmentObligations = (
  grant: CompiledGrant,
  meta: Pick<OperationMeta, 'constrainable' | 'readOnly'>,
  input: Record<string, unknown>,
  executionMode: 'auto' | 'approval',
): readonly ContainmentObligation[] => {
  const descriptorMeta = { constrainable: [...meta.constrainable] };
  const sharedRuleApplies = executionMode === 'auto' && !meta.readOnly;
  return [
    ...containmentObligations(grant, descriptorMeta, input),
    ...(sharedRuleApplies ? waivedContainmentObligations(grant, descriptorMeta, input) : []),
  ];
};

const phaseFailure = (phase: ContainmentPhase, reason: string, obligation: ContainmentObligation): AppError =>
  phase === 'execution'
    ? staleTarget('Containment changed', { reason: 'containment_changed', path: obligation.path })
    : constraintViolation('Constraint violation', {
        reason,
        path: obligation.path,
        kind: obligation.roots === 'anywhere' ? 'waived' : 'within',
      });

const containsRoot = (obligation: ContainmentObligation, ids: readonly string[]): boolean => {
  if (obligation.roots === 'anywhere') return true;
  const rootIndexes = obligation.roots.map((root) => ids.indexOf(root)).filter((index) => index >= 0);
  if (rootIndexes.length === 0) return false;
  return obligation.self === 'allowed' || rootIndexes.some((index) => index > 0);
};

const checkChain = (
  obligation: ContainmentObligation,
  chain: ContainmentChain,
  phase: ContainmentPhase,
  context: CheckContainmentContext,
): Result<void, AppError> => {
  if (chain.kind === 'refused') return { ok: false, error: phaseFailure(phase, 'containment_refused', obligation) };
  if (!containsRoot(obligation, chain.ids)) return { ok: false, error: phaseFailure(phase, 'outside_containment', obligation) };
  if (
    context.executionMode === 'auto' &&
    !context.readOnly &&
    chain.sharedHop !== null &&
    !obligation.allowShared
  ) {
    return { ok: false, error: phaseFailure(phase, 'shared_destination', obligation) };
  }
  return ok(undefined);
};

const unresolved = (phase: ContainmentPhase, error: AppError, obligation: ContainmentObligation): AppError =>
  error.code === 'not_found' ? phaseFailure(phase, 'containment_unresolved', obligation) : error;

const obligationChain = async (
  deps: CheckContainmentDeps,
  context: CheckContainmentContext,
  memo: ContainmentMemo,
  obligation: ContainmentObligation,
): Promise<Result<ContainmentChain, AppError>> => {
  const nowIso = deps.clock.nowIso();
  if (context.preState !== undefined && context.preState !== null && deps.resolver.seedFromPre !== undefined) {
    const seeded = deps.resolver.seedFromPre(obligation.relation, context.preState, obligation);
    if (seeded !== null) {
      return deps.resolver.chain(context.providerCtx, obligation.relation, obligation.value, memo, nowIso, seeded);
    }
  }
  return deps.resolver.chain(context.providerCtx, obligation.relation, obligation.value, memo, nowIso);
};

export const checkContainment = async (
  deps: CheckContainmentDeps,
  context: CheckContainmentContext,
  obligations: readonly ContainmentObligation[],
  phase: ContainmentPhase,
  memo = createContainmentMemo(deps.containmentMemoSeconds),
): Promise<Result<readonly { obligation: ContainmentObligation; chain: ContainmentChain }[], AppError>> => {
  const chains: { obligation: ContainmentObligation; chain: ContainmentChain }[] = [];
  for (const obligation of obligations) {
    const resolved = await obligationChain(deps, context, memo, obligation);
    if (!resolved.ok) return { ok: false, error: unresolved(phase, resolved.error, obligation) };
    const checked = checkChain(obligation, resolved.value, phase, context);
    if (!checked.ok) return checked;
    chains.push({ obligation, chain: resolved.value });
  }
  return ok(chains);
};
