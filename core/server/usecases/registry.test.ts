import { describe, expect, it } from 'vitest';

import type { Actor } from '#core/domain/index.js';

import type { UseCaseContext } from '../authorize.js';
import { operationsCatalog } from './registry.js';

const actorReportingKind = (kind: string): Actor =>
  new Proxy<Actor>({ kind: 'owner', authId: null }, { get: (target, property): unknown => (property === 'kind' ? kind : Reflect.get(target, property)) });

describe('operationsCatalog', () => {
  it('returns operation descriptors from the registry port', () => {
    expect(
      operationsCatalog(
        { registry: { get: () => null, list: () => [], listMeta: () => [], listOperations: () => [] } },
        { actor: { kind: 'owner', authId: null } },
      ),
    ).toEqual({
      ok: true,
      value: [],
    });
  });

  it('returns authorization failures from the registry capability gate', () => {
    const invalidContext: UseCaseContext = { actor: actorReportingKind('invalid') };

    expect(operationsCatalog({ registry: { get: () => null, list: () => [], listMeta: () => [], listOperations: () => [] } }, invalidContext)).toMatchObject({
      ok: false,
      error: { code: 'forbidden' },
    });
  });
});
