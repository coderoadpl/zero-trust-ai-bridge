import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { ok, type ConnectionOperationMeta, type OperationMetaWithoutCustody, type SecretsOperationMeta } from '#core/domain/index.js';

import type { OperationDescriptor, OperationHandlers, SecretsProviderCtx } from './ports.js';
import { secretsCustodyHandlers } from './provider-context.js';
import {
  createOperationRegistry,
  validateRegistry,
  type OperationDescriptorCandidate,
} from './registry.js';

const providers = new Set(['fixture']);

const baseHandlers: OperationHandlers = {
  resourceSelector: () => [],
  execute: () => Promise.resolve(ok({})),
  preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
};

const reversibleHandlers: OperationHandlers = {
  ...baseHandlers,
  captureState: () => Promise.resolve(ok({ before: true })),
  undo: () => Promise.resolve(ok({ undone: true })),
};

const readMeta = {
  id: 'fixture.read',
  provider: 'fixture',
  version: '1',
  title: 'Read fixture',
  scopes: ['fixture.read'],
  input: z.strictObject({ id: z.string().min(1) }),
  constrainable: [{ path: 'id', advisory: 'scope this with a provider-owned label' }],
  idempotent: true,
  readOnly: true,
  riskClass: 'low',
  custody: 'google',
} satisfies ConnectionOperationMeta;

const reversibleMeta = {
  id: 'fixture.write.reversible',
  provider: 'fixture',
  version: '1',
  title: 'Reversible fixture',
  scopes: ['fixture.write'],
  input: z.strictObject({ id: z.string().min(1), label: z.string().min(1).optional() }),
  constrainable: [{ path: 'id' }, { path: 'label' }],
  idempotent: true,
  readOnly: false,
  reversible: true,
  undoReversible: true,
  riskClass: 'medium',
  custody: 'google',
} satisfies ConnectionOperationMeta;

const uncustodiedIrreversibleMeta = {
  id: 'fixture.write.irreversible',
  provider: 'fixture',
  version: '1',
  title: 'Irreversible fixture',
  scopes: ['fixture.send'],
  input: z.strictObject({ id: z.string().min(1) }),
  constrainable: [{ path: 'id' }],
  idempotent: false,
  readOnly: false,
  reversible: false,
  riskClass: 'irreversible',
} satisfies OperationMetaWithoutCustody;

const irreversibleMeta = { ...uncustodiedIrreversibleMeta, custody: 'google' } satisfies ConnectionOperationMeta;

const readDescriptor = { meta: readMeta, handlers: baseHandlers } satisfies OperationDescriptor;
const reversibleDescriptor = { meta: reversibleMeta, handlers: reversibleHandlers } satisfies OperationDescriptor;
const irreversibleDescriptor = { meta: irreversibleMeta, handlers: baseHandlers } satisfies OperationDescriptor;

const expectInvalid = (descriptor: OperationDescriptorCandidate, message: string): void => {
  expect(() => {
    validateRegistry([descriptor], providers);
  }).toThrow(message);
};

const forbiddenOperationIds = [
  'drive.files.delete',
  'drive.files.emptyTrash',
  'drive.revisions.delete',
  'drive.permissions.create',
  'drive.accessproposals.resolve',
  'drive.drives.create',
  'drive.teamdrives.create',
  'drive.files.update',
  'drive.revisions.update',
  'drive.files.watch',
  'drive.changes.watch',
  'drive.channels.stop',
  'drive.comments.create',
  'drive.replies.create',
  'gmail.messages.delete',
  'gmail.threads.delete',
  'gmail.drafts.delete',
  'gmail.labels.delete',
] as const;

describe('validateRegistry', () => {
  it('accepts read-only, reversible and irreversible descriptors', () => {
    expect(() => {
      validateRegistry([readDescriptor, reversibleDescriptor, irreversibleDescriptor], providers);
    }).not.toThrow();
  });

  it('refuses duplicate operation ids at boot', () => {
    expect(() => {
      validateRegistry([readDescriptor, readDescriptor], providers);
    }).toThrow('duplicate operation id');
  });

  it('refuses a read-only descriptor with state handlers', () => {
    expectInvalid(
      {
        meta: readMeta,
        handlers: { ...baseHandlers, captureState: () => Promise.resolve(ok({})) },
      },
      'read-only',
    );
  });

  it('refuses a read-only descriptor with a high risk class', () => {
    expectInvalid(
      {
        meta: { ...readMeta, riskClass: 'high' },
        handlers: baseHandlers,
      },
      'read-only with invalid risk class high',
    );
  });

  it('refuses a reversible descriptor without both state handlers', () => {
    expectInvalid(
      {
        meta: reversibleMeta,
        handlers: baseHandlers,
      },
      'reversible without capture and undo handlers',
    );
  });

  it('refuses an irreversible descriptor with the wrong risk class', () => {
    expectInvalid(
      {
        meta: { ...irreversibleMeta, riskClass: 'medium' },
        handlers: baseHandlers,
      },
      'irreversible without riskClass irreversible',
    );
  });

  it('accepts an irreversible descriptor with capture state as a staleness anchor', () => {
    expect(() => {
      validateRegistry([
        {
          meta: irreversibleMeta,
          handlers: { ...baseHandlers, captureState: () => Promise.resolve(ok({ anchor: true })) },
        },
      ], providers);
    }).not.toThrow();
  });

  it('refuses an irreversible descriptor with undo', () => {
    expectInvalid(
      {
        meta: irreversibleMeta,
        handlers: reversibleHandlers,
      },
      'irreversible and carries undo handler',
    );
  });

  it('refuses a write descriptor without a reversible flag', () => {
    expectInvalid(
      {
        meta: {
          id: reversibleMeta.id,
          provider: reversibleMeta.provider,
          version: reversibleMeta.version,
          title: reversibleMeta.title,
          scopes: reversibleMeta.scopes,
          input: reversibleMeta.input,
          constrainable: reversibleMeta.constrainable,
          idempotent: reversibleMeta.idempotent,
          readOnly: false,
          riskClass: reversibleMeta.riskClass,
          custody: 'google',
        },
        handlers: baseHandlers,
      },
      'write operation without a reversible flag',
    );
  });

  it('refuses a descriptor that requests the full-mailbox scope', () => {
    expectInvalid(
      { meta: { ...reversibleMeta, scopes: ['https://mail.google.com/'] }, handlers: reversibleHandlers },
      'requests a forbidden scope',
    );
  });

  it.each(forbiddenOperationIds)('refuses the permanently forbidden operation id %s', (id) => {
    expectInvalid({ meta: { ...reversibleMeta, id }, handlers: reversibleHandlers }, 'forbidden operation id');
  });

  it.each(['preview', 'resourceSelector', 'execute'] as const)('refuses a descriptor without a %s handler', (name) => {
    const handlers = Object.fromEntries(Object.entries(reversibleHandlers).filter(([key]) => key !== name));

    expectInvalid({ meta: reversibleMeta, handlers }, 'missing required handlers');
  });

  it('refuses a reversible descriptor carrying the irreversible risk class', () => {
    expectInvalid(
      { meta: { ...reversibleMeta, riskClass: 'irreversible' }, handlers: reversibleHandlers },
      'reversible with irreversible risk class',
    );
  });

  it('refuses an unknown provider', () => {
    expectInvalid(
      {
        meta: { ...readMeta, provider: 'unknown' },
        handlers: baseHandlers,
      },
      'unknown provider unknown',
    );
  });

  it('refuses a provider absent from core operation metadata', () => {
    expect(() => {
      validateRegistry([{ meta: { ...readMeta, provider: 'drive' }, handlers: baseHandlers }], new Set(['gmail']));
    }).toThrow('unknown provider drive');
  });

  it('refuses a constrainable path absent from the input schema', () => {
    expectInvalid(
      {
        meta: { ...readMeta, constrainable: [{ path: 'missing' }] },
        handlers: baseHandlers,
      },
      'absent from fixture.read input schema',
    );
  });

  it('refuses a nested constrainable path', () => {
    expectInvalid(
      {
        meta: { ...readMeta, constrainable: [{ path: 'message.id' }] },
        handlers: baseHandlers,
      },
      'nested constrainable path message.id',
    );
  });

  it('refuses duplicate constrainable paths', () => {
    expectInvalid(
      {
        meta: { ...readMeta, constrainable: [{ path: 'id' }, { path: 'id' }] },
        handlers: baseHandlers,
      },
      'repeats constrainable path id',
    );
  });
});

const secretsHandlers: OperationHandlers<SecretsProviderCtx> = {
  resourceSelector: () => [],
  execute: () => Promise.resolve(ok({})),
  preview: () => Promise.resolve(ok({ block: { kind: 'count', label: 'Fixture', value: 1 }, untrusted: [] })),
};

const autoAllowedHandlers: OperationHandlers<SecretsProviderCtx> = {
  ...secretsHandlers,
  captureState: () => Promise.resolve(ok({ anchor: true })),
  autoAllowed: () => Promise.resolve(ok(true)),
};

const callMeta = {
  ...irreversibleMeta,
  id: 'outbound.call',
  provider: 'outbound',
  scopes: [],
  custody: 'secrets',
} satisfies SecretsOperationMeta;

const secretProviders = new Set(['fixture', 'outbound']);

type CustodyCase = [label: string, descriptor: OperationDescriptorCandidate, message: string | null];

const custodyCases: readonly CustodyCase[] = [
  ['a secrets-custody descriptor with guarded handlers', { meta: callMeta, handlers: secretsCustodyHandlers(secretsHandlers) }, null],
  [
    'the auto policy flag on an irreversible secrets descriptor with autoAllowed',
    { meta: { ...callMeta, resourceAutoPolicy: true }, handlers: secretsCustodyHandlers(autoAllowedHandlers) },
    null,
  ],
  ['a descriptor without custody', { meta: uncustodiedIrreversibleMeta, handlers: baseHandlers }, 'has no known custody'],
  ['an unknown custody', { meta: { ...irreversibleMeta, custody: 'vault' }, handlers: baseHandlers }, 'has no known custody'],
  ['secrets custody with unguarded handlers', { meta: callMeta, handlers: secretsHandlers }, 'handlers do not match its secrets custody'],
  [
    'connection custody with guarded secrets handlers',
    { meta: { ...callMeta, custody: 'google' }, handlers: secretsCustodyHandlers(secretsHandlers) },
    'handlers do not match its google custody',
  ],
  [
    'secrets custody requesting scopes',
    { meta: { ...callMeta, scopes: ['fixture.send'] }, handlers: secretsCustodyHandlers(secretsHandlers) },
    'has secrets custody and requests scopes',
  ],
  [
    'secrets custody declaring containment',
    {
      meta: { ...callMeta, constrainable: [{ path: 'id', containment: { relation: 'fixture.parents', self: 'allowed', required: true } }] },
      handlers: secretsCustodyHandlers(secretsHandlers),
    },
    'has secrets custody and declares containment',
  ],
  [
    'the auto policy flag on a connection-custody descriptor',
    { meta: { ...irreversibleMeta, resourceAutoPolicy: true }, handlers: { ...baseHandlers, autoAllowed: () => Promise.resolve(ok(true)) } },
    'declares resourceAutoPolicy without secrets custody',
  ],
  [
    'the auto policy flag on a reversible descriptor',
    {
      meta: { ...reversibleMeta, custody: 'secrets', scopes: [], provider: 'outbound', resourceAutoPolicy: true },
      handlers: secretsCustodyHandlers({ ...autoAllowedHandlers, undo: () => Promise.resolve(ok({})) }),
    },
    'declares resourceAutoPolicy without being irreversible',
  ],
  [
    'the auto policy flag on a read-only descriptor',
    {
      meta: { ...readMeta, custody: 'secrets', scopes: [], provider: 'outbound', resourceAutoPolicy: true },
      handlers: secretsCustodyHandlers({ ...secretsHandlers, autoAllowed: () => Promise.resolve(ok(true)) }),
    },
    'declares resourceAutoPolicy without being irreversible',
  ],
  [
    'the auto policy flag without an autoAllowed handler',
    { meta: { ...callMeta, resourceAutoPolicy: true }, handlers: secretsCustodyHandlers(secretsHandlers) },
    'declares resourceAutoPolicy without an autoAllowed handler',
  ],
  [
    'the auto policy flag set to false',
    { meta: { ...callMeta, resourceAutoPolicy: false }, handlers: secretsCustodyHandlers(autoAllowedHandlers) },
    'sets resourceAutoPolicy to a value other than true',
  ],
  [
    'an autoAllowed handler without the auto policy flag',
    { meta: callMeta, handlers: secretsCustodyHandlers(autoAllowedHandlers) },
    'carries autoAllowed without resourceAutoPolicy',
  ],
];

describe('validateRegistry custody and the X2 flag', () => {
  it.each(custodyCases)('%s', (_label, descriptor, message) => {
    const validate = () => {
      validateRegistry([descriptor], secretProviders);
    };
    if (message === null) {
      expect(validate).not.toThrow();
    } else {
      expect(validate).toThrow(message);
    }
  });

  it('refuses a provider whose descriptors declare different custody', () => {
    expect(() => {
      validateRegistry(
        [
          { meta: callMeta, handlers: secretsCustodyHandlers(secretsHandlers) },
          { meta: { ...irreversibleMeta, id: 'outbound.other', provider: 'outbound' }, handlers: baseHandlers },
        ],
        secretProviders,
      );
    }).toThrow('provider outbound mixes custody');
  });
});

describe('createOperationRegistry', () => {
  it('exposes descriptors by id and renders metadata-only catalog items', () => {
    validateRegistry([readDescriptor, reversibleDescriptor], providers);
    const registry = createOperationRegistry([readDescriptor, reversibleDescriptor]);

    expect(registry.get('fixture.read')).toBe(readDescriptor);
    expect(registry.get('missing')).toBeNull();
    expect(registry.list()).toEqual([readDescriptor, reversibleDescriptor]);
    expect(registry.listMeta()).toEqual([readMeta, reversibleMeta]);
    expect(registry.listOperations()).toEqual([
      {
        id: 'fixture.read',
        provider: 'fixture',
        version: '1',
        title: 'Read fixture',
        scopes: ['fixture.read'],
        kind: 'read',
        readOnly: true,
        riskClass: 'low',
        idempotent: true,
        custody: 'google',
        constrainable: [{ path: 'id', advisory: 'scope this with a provider-owned label' }],
      },
      {
        id: 'fixture.write.reversible',
        provider: 'fixture',
        version: '1',
        title: 'Reversible fixture',
        scopes: ['fixture.write'],
        kind: 'write',
        readOnly: false,
        riskClass: 'medium',
        idempotent: true,
        custody: 'google',
        constrainable: [{ path: 'id' }, { path: 'label' }],
        reversible: true,
        undoReversible: true,
      },
    ]);
  });

  it('tells clients the custody, the auto policy flag and which arguments must be constrained', () => {
    const scopedCall = {
      ...callMeta,
      resourceAutoPolicy: true,
      constrainable: [{ path: 'pool', mustConstrain: true }, { path: 'secret', mustConstrain: true }, { path: 'id', mustConstrain: false }],
    } satisfies SecretsOperationMeta;
    const registry = createOperationRegistry([
      { meta: scopedCall, handlers: secretsCustodyHandlers(autoAllowedHandlers) },
      { meta: callMeta, handlers: secretsCustodyHandlers(secretsHandlers) },
    ]);

    expect(registry.listOperations().map(({ id, custody, reversible, resourceAutoPolicy, constrainable }) => ({ id, custody, reversible, resourceAutoPolicy, constrainable }))).toEqual([
      {
        id: 'outbound.call',
        custody: 'secrets',
        reversible: false,
        resourceAutoPolicy: true,
        constrainable: [{ path: 'pool', mustConstrain: true }, { path: 'secret', mustConstrain: true }, { path: 'id' }],
      },
      { id: 'outbound.call', custody: 'secrets', reversible: false, resourceAutoPolicy: undefined, constrainable: [{ path: 'id' }] },
    ]);
  });
});
