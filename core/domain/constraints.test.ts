import { describe, expect, it } from 'vitest';

import {
  ArgPathSchema,
  compileGrantConstraints,
  CONSTRAINT_PATTERN_MAX_LENGTH,
  containmentObligations,
  evaluate,
  type CompiledGrant,
  type ConstraintDescriptorMeta,
  type ConstraintGrant,
  type ConstraintPatternEngine,
  type ConstraintViolationReason,
  waivedContainmentObligations,
} from './constraints.js';
import { validation } from './errors.js';
import { err, ok } from './result.js';

const modifyMeta: ConstraintDescriptorMeta = {
  constrainable: [
    { path: 'id' },
    { path: 'addLabelIds' },
    { path: 'removeLabelIds' },
    { path: 'maxResults', absenceWidens: true, absenceWidening: 'omitting maxResults widens the page size' },
    { path: 'to' },
    { path: 'includeSpamTrash', absenceWidens: true, absenceWidening: 'omitting includeSpamTrash widens mailbox search' },
  ],
};

const constrainedWorkedGrant = {
  operationId: 'gmail.messages.modify',
  constraints: {
    id: { kind: 'pattern', regex: '[0-9a-f]+' },
    addLabelIds: { kind: 'one_of', values: ['Label_9'] },
    removeLabelIds: { kind: 'one_of', values: ['INBOX', 'UNREAD'] },
  },
} satisfies ConstraintGrant;

const containmentMeta: ConstraintDescriptorMeta = {
  constrainable: [
    {
      path: 'parentId',
      absenceWidens: true,
      containment: { relation: 'fixture.parents', self: 'allowed', required: true },
    },
    {
      path: 'fileId',
      containment: { relation: 'fixture.parents', self: 'denied', required: false },
    },
    { path: 'name' },
  ],
};

const testPatternEngine: ConstraintPatternEngine = {
  compile: ({ regex, flags }) => {
    try {
      const compiled = new RegExp(regex, flags);
      return ok({ test: (input) => compiled.test(input) });
    } catch {
      return err(validation('Constraint pattern is not a valid regular expression', { kind: 'pattern' }));
    }
  },
};

const compileGrantConstraintsWithTestEngine = (grant: ConstraintGrant, meta: ConstraintDescriptorMeta) =>
  compileGrantConstraints(grant, meta, testPatternEngine);

const compileOrThrow = (grant: ConstraintGrant, meta: ConstraintDescriptorMeta = modifyMeta): CompiledGrant => {
  const result = compileGrantConstraintsWithTestEngine(grant, meta);
  if (!result.ok) throw new Error(result.error.message);
  return result.value.grant;
};

interface EvaluateCase {
  name: string;
  grant: ConstraintGrant;
  input: Record<string, unknown>;
  ok: boolean;
  path?: string;
  kind?: string;
  reason?: ConstraintViolationReason;
}

const cases = [
  {
    name: 'worked case 1 passes with all present constrainable paths covered',
    grant: constrainedWorkedGrant,
    input: { id: '18f', addLabelIds: ['Label_9'], removeLabelIds: ['INBOX'] },
    ok: true,
  },
  {
    name: 'worked case 2 denies a label outside the subset',
    grant: constrainedWorkedGrant,
    input: { id: '18f', addLabelIds: ['Label_9', 'Label_12'] },
    ok: false,
    path: 'addLabelIds',
    kind: 'one_of',
    reason: 'one_of_mismatch',
  },
  {
    name: 'worked case 3 passes an empty constrained array vacuously',
    grant: constrainedWorkedGrant,
    input: { id: '18f', removeLabelIds: [] },
    ok: true,
  },
  {
    name: 'worked case 4 passes when a constrained non-required path is absent',
    grant: constrainedWorkedGrant,
    input: { id: '18f', addLabelIds: ['Label_9'] },
    ok: true,
  },
  {
    name: 'worked case footnote denies id when it is present and unconstrained',
    grant: {
      operationId: 'gmail.messages.modify',
      constraints: {
        addLabelIds: { kind: 'one_of', values: ['Label_9'] },
      },
    },
    input: { id: '18f', addLabelIds: ['Label_9'] },
    ok: false,
    path: 'id',
    kind: 'unconstrained',
    reason: 'unconstrained_present',
  },
  {
    name: 'addLabelIds subset passes',
    grant: constrainedWorkedGrant,
    input: { id: '18f', addLabelIds: ['Label_9'] },
    ok: true,
  },
  {
    name: 'addLabelIds superset denies',
    grant: constrainedWorkedGrant,
    input: { id: '18f', addLabelIds: ['Label_9', 'Label_12'] },
    ok: false,
    path: 'addLabelIds',
    kind: 'one_of',
    reason: 'one_of_mismatch',
  },
  {
    name: 'unconstrained removeLabelIds denies when present',
    grant: {
      operationId: 'gmail.messages.modify',
      constraints: {
        id: { kind: 'pattern', regex: '[0-9a-f]+' },
        addLabelIds: { kind: 'one_of', values: ['Label_9'] },
      },
    },
    input: { id: '18f', addLabelIds: ['Label_9'], removeLabelIds: ['INBOX'] },
    ok: false,
    path: 'removeLabelIds',
    kind: 'unconstrained',
    reason: 'unconstrained_present',
  },
  {
    name: 'absent and constrained passes',
    grant: constrainedWorkedGrant,
    input: { id: '18f' },
    ok: true,
  },
  {
    name: 'absent and required denies',
    grant: {
      operationId: 'gmail.messages.modify',
      constraints: {
        id: { kind: 'pattern', regex: '[0-9a-f]+' },
        removeLabelIds: { kind: 'one_of', values: ['INBOX'], required: true },
      },
    },
    input: { id: '18f' },
    ok: false,
    path: 'removeLabelIds',
    kind: 'one_of',
    reason: 'required_absent',
  },
  {
    name: 'maxResults out of range denies above max',
    grant: {
      operationId: 'gmail.messages.list',
      constraints: {
        maxResults: { kind: 'range', max: 100 },
      },
    },
    input: { maxResults: 101 },
    ok: false,
    path: 'maxResults',
    kind: 'range',
    reason: 'range_over_max',
  },
  {
    name: 'maxResults in range passes',
    grant: {
      operationId: 'gmail.messages.list',
      constraints: {
        maxResults: { kind: 'range', min: 1, max: 100 },
      },
    },
    input: { maxResults: 100 },
    ok: true,
  },
  {
    name: 'range denies below min',
    grant: {
      operationId: 'gmail.messages.list',
      constraints: {
        maxResults: { kind: 'range', min: 1 },
      },
    },
    input: { maxResults: 0 },
    ok: false,
    path: 'maxResults',
    kind: 'range',
    reason: 'range_under_min',
  },
  {
    name: 'exact passes equal scalar',
    grant: {
      operationId: 'gmail.messages.list',
      constraints: {
        includeSpamTrash: { kind: 'exact', value: false, required: true },
      },
    },
    input: { includeSpamTrash: false },
    ok: true,
  },
  {
    name: 'exact denies unequal scalar',
    grant: {
      operationId: 'gmail.messages.list',
      constraints: {
        includeSpamTrash: { kind: 'exact', value: false },
      },
    },
    input: { includeSpamTrash: true },
    ok: false,
    path: 'includeSpamTrash',
    kind: 'exact',
    reason: 'exact_mismatch',
  },
  {
    name: 'exact applies to every array element',
    grant: {
      operationId: 'gmail.messages.modify',
      constraints: {
        addLabelIds: { kind: 'exact', value: 'Label_9' },
      },
    },
    input: { addLabelIds: ['Label_9', 'Label_9'] },
    ok: true,
  },
  {
    name: 'pattern passes matching string',
    grant: {
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: '.*@example\\.com' },
      },
    },
    input: { to: 'owner@example.com' },
    ok: true,
  },
  {
    name: 'pattern denies non-matching string',
    grant: {
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: '.*@example\\.com' },
      },
    },
    input: { to: 'owner@other.test' },
    ok: false,
    path: 'to',
    kind: 'pattern',
    reason: 'pattern_mismatch',
  },
  {
    name: 'pattern applies to every array element',
    grant: {
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: '.*@example\\.com' },
      },
    },
    input: { to: ['owner@example.com', 'owner@other.test'] },
    ok: false,
    path: 'to',
    kind: 'pattern',
    reason: 'pattern_mismatch',
  },
  {
    name: 'pattern passes every matching array element without stateful flags',
    grant: {
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: '.*@example\\.com' },
      },
    },
    input: { to: ['a@example.com', 'b@example.com', 'c@example.com'] },
    ok: true,
  },
  {
    name: 'pattern denies newline smuggling against a whole-string domain constraint',
    grant: {
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: '.*@example\\.com' },
      },
    },
    input: { to: 'attacker@evil.test\nx@example.com' },
    ok: false,
    path: 'to',
    kind: 'pattern',
    reason: 'pattern_mismatch',
  },
  {
    name: 'pattern denies overlong input before testing',
    grant: {
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: 'a+' },
      },
    },
    input: { to: 'a'.repeat(8193) },
    ok: false,
    path: 'to',
    kind: 'pattern',
    reason: 'pattern_input_too_long',
  },
  {
    name: 'pattern denies non-string values',
    grant: {
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: '.*@example\\.com' },
      },
    },
    input: { to: 7 },
    ok: false,
    path: 'to',
    kind: 'pattern',
    reason: 'type_mismatch',
  },
  {
    name: 'one_of denies non-scalar values',
    grant: {
      operationId: 'gmail.messages.modify',
      constraints: {
        addLabelIds: { kind: 'one_of', values: ['Label_9'] },
      },
    },
    input: { addLabelIds: { label: 'Label_9' } },
    ok: false,
    path: 'addLabelIds',
    kind: 'one_of',
    reason: 'type_mismatch',
  },
  {
    name: 'exact denies non-scalar values',
    grant: {
      operationId: 'gmail.messages.list',
      constraints: {
        includeSpamTrash: { kind: 'exact', value: false },
      },
    },
    input: { includeSpamTrash: { enabled: false } },
    ok: false,
    path: 'includeSpamTrash',
    kind: 'exact',
    reason: 'type_mismatch',
  },
  {
    name: 'range denies non-number values',
    grant: {
      operationId: 'gmail.messages.list',
      constraints: {
        maxResults: { kind: 'range', max: 100 },
      },
    },
    input: { maxResults: '100' },
    ok: false,
    path: 'maxResults',
    kind: 'range',
    reason: 'type_mismatch',
  },
  {
    name: 'empty constraints leave parsed input unconstrained',
    grant: {
      operationId: 'gmail.messages.modify',
      constraints: {},
    },
    input: { id: '18f', addLabelIds: ['Label_12'] },
    ok: true,
  },
  {
    name: 'non-constrainable arguments are allowed under closed world',
    grant: {
      operationId: 'gmail.messages.modify',
      constraints: {
        id: { kind: 'pattern', regex: '[0-9a-f]+' },
      },
    },
    input: { id: '18f', pageToken: 'next' },
    ok: true,
  },
  {
    name: 'within accepts a present string without deciding membership',
    grant: {
      operationId: 'fixture.move',
      constraints: {
        parentId: { kind: 'within', roots: ['root'], allowShared: false, required: true },
      },
    },
    input: { parentId: 'child' },
    ok: true,
  },
  {
    name: 'within applies type checks to every array element',
    grant: {
      operationId: 'fixture.move',
      constraints: {
        parentId: { kind: 'within', roots: ['root'], allowShared: false, required: true },
      },
    },
    input: { parentId: ['child', 1] },
    ok: false,
    path: 'parentId',
    kind: 'within',
    reason: 'type_mismatch',
  },
] satisfies readonly EvaluateCase[];

describe('constraint evaluator', () => {
  it('parses only top-level argument paths', () => {
    expect(ArgPathSchema.parse('addLabelIds')).toBe('addLabelIds');
    expect(ArgPathSchema.safeParse('message.id').success).toBe(false);
  });

  it.each(cases)('$name', ({ grant, input, ok, path, kind, reason }) => {
    const meta = Object.hasOwn(grant.constraints, 'parentId') ? containmentMeta : modifyMeta;
    const result = evaluate(compileOrThrow(grant, meta), meta, input);

    expect(result.ok).toBe(ok);
    if (!result.ok) {
      expect(result.error).toMatchObject({ path, kind, reason });
    }
  });

  it('validates and compiles grant constraints while returning absence-widening warnings', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.messages.list',
        constraints: {
          maxResults: { kind: 'range', max: 100 },
          includeSpamTrash: { kind: 'exact', value: false, required: true },
        },
      },
      modifyMeta,
    );

    expect(result).toMatchObject({
      ok: true,
      value: {
        warnings: [
          {
            path: 'maxResults',
            reason: 'absence_widens_without_required',
            message: 'maxResults constrained but not required; omitting maxResults widens the page size',
          },
        ],
      },
    });
  });

  it('uses a generic absence-widening warning when the descriptor has no custom wording', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.messages.list',
        constraints: {
          maxResults: { kind: 'range', max: 100 },
        },
      },
      {
        constrainable: [{ path: 'maxResults', absenceWidens: true }],
      },
    );

    expect(result).toMatchObject({
      ok: true,
      value: {
        warnings: [
          {
            message: 'maxResults constrained but not required; an input omitting maxResults widens scope',
          },
        ],
      },
    });
  });

  it('rejects duplicate constrainable paths in descriptor metadata', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.messages.modify',
        constraints: {
          id: { kind: 'pattern', regex: '[0-9a-f]+' },
        },
      },
      {
        constrainable: [{ path: 'id' }, { path: 'id' }],
      },
    );

    expect(result).toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { path: 'id' },
      },
    });
  });

  it('rejects a constraint path not declared constrainable by the operation descriptor', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.messages.modify',
        constraints: {
          labelIds: { kind: 'one_of', values: ['Label_9'] },
        },
      },
      modifyMeta,
    );

    expect(result).toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { path: 'labelIds' },
      },
    });
  });

  it('rejects within on a path without containment metadata', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'fixture.write',
        constraints: {
          id: { kind: 'within', roots: ['root'], allowShared: false },
        },
      },
      { constrainable: [{ path: 'id' }] },
    );

    expect(result).toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { path: 'id' },
      },
    });
  });

  it('enforces containment-required paths unless containmentWaived is set', () => {
    expect(
      compileGrantConstraintsWithTestEngine(
        {
          operationId: 'fixture.create',
          constraints: {
            parentId: { kind: 'within', roots: ['root'], allowShared: false },
          },
        },
        containmentMeta,
      ),
    ).toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { path: 'parentId', reason: 'containment_required' },
      },
    });
    expect(
      compileGrantConstraintsWithTestEngine(
        {
          operationId: 'fixture.create',
          constraints: {},
          containmentWaived: true,
        },
        containmentMeta,
      ),
    ).toMatchObject({ ok: true, value: { grant: { containmentWaived: true } } });
  });

  it('returns pure containment obligations for present within values', () => {
    const grant = compileOrThrow(
      {
        operationId: 'fixture.move',
        constraints: {
          parentId: { kind: 'within', roots: ['root-a', 'root-b'], required: true, allowShared: true },
          fileId: { kind: 'within', roots: ['root-a'], allowShared: false },
          name: { kind: 'pattern', regex: '.+' },
        },
      },
      containmentMeta,
    );

    expect(containmentObligations(grant, containmentMeta, { parentId: ['folder-1', 'folder-2'], name: 'Report' })).toEqual([
      {
        path: 'parentId',
        relation: 'fixture.parents',
        value: 'folder-1',
        roots: ['root-a', 'root-b'],
        self: 'allowed',
        allowShared: true,
      },
      {
        path: 'parentId',
        relation: 'fixture.parents',
        value: 'folder-2',
        roots: ['root-a', 'root-b'],
        self: 'allowed',
        allowShared: true,
      },
    ]);
  });

  it('carries allowShared false into the obligation of a within constraint that does not opt in', () => {
    const grant = compileOrThrow(
      {
        operationId: 'fixture.move',
        constraints: {
          parentId: { kind: 'within', roots: ['root-a'], required: true, allowShared: true },
          fileId: { kind: 'within', roots: ['root-b'], allowShared: false },
        },
      },
      containmentMeta,
    );

    expect(containmentObligations(grant, containmentMeta, { fileId: 'file-1' })).toEqual([
      expect.objectContaining({ path: 'fileId', value: 'file-1', roots: ['root-b'], allowShared: false }),
    ]);
  });

  it('returns shared-rule obligations for waived containment paths that carry no within constraint', () => {
    const grant = compileOrThrow(
      {
        operationId: 'fixture.move',
        constraints: { fileId: { kind: 'within', roots: ['root-a'], allowShared: false } },
        containmentWaived: true,
        allowShared: true,
      },
      containmentMeta,
    );

    expect(waivedContainmentObligations(grant, containmentMeta, { parentId: ['folder-1'], fileId: 'file-1', name: 'Report' })).toEqual([
      {
        path: 'parentId',
        relation: 'fixture.parents',
        value: 'folder-1',
        roots: 'anywhere',
        self: 'allowed',
        allowShared: true,
      },
    ]);
    expect(waivedContainmentObligations(grant, containmentMeta, { name: 'Report' })).toEqual([]);
    expect(
      waivedContainmentObligations(compileOrThrow({ operationId: 'fixture.move', constraints: {}, containmentWaived: true }, containmentMeta), containmentMeta, {
        fileId: 'file-1',
      }),
    ).toEqual([expect.objectContaining({ path: 'fileId', roots: 'anywhere', self: 'denied', allowShared: false })]);
    expect(
      waivedContainmentObligations(
        compileOrThrow(
          { operationId: 'fixture.move', constraints: { parentId: { kind: 'within', roots: ['root-a'], required: true, allowShared: false } } },
          containmentMeta,
        ),
        containmentMeta,
        { parentId: 'folder-1' },
      ),
    ).toEqual([]);
  });

  it('refuses a grant-level allowShared without the containment waiver', () => {
    expect(
      compileGrantConstraintsWithTestEngine(
        {
          operationId: 'fixture.create',
          constraints: { parentId: { kind: 'within', roots: ['root'], required: true, allowShared: false } },
          allowShared: true,
        },
        containmentMeta,
      ),
    ).toMatchObject({ ok: false, error: { code: 'validation', details: { reason: 'allow_shared_without_waiver' } } });
  });

  it('rejects a nested constraint path with validation', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.messages.modify',
        constraints: {
          'message.id': { kind: 'pattern', regex: '[0-9a-f]+' },
        },
      },
      modifyMeta,
    );

    expect(result).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('rejects patterns over the length cap at credential load', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.drafts.create',
        constraints: {
          to: { kind: 'pattern', regex: 'a'.repeat(CONSTRAINT_PATTERN_MAX_LENGTH + 1) },
        },
      },
      modifyMeta,
    );

    expect(result).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('rejects invalid regex syntax at credential load', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.drafts.create',
        constraints: {
          to: { kind: 'pattern', regex: '[' },
        },
      },
      modifyMeta,
    );

    expect(result).toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        message: 'Constraint pattern is not a valid regular expression',
        details: { kind: 'pattern' },
      },
    });
  });

  it('rejects unsafe pattern flags at credential load', () => {
    for (const flags of ['m', 'g', 'y', 's', 'd', 'u', 'ii']) {
      const result = compileGrantConstraintsWithTestEngine(
        {
          operationId: 'gmail.drafts.create',
          constraints: {
            to: { kind: 'pattern', regex: '.*@example\\.com', flags },
          },
        },
        modifyMeta,
      );

      expect(result).toMatchObject({
        ok: false,
        error: { code: 'validation' },
      });
    }
  });

  it('allows the non-stateful case-insensitive pattern flag', () => {
    const result = compileGrantConstraintsWithTestEngine(
      {
        operationId: 'gmail.drafts.create',
        constraints: {
          to: { kind: 'pattern', regex: '.*@example\\.com', flags: 'i' },
        },
      },
      modifyMeta,
    );

    expect(result.ok).toBe(true);
  });

  it('denies a compiled grant whose constrained path disappeared from metadata', () => {
    const grant = compileOrThrow({
      operationId: 'gmail.drafts.create',
      constraints: {
        to: { kind: 'pattern', regex: '.*@example\\.com' },
      },
    });

    const result = evaluate(grant, { constrainable: [{ path: 'id' }] }, { to: 'owner@example.com' });

    expect(result).toEqual({
      ok: false,
      error: { path: 'to', kind: 'unconstrained', reason: 'unknown_constrained_path' },
    });
  });

});

describe('whole-string pattern anchors', () => {
  const compileToPattern = (regex: string) =>
    compileGrantConstraintsWithTestEngine({ operationId: 'gmail.drafts.create', constraints: { to: { kind: 'pattern', regex } } }, modifyMeta);

  it.each(['^[0-9a-f]+$', '@(example\\.org|example\\.com)$', '^owner@example\\.com'])(
    'refuses the redundant anchors in %s with an explanatory message',
    (regex) => {
      expect(compileToPattern(regex)).toMatchObject({
        ok: false,
        error: { code: 'validation', message: 'Pattern is applied whole-string; remove the leading ^ / trailing $ anchor' },
      });
    },
  );

  it('accepts an escaped trailing dollar as a literal', () => {
    expect(compileToPattern('price\\$')).toMatchObject({ ok: true });
  });

  it('matches the PRD recipient recipe whole-string once the anchors are dropped', () => {
    const grant = compileOrThrow({
      operationId: 'gmail.drafts.create',
      constraints: { to: { kind: 'pattern', regex: '.*@(example\\.org|example\\.com)' } },
    });

    expect(evaluate(grant, modifyMeta, { to: 'alice@example.com' })).toMatchObject({ ok: true });
    expect(evaluate(grant, modifyMeta, { to: 'evil@attacker.com' })).toMatchObject({ ok: false });
  });
});

describe('unconstrained grants', () => {
  it('warns once per constrainable path when a grant carries no constraint at all', () => {
    const result = compileGrantConstraintsWithTestEngine({ operationId: 'gmail.messages.modify', constraints: {} }, modifyMeta);
    if (!result.ok) throw new Error(result.error.message);

    expect(result.value.warnings).toEqual(
      modifyMeta.constrainable.map((item) => ({
        path: item.path,
        reason: 'unconstrained_grant',
        message: `${item.path} is constrainable but the grant leaves it unconstrained; the credential may set any value`,
      })),
    );
  });

  it('stays silent when the descriptor has nothing to constrain', () => {
    const result = compileGrantConstraintsWithTestEngine(
      { operationId: 'gmail.messages.modify', constraints: {} },
      { constrainable: [] },
    );

    expect(result).toMatchObject({ ok: true, value: { warnings: [] } });
  });
});

describe('must-constrain paths', () => {
  const scopedMeta: ConstraintDescriptorMeta = {
    constrainable: [{ path: 'pool', mustConstrain: true }, { path: 'secret', mustConstrain: true }, { path: 'method' }],
  };
  const required: ConstraintGrant['constraints'][string] = { kind: 'one_of', values: ['apis'], required: true };
  const optional: ConstraintGrant['constraints'][string] = { kind: 'one_of', values: ['apis'] };
  const explicitlyOptional: ConstraintGrant['constraints'][string] = { kind: 'one_of', values: ['apis'], required: false };
  const cases: readonly [string, ConstraintGrant['constraints'], string][] = [
    ['an empty grant', {}, 'pool'],
    ['a grant without the pool constraint', { secret: required }, 'pool'],
    ['a grant whose pool constraint is not required', { pool: optional, secret: required }, 'pool'],
    ['a grant whose pool constraint says required false', { pool: explicitlyOptional, secret: required }, 'pool'],
    ['a grant without the secret constraint', { pool: required }, 'secret'],
  ];

  it.each(cases)('refuses %s with secret_scope_required', (_label, constraints, path) => {
    expect(compileGrantConstraintsWithTestEngine({ operationId: 'outbound.call', constraints }, scopedMeta)).toMatchObject({
      ok: false,
      error: { code: 'validation', details: { path, reason: 'secret_scope_required' } },
    });
  });

  it('accepts required constraints on every must-constrain path and leaves other paths optional', () => {
    expect(
      compileGrantConstraintsWithTestEngine(
        { operationId: 'outbound.call', constraints: { pool: required, secret: { kind: 'pattern', regex: '.+', required: true } } },
        scopedMeta,
      ),
    ).toMatchObject({ ok: true });
  });
});
