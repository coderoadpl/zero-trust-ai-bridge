import { describe, expect, it } from 'vitest';

import { compileGrantConstraints, evaluate, type ConstraintDescriptorMeta } from '#core/domain/index.js';

import { re2PatternEngine } from './re2js.js';

const boundedRepeatMessage = 'Constraint pattern exceeds bounded repetition limits';

const meta: ConstraintDescriptorMeta = { constrainable: [{ path: 'to' }] };
const compilePattern = (regex: string, flags?: string) =>
  compileGrantConstraints(
    {
      operationId: 'gmail.drafts.create',
      constraints: { to: { kind: 'pattern', regex, ...(flags === undefined ? {} : { flags }) } },
    },
    meta,
    re2PatternEngine,
  );

const adversarialInput = (regex: string): string =>
  regex === String.raw`(\w+\s?){1,10}` || regex === '(a|aa)+' || regex === '(a+)+'
    ? `${'a'.repeat(511)}!`
    : 'a'.repeat(512);

describe('re2 pattern engine', () => {
  it.each([
    String.raw`(\w+\s?){1,10}`,
    '(a{1,20})*x',
    '(a|a){1,40}x',
    '(a|aa)+',
    '(a+)+',
    '.*-.*-.*-.*x',
    '.*a.*a.*a.*a.*b',
    '[a-z]*[a-z]*[a-z]*!',
  ])('keeps constraint pattern %s bounded under adversarial input', (regex) => {
    const compiled = compilePattern(regex);

    expect(compiled).toMatchObject({ ok: true });
    if (!compiled.ok) throw new Error(compiled.error.message);

    expect(evaluate(compiled.value.grant, meta, { to: adversarialInput(regex) })).toMatchObject({
      ok: false,
      error: { reason: 'pattern_mismatch' },
    });
  }, 200);

  it.each([String.raw`(a)\1`, '(?=a)a', '(?!a)a', '(?<=a)b', String.raw`\u0061`])(
    'rejects unsupported RE2 syntax in %s',
    (regex) => {
      expect(compilePattern(regex)).toMatchObject({
        ok: false,
        error: { code: 'validation' },
      });
    },
  );

  it.each(['.{0,65}.{0,65}.{0,65}', '.{0,512}.{0,512}.{0,512}.{0,512}x'])(
    'rejects bounded-repeat pattern %s before evaluation',
    (regex) => {
      expect(compilePattern(regex)).toMatchObject({
        ok: false,
        error: { code: 'validation' },
      });
    },
  );

  it.each(['a{70 , 80 }b{70 ,80}c{70, 80 }', 'a{70}b{70}c{70}', 'a{2}b{70}c{70}d{70}'])(
    'counts every large repeat bound in %s, with or without spaces and an upper bound',
    (regex) => {
      expect(re2PatternEngine.compile({ regex, flags: undefined })).toMatchObject({ ok: false, error: { message: boundedRepeatMessage } });
    },
  );

  it.each(['a{x}b{70,80}c{70,80}', 'a{70xb{70,80}c{70,80}', 'a{70,}b{70,80}c{70,80}', 'a{70,80xb{70,80}c{70,80}'])(
    'does not count a malformed repeat in %s as a bounded repeat',
    (regex) => {
      expect(re2PatternEngine.compile({ regex, flags: undefined })).not.toMatchObject({ error: { message: boundedRepeatMessage } });
    },
  );

  it('rejects a compact pattern with an excessive compiled program', () => {
    const regex = `${Array.from({ length: 14 }, () => '(?:.{0,64}){0,15}').join('')}x`;

    expect(compilePattern(regex)).toMatchObject({
      ok: false,
      error: { code: 'validation' },
    });
  });

  it('matches the documented recipient pattern and denies other domains', () => {
    const compiled = compilePattern('.*@(example\\.org|example\\.com)');

    expect(compiled).toMatchObject({ ok: true });
    if (!compiled.ok) throw new Error(compiled.error.message);

    expect(evaluate(compiled.value.grant, meta, { to: 'alice@example.com' })).toMatchObject({ ok: true });
    expect(evaluate(compiled.value.grant, meta, { to: 'bob@example.com' })).toMatchObject({ ok: true });
    expect(evaluate(compiled.value.grant, meta, { to: 'mallory@attacker.test' })).toMatchObject({
      ok: false,
      error: { reason: 'pattern_mismatch' },
    });
  });

  it('applies the case-insensitive flag through the production engine', () => {
    const compiled = compilePattern('owner@example\\.com', 'i');

    expect(compiled).toMatchObject({ ok: true });
    if (!compiled.ok) throw new Error(compiled.error.message);

    expect(evaluate(compiled.value.grant, meta, { to: 'OWNER@EXAMPLE.COM' })).toMatchObject({ ok: true });
  });
});
