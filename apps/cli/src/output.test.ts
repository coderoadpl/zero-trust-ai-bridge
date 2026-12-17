import { afterEach, describe, expect, it, vi } from 'vitest';

import { err, ok, rateLimited, validation } from '#core/domain/index.js';

import { emit, exitCodeFor, table } from './output.js';

afterEach(() => {
  vi.restoreAllMocks();
  process.exitCode = 0;
});

describe('emit', () => {
  it('prints exactly one JSON envelope in --json mode', () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    emit(ok({ status: 'ok' }), true, () => 'unused');

    expect(log).toHaveBeenCalledTimes(1);
    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toEqual({
      ok: true,
      actor: 'anonymous',
      data: { status: 'ok' },
    });
  });

  it('prints the human rendering outside --json mode', () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    emit(ok({ status: 'ok' }), false, (value) => `status ${value.status}`);

    expect(error).toHaveBeenCalledWith('actor: anonymous');
    expect(log).toHaveBeenCalledWith('status ok');
  });

  it('sets the taxonomy exit code and writes errors to stderr', () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    emit(err(rateLimited('too many requests')), false, () => 'unused');

    expect(error).toHaveBeenCalledWith('error(rate_limited): too many requests');
    expect(process.exitCode).toBe(24);
  });

  it('prints taxonomy errors in JSON envelopes', () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    emit(err(rateLimited('too many requests')), true, () => 'unused');

    expect(JSON.parse(String(log.mock.calls[0]?.[0]))).toEqual({
      ok: false,
      actor: 'anonymous',
      error: {
        code: 'rate_limited',
        message: 'too many requests',
      },
    });
    expect(process.exitCode).toBe(24);
  });

  it('prints the remedy, argument path and failing batch lines of an error in human mode', () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    emit(
      err(
        validation('Constraint violation', {
          path: 'parentId',
          reason: 'outside_containment',
          remedy: 'pick a folder below agents',
          items: [
            { index: 0, line: 1, ok: true },
            { index: 1, line: 3, ok: false, error: { code: 'constraint_violation', message: 'Constraint violation', path: 'id' } },
            { index: 2, ok: false, error: { code: 'validation', message: 'Bad\u001b[2K input' } },
          ],
        }),
      ),
      false,
      () => 'unused',
    );

    expect(error.mock.calls.map((call) => String(call[0]))).toEqual([
      'error(validation): Constraint violation',
      'path: parentId',
      'reason: outside_containment',
      'line 3: constraint_violation: Constraint violation (id)',
      'item 2: validation: Bad\\u{1b}[2K input',
      'remedy: pick a folder below agents',
    ]);
  });

  it('prints nothing extra for errors without structured details', () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    emit(err(validation('Invalid', [{ path: ['x'], message: 'bad' }])), false, () => 'unused');

    expect(error.mock.calls.map((call) => String(call[0]))).toEqual(['error(validation): Invalid']);
  });

  it('exposes the taxonomy exit-code mapper', () => {
    expect(exitCodeFor(rateLimited())).toBe(24);
  });

  it('renders human output as a table', () => {
    expect(
      table([
        ['status', 'ok'],
        ['database', 'up'],
      ]),
    ).toBe(['status    ok', 'database  up'].join('\n'));
  });
});
