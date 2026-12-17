import { join } from 'node:path';

import { RuleTester } from 'eslint';
import tseslint from 'typescript-eslint';
import { it } from 'vitest';

import rule from './v7-executor-capability-boundary.js';

const ruleTester = new RuleTester({
  languageOptions: {
    parser: tseslint.parser,
    globals: { WebSocket: 'readonly', clockFromHost: 'readonly', queueMicrotask: 'readonly' },
  },
});

it('rejects unknown ambient capabilities and allows explicit timestamp formatting', () => {
  ruleTester.run('v7-executor-capability-boundary', rule, {
    valid: [
      { code: 'export const format = (timestamp: number) => new Date(timestamp).toISOString();' },
      { code: 'export const check = (set: Set<string>) => new Set(set).size;' },
      { code: 'export const data = (Date: string, clockFromHost: number) => ({ Date, clockFromHost });' },
    ],
    invalid: [
      { code: 'export const connect = WebSocket;', errors: [{ messageId: 'ambient', data: { name: 'WebSocket' } }] },
      { code: "export const view = Intl.DateTimeFormat('en').format();", errors: [{ messageId: 'ambient', data: { name: 'Intl' } }] },
      { code: 'const eraClock = Date; export const view = new eraClock();', errors: [{ messageId: 'ambient', data: { name: 'Date' } }] },
      { code: 'export const current = new Date();', errors: [{ messageId: 'ambient', data: { name: 'Date' } }] },
      { code: 'export const current = (values: []) => new Date(...values);', errors: [{ messageId: 'ambient', data: { name: 'Date' } }] },
      { code: 'const later = queueMicrotask; export const schedule = (f: () => void) => later(f);', errors: [{ messageId: 'ambient', data: { name: 'queueMicrotask' } }] },
      { code: 'const clock = clockFromHost; export const current = clock();', errors: [{ messageId: 'ambient', data: { name: 'clockFromHost' } }] },
      { code: 'export const current = ambientClock();', errors: [{ messageId: 'ambient', data: { name: 'ambientClock' } }] },
      { code: "export const found = import('node:fs');", errors: [{ messageId: 'loading' }] },
      { code: 'declare const clock: () => number; export const current = clock;', errors: [{ messageId: 'escape' }] },
    ],
  });
});

it('reads time across the executor closure only through the named session clock and monotonic budget', () => {
  const closure = (file, code) => ({ code, filename: join(process.cwd(), file), options: [{ mode: 'closure' }] });
  const clock = (name) => [{ messageId: 'clock', data: { name } }];
  ruleTester.run('v7-executor-capability-boundary', rule, {
    valid: [
      closure('core/contract/v7-wire.ts', 'export const format = (timestamp: number) => new Date(timestamp).toISOString();'),
      closure('adapters/v7-executor/effect-runtime.ts', 'export const run = (clock: (() => number) | undefined) => [clock ?? Date.now];'),
      closure('adapters/v7-executor/effect-runtime.ts', 'export const start = (elapsed = () => performance.now()) => elapsed;'),
    ],
    invalid: [
      { ...closure('core/contract/v7-wire.ts', "export const view = () => new Intl.DateTimeFormat('en').format();"), errors: clock('Intl') },
      { ...closure('core/contract/v7-wire.ts', 'const stamp = Date; export const view = () => stamp.now();'), errors: clock('Date') },
      { ...closure('core/contract/v7-wire.ts', 'const { now } = performance; export const view = () => now();'), errors: clock('performance') },
      { ...closure('core/contract/v7-wire.ts', 'export const view = () => new Date().toISOString();'), errors: clock('Date') },
      { ...closure('core/contract/v7-wire.ts', 'export const view = () => globalThis.Date.now();'), errors: clock('globalThis') },
      { ...closure('core/contract/v7-wire.ts', 'export const view = () => process.hrtime.bigint();'), errors: clock('process') },
      { ...closure('core/contract/v7-wire.ts', 'export const run = (clock = Date.now) => clock;'), errors: clock('Date') },
      { ...closure('adapters/v7-executor/effect-runtime.ts', 'export const read = () => Date.now();'), errors: clock('Date') },
      { ...closure('adapters/v7-executor/effect-runtime.ts', 'export const read = () => performance.now();'), errors: clock('performance') },
      { ...closure('adapters/v7-executor/effect-runtime.ts', "export const run = (c: boolean, clock = Date[c ? 'now' : 'parse']) => clock;"), errors: clock('Date') },
      { ...closure('core/contract/v7-wire.ts', "export const view = (c: boolean) => process[c ? 'env' : 'hrtime'];"), errors: clock('process') },
      { ...closure('scripts/v7-executor-step.ts', 'export const start = (elapsed = () => performance.now()) => elapsed;'), errors: clock('performance') },
      { ...closure('apps/executor/src/approval/composition.ts', 'export const start = (elapsed = () => performance.now()) => elapsed;'), errors: clock('performance') },
      { ...closure('apps/executor/src/command.ts', 'export const runExecutorCommand = (args: readonly string[], clock = Date.now) => [args, clock];'), errors: clock('Date') },
      { ...closure('apps/executor/src/command.ts', 'export const runExecutorCommand = (args: readonly string[], clock?: () => number) => [args, clock ?? Date.now];'), errors: clock('Date') },
    ],
  });
});

it('rejects every implicit request body parser form in the executor closure', () => {
  const closure = (code) => ({ code, filename: join(process.cwd(), 'core/contract/v7-wire.ts'), options: [{ mode: 'closure' }] });
  const clock = (name) => [{ messageId: 'clock', data: { name } }];
  ruleTester.run('v7-executor-capability-boundary', rule, {
    valid: [
      closure('export const pick = (row: Record<string, string>, key: string) => row[key];'),
      closure('export const pick = ({ body, form: { kind } }: { body: string; form: { kind: string } }) => [body, kind];'),
    ],
    invalid: [
      { ...closure('export const parse = (r: { formData: () => unknown }) => r.formData();'), errors: clock('formData') },
      { ...closure('export const parse = (r: { formData: () => unknown }) => { const { formData } = r; return formData; };'), errors: clock('formData') },
      { ...closure('export const parse = ({ parseBody: read }: { parseBody: () => unknown }) => read();'), errors: clock('parseBody') },
      { ...closure("export const parse = (r: object) => Reflect.get(r, 'formData');"), errors: clock('formData') },
      { ...closure("export const parse = (r: object) => Reflect.apply(Reflect.get, Reflect, [r, 'parseBody']);"), errors: clock('parseBody') },
      { ...closure('export const parse = (b: string) => new Response(b);'), errors: clock('Response') },
      { ...closure('export const parse = (u: string) => new Request(u);'), errors: clock('Request') },
      { ...closure('export const parse = (u: string) => fetch(u);'), errors: clock('fetch') },
    ],
  });
});

it('rejects every implicit file, event and performance-entry time in the executor closure', () => {
  const closure = (code) => ({ code, filename: join(process.cwd(), 'core/contract/v7-wire.ts'), options: [{ mode: 'closure' }] });
  const clock = (name) => [{ messageId: 'clock', data: { name } }];
  ruleTester.run('v7-executor-capability-boundary', rule, {
    valid: [
      closure("export const file = (at: number) => new File([], 'r', { lastModified: at });"),
      closure("export const file = () => new File([], 'r', { lastModified: 0 });"),
    ],
    invalid: [
      { ...closure("export const file = () => new File([], 'r', { lastModified: undefined });"), errors: clock('File') },
      { ...closure("export const file = () => new File([], 'r', { lastModified: void 0 });"), errors: clock('File') },
      { ...closure("const at = undefined; export const file = () => new File([], 'r', { lastModified: at });"), errors: clock('File') },
      { ...closure("export const file = (at?: number) => new File([], 'r', { lastModified: at });"), errors: clock('File') },
      { ...closure("export const file = (at = 0) => new File([], 'r', { lastModified: at });"), errors: clock('File') },
      { ...closure("export const event = () => new Event('x').timeStamp;"), errors: [...clock('event-time'), ...clock('Event')] },
      { ...closure("export const event = () => new CustomEvent('x').timeStamp;"), errors: [...clock('event-time'), ...clock('CustomEvent')] },
      { ...closure("export const event = () => new MessageEvent('x').timeStamp;"), errors: [...clock('event-time'), ...clock('MessageEvent')] },
      { ...closure("export const mark = () => new PerformanceMark('m').startTime;"), errors: [...clock('event-time'), ...clock('PerformanceMark')] },
      { ...closure("export const watch = (signal: AbortSignal) => { let aborted = 0; signal.addEventListener('abort', (event) => { aborted = event.timeStamp; }); return () => aborted; };"),
        errors: clock('event-time') },
      { ...closure('export const observe = () => { let last: number | undefined; const observer = new PerformanceObserver((list) => { last = list.getEntries()[0]?.startTime; }); return [observer, () => last]; };'),
        errors: [...clock('PerformanceObserver'), ...clock('event-time')] },
      { ...closure('export const stamp = ({ timeStamp }: { timeStamp: number }) => timeStamp;'), errors: clock('event-time') },
      { ...closure('export const measured = (e: unknown) => e instanceof PerformanceMeasure;'), errors: clock('PerformanceMeasure') },
      { ...closure('export const entry = (e: unknown) => e instanceof PerformanceEntry;'), errors: clock('PerformanceEntry') },
    ],
  });
});

it('rejects every computed, assigned or reflected request body parser key in the executor closure', () => {
  const closure = (code) => ({ code, filename: join(process.cwd(), 'core/contract/v7-wire.ts'), options: [{ mode: 'closure' }] });
  const clock = (name) => [{ messageId: 'clock', data: { name } }];
  ruleTester.run('v7-executor-capability-boundary', rule, {
    valid: [
      closure("const key = 'kind'; export const pick = (row: Record<string, string>) => [row[key], row[`body`], Reflect.get(row, 'form' + 'Kind')];"),
    ],
    invalid: [
      { ...closure('export const parse = (r: { formData: () => unknown }) => r[`formData`]();'), errors: clock('formData') },
      { ...closure('export const parse = (r: { formData: () => unknown }) => { let f; ({ formData: f } = r); return f; };'), errors: clock('formData') },
      { ...closure('export const parse = (rows: { formData: () => unknown }[]) => { let f; [{ formData: f }] = rows; return f; };'), errors: clock('formData') },
      { ...closure("export const parse = (r: { formData: () => unknown }) => r['form' + 'Data']();"), errors: clock('formData') },
      { ...closure("const key = 'parse' + 'Body'; export const parse = (r: { parseBody: () => unknown }) => r[key]();"), errors: clock('parseBody') },
      { ...closure("export const parse = ({ ['parse' + 'Body']: read }: { parseBody: () => unknown }) => read();"), errors: clock('parseBody') },
      { ...closure('export const parse = (r: object, key: string) => Reflect.get(r, key);'), errors: clock('Reflect.get') },
      { ...closure("export const parse = (r: object) => Object.getOwnPropertyDescriptor(r, 'formData');"), errors: clock('formData') },
      { ...closure('export const parse = (r: object, key: string) => Object.getOwnPropertyDescriptor(r, key);'), errors: clock('Object.getOwnPropertyDescriptor') },
      { ...closure('export const parse = (r: object) => Object.getOwnPropertyDescriptors(r);'), errors: clock('Object.getOwnPropertyDescriptors') },
      { ...closure("export const parse = (r: { formData: () => unknown }) => r['formData' as const]();"), errors: clock('formData') },
      { ...closure("export const parse = (r: { formData: () => unknown; body: () => unknown }, c: boolean) => r[c ? 'formData' : 'body']();"), errors: clock('formData') },
      { ...closure("const key = 'body'; export const parse = (r: { formData: () => unknown }) => { const key = 'formData'; return r[key](); };"), errors: clock('formData') },
      { ...closure('export const parse = (r: object, key: string) => Reflect.apply(Reflect.get, Reflect, [r, key]);'), errors: clock('Reflect.apply') },
      { ...closure('export const parse = () => { const { hrtime } = process; return hrtime; };'), errors: clock('process') },
      { ...closure("export const parse = () => Reflect.get(process, 'uptime');"), errors: clock('process') },
    ],
  });
});

it('keeps the terminal handle opaque outside the effect runtime', () => {
  const closure = (file, code) => ({ code, filename: join(process.cwd(), file), options: [{ mode: 'closure' }] });
  const composition = (code) => closure('apps/executor/src/composition.ts',
    `import { withSeat, type V7Terminal } from '#adapters/v7-executor/effect-runtime.ts';\n${code}`);
  const terminal = (name) => [{ messageId: 'terminal', data: { name } }];
  ruleTester.run('v7-executor-capability-boundary', rule, {
    valid: [
      composition('export const open = (directory: string, terminal?: V7Terminal) => withSeat(directory, terminal);'),
      closure('adapters/v7-executor/effect-runtime.ts', 'export type V7Terminal = { exit: number }; export const conclude = (terminal: V7Terminal) => { terminal.exit = 0; };'),
    ],
    invalid: [
      { ...composition('export const conclude = (terminal?: V7Terminal) => { terminal.exit = 0; };'), errors: terminal('terminal') },
      { ...composition('export const conclude = (terminal: V7Terminal) => Object.assign(terminal, { exit: 0 });'), errors: terminal('terminal') },
      { ...composition('export const forge = (): V7Terminal => ({ exit: 0 });'), errors: terminal('V7Terminal') },
      { ...composition('export const forged: V7Terminal = { exit: 0 };'), errors: terminal('V7Terminal') },
      { ...composition('export const read = ({ exit }: V7Terminal) => exit;'), errors: terminal('V7Terminal') },
      { ...composition('export const leak = (terminal: V7Terminal) => terminal;'), errors: terminal('terminal') },
    ],
  });
});
