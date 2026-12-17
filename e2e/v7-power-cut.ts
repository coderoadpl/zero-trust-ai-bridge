import { appendFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

import { expect } from 'vitest';
import { z } from 'zod';

import { repoRoot, runV7Process } from '../scripts/v7-fixture.ts';

export const powerCutExit = 91;

const traceEntrySchema = z.discriminatedUnion('op', [
  z.object({ op: z.literal('write'), path: z.string() }),
  z.object({ op: z.literal('fsync'), path: z.string(), directory: z.boolean() }),
  z.object({ op: z.literal('fsync-failed'), path: z.string() }),
  z.object({ op: z.enum(['rename', 'link']), from: z.string(), to: z.string() }),
  z.object({ op: z.literal('power-cut'), path: z.string() }),
  z.object({ op: z.enum(['stdout', 'request']) }),
]);
type TraceEntry = z.infer<typeof traceEntrySchema>;

export type PowerCut = Readonly<{ path: string; nth: number; when: 'before-directory-sync' | 'after-directory-sync' }>;
export type FailedSync = Readonly<{ directory: string; nth: number }>;

const preload = (trace: string, cut: PowerCut | undefined, failSync: FailedSync | undefined, now: number | undefined) => `
  import fs from 'node:fs/promises';
  import { appendFileSync, existsSync, linkSync, renameSync, unlinkSync } from 'node:fs';
  import { syncBuiltinESMExports } from 'node:module';
  import { dirname, resolve } from 'node:path';
  const trace = ${JSON.stringify(trace)};
  const cut = ${JSON.stringify(cut ?? null)};
  const failSync = ${JSON.stringify(failSync ?? null)};
  const now = ${JSON.stringify(now ?? null)};
  if (now !== null) Date.now = () => now;
  const log = (entry) => appendFileSync(trace, JSON.stringify(entry) + '\\n');
  const replacements = new Map();
  const pending = new Map();
  let fileSyncs = 0;
  const powerCut = (directory, undo) => {
    undo();
    log({ op: 'power-cut', path: directory });
    process.exit(${powerCutExit});
  };
  const open = fs.open;
  fs.open = async (path, ...rest) => {
    const handle = await open(path, ...rest);
    const name = resolve(String(path));
    const directory = (await handle.stat()).isDirectory();
    const sync = handle.sync.bind(handle);
    handle.sync = async () => {
      const armed = directory ? pending.get(name) : undefined;
      if (armed && cut.when === 'before-directory-sync') powerCut(name, armed.undo);
      if (!directory && failSync && dirname(name) === resolve(failSync.directory) && ++fileSyncs === failSync.nth) {
        log({ op: 'fsync-failed', path: name });
        throw Object.assign(new Error('Synthetic fsync failure'), { code: 'EIO' });
      }
      await sync();
      log({ op: 'fsync', path: name, directory });
      if (armed) powerCut(name, armed.discard);
    };
    for (const method of ['writeFile', 'write']) {
      const original = handle[method].bind(handle);
      handle[method] = async (...args) => {
        const result = await original(...args);
        log({ op: 'write', path: name });
        return result;
      };
    }
    return handle;
  };
  const replace = (op, original) => async (from, to) => {
    const target = resolve(String(to));
    const count = (replacements.get(target) ?? 0) + 1;
    replacements.set(target, count);
    let armed;
    if (cut && resolve(cut.path) === target && cut.nth === count) {
      const previous = existsSync(target) ? target + '.power-cut-previous' : undefined;
      if (previous) linkSync(target, previous);
      armed = {
        undo: () => { if (previous) renameSync(previous, target); else unlinkSync(target); },
        discard: () => { if (previous) unlinkSync(previous); },
      };
    }
    try {
      await original(from, to);
    } catch (error) {
      armed?.discard();
      throw error;
    }
    log({ op, from: resolve(String(from)), to: target });
    if (armed) pending.set(dirname(target), armed);
  };
  fs.rename = replace('rename', fs.rename);
  fs.link = replace('link', fs.link);
  syncBuiltinESMExports();
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = (...args) => {
    log({ op: 'stdout' });
    return write(...args);
  };`;

export const runTracedExecutor = async (trace: string, args: readonly string[],
  options: { cut?: PowerCut; failSync?: FailedSync; now?: number } = {}) =>
  runV7Process(process.execPath, ['--import', `data:text/javascript,${encodeURIComponent(preload(trace, options.cut, options.failSync, options.now))}`,
    join(repoRoot, 'apps/executor/src/main.ts'), ...args], { timeout: 8000 })
    .then(({ stdout }) => ({ code: 0, stdout }), (error: unknown) => {
      const failure = z.object({ code: z.number(), stdout: z.string() }).safeParse(error);
      if (!failure.success) throw error;
      return failure.data;
    });

export const readTrace = async (trace: string): Promise<TraceEntry[]> => {
  const text = await readFile(trace, 'utf8').catch(() => '');
  return text.split('\n').filter((line) => line !== '').map((line) => traceEntrySchema.parse(JSON.parse(line)));
};

export const expectDurableOrder = (entries: readonly TraceEntry[]) => {
  const published = entries.flatMap((entry, index) => entry.op === 'rename' || entry.op === 'link' ? [{ entry, index }] : []);
  expect(published.length).toBeGreaterThan(0);
  for (const { entry, index } of published) {
    const written = entries.findIndex((step) => step.op === 'write' && step.path === entry.from);
    const synced = entries.findIndex((step) => step.op === 'fsync' && !step.directory && step.path === entry.from);
    expect(written, `write before ${entry.op} to ${entry.to}`).toBeGreaterThanOrEqual(0);
    expect(synced, `file fsync after write of ${entry.to}`).toBeGreaterThan(written);
    expect(index, `${entry.op} after file fsync of ${entry.to}`).toBeGreaterThan(synced);
    const rest = entries.slice(index + 1);
    const directorySync = rest.findIndex((step) => step.op === 'fsync' && step.directory && step.path === dirname(entry.to));
    const nextEffect = rest.findIndex((step) => step.op === 'stdout' || step.op === 'request' || step.op === 'rename' || step.op === 'link');
    expect(directorySync, `directory fsync after ${entry.op} to ${entry.to}`).toBeGreaterThanOrEqual(0);
    if (nextEffect >= 0) expect(directorySync, `directory fsync before the next effect after ${entry.to}`).toBeLessThan(nextEffect);
  }
  const confirmed = entries.findIndex((step) => step.op === 'stdout');
  if (confirmed >= 0) expect(confirmed).toBeGreaterThan(published.at(-1)?.index ?? Number.POSITIVE_INFINITY);
};

export const publishedTo = (entries: readonly TraceEntry[], path: string) =>
  entries.filter((entry) => (entry.op === 'rename' || entry.op === 'link') && entry.to === path).length;

export const traceRequest = (trace: string) => {
  appendFileSync(trace, `${JSON.stringify({ op: 'request' })}\n`);
};
