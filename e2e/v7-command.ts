import { AsyncLocalStorage } from 'node:async_hooks';

import { vi } from 'vitest';

import { v7ExecutorArgsSchema } from '../core/contract/v7-enrollment.ts';
import { runExecutorCommand } from '../apps/executor/src/command.ts';
import { executeV7Participant } from '../apps/executor/src/composition.ts';

type Sink = (line: string) => void;
type Scope = Readonly<{ clock: (() => number) | undefined; out: Sink; err: Sink }>;

const scopes = new AsyncLocalStorage<Scope>();
let depth = 0;
let release: () => void = () => undefined;

const intercept = () => {
  const wall = Date.now;
  const stdout = process.stdout.write.bind(process.stdout);
  const stderr = process.stderr.write.bind(process.stderr);
  const clock = vi.spyOn(Date, 'now').mockImplementation(() => (scopes.getStore()?.clock ?? wall)());
  const out = vi.spyOn(process.stdout, 'write').mockImplementation((...parameters: Parameters<typeof stdout>) => {
    const scope = scopes.getStore();
    if (!scope) return stdout(...parameters);
    scope.out(String(parameters[0]));
    return true;
  });
  const err = vi.spyOn(process.stderr, 'write').mockImplementation((...parameters: Parameters<typeof stderr>) => {
    const scope = scopes.getStore();
    if (!scope) return stderr(...parameters);
    scope.err(String(parameters[0]));
    return true;
  });
  return () => {
    err.mockRestore();
    out.mockRestore();
    clock.mockRestore();
  };
};

const withinCommandBoundary = async <T>(scope: Scope, run: () => Promise<T>) => {
  if (depth++ === 0) release = intercept();
  try {
    return await scopes.run(scope, run);
  } finally {
    if (--depth === 0) release();
  }
};

export const runCommand = (args: readonly string[], out: Sink, err: Sink, clock?: () => number, commandDeadline?: number) =>
  withinCommandBoundary({ clock, out, err }, () => {
    const parsed = v7ExecutorArgsSchema.safeParse(args);
    return commandDeadline === undefined || !parsed.success || parsed.data[0] === 'self-test' ? runExecutorCommand(args)
      : executeV7Participant(parsed.data, commandDeadline);
  });

export const captureCommand = async (args: readonly string[], clock?: () => number, commandDeadline?: number) => {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runCommand(args, (line) => out.push(line), (line) => err.push(line), clock, commandDeadline);
  return { code, out: out.join(''), err: err.join('') };
};
