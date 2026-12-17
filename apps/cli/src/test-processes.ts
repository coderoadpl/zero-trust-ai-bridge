import type { ChildProcess } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { setTimeout } from 'node:timers/promises';

import { z } from 'zod';

const isMissing = (cause: unknown, code: string): boolean => cause instanceof Error && 'code' in cause && cause.code === code;

const signalPid = (pid: number, signal: NodeJS.Signals | 0): boolean => {
  try {
    process.kill(pid, signal);
    return true;
  } catch (cause) {
    if (isMissing(cause, 'ESRCH')) return false;
    throw cause;
  }
};

const pidExited = async (pid: number, attempts: number): Promise<boolean> => {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (!signalPid(pid, 0)) return true;
    await setTimeout(10);
  }
  return !signalPid(pid, 0);
};

const stopPid = async (pid: number): Promise<void> => {
  if (!signalPid(pid, 'SIGTERM')) return;
  if (await pidExited(pid, 25)) return;
  signalPid(pid, 'SIGKILL');
  if (!await pidExited(pid, 500)) throw new Error(`Test helper PID ${String(pid)} did not exit`);
};

const isRunning = (child: ChildProcess): boolean => child.exitCode === null && child.signalCode === null;

const children = new Map<ChildProcess, { exited: Promise<void>; closed: Promise<void> }>();
const pidFiles = new Set<string>();

export const testProcesses = {
  track: <T extends ChildProcess>(child: T): T => {
    const closed = new Promise<void>((resolve) => {
      child.once('error', () => { resolve(); });
      child.once('close', () => { resolve(); });
    });
    const exited = new Promise<void>((resolve) => {
      child.once('error', () => { resolve(); });
      child.once('exit', () => { resolve(); });
    });
    children.set(child, { exited, closed });
    return child;
  },
  recordPidFile: (file: string): void => { pidFiles.add(file); },
  stopPid,
  close: async (): Promise<void> => {
    const stopRecorders = async (): Promise<void> => {
      for (const file of pidFiles) {
        let content: string;
        try {
          content = await readFile(file, 'utf8');
        } catch (cause) {
          if (isMissing(cause, 'ENOENT')) continue;
          throw cause;
        }
        for (const line of content.trim().split('\n').filter(Boolean)) await stopPid(z.coerce.number().int().positive().parse(line));
      }
    };
    try {
      await stopRecorders();
      for (const [child, { exited, closed }] of children) {
        if (isRunning(child)) {
          child.kill('SIGTERM');
          await Promise.race([exited, setTimeout(250)]);
          if (isRunning(child)) child.kill('SIGKILL');
        }
        await exited;
        let pipesClosed = false;
        for (let round = 0; round < 20; round += 1) {
          await stopRecorders();
          pipesClosed = await Promise.race([closed.then(() => true), setTimeout(250, false)]);
          if (pipesClosed) break;
        }
        if (!pipesClosed) throw new Error(`Test helper pipes did not close; PID files: ${[...pidFiles].join(', ')}`);
      }
    } finally {
      try {
        await stopRecorders();
      } finally {
        children.clear();
        pidFiles.clear();
      }
    }
  },
};
