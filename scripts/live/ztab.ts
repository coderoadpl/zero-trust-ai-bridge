import { spawn } from 'node:child_process';
import { join } from 'node:path';

import { looseEnvelopeSchema } from '#core/contract/index.js';
import type { AppError } from '#core/domain/index.js';
import type { z } from 'zod';

import { redactDiagnostic } from '../redact-diagnostic.js';

export interface ZtabResult<T> {
  ok: boolean;
  value?: T;
  error?: AppError;
  diagnostic?: string;
}

export interface ZtabRunner {
  run<T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string, echoStderr?: (line: string) => void): Promise<ZtabResult<T>>;
}

export class ZtabFailure extends Error {
  constructor(readonly code: string, message: string) {
    super(redactDiagnostic(message));
  }
}

export const requireZtab = <T>(result: ZtabResult<T>): T => {
  if (result.ok && result.value !== undefined) return result.value;
  throw new ZtabFailure(result.error?.code ?? 'internal', result.error?.message ?? result.diagnostic ?? 'Bridge command failed');
};

export const createZtabRunner = (root: string, env: NodeJS.ProcessEnv = process.env): ZtabRunner => {
  let nextOwnerCall = 0;
  let queued = Promise.resolve();
  const paceOwner = (): Promise<void> => {
    const pending = queued.then(async () => {
      const remaining = nextOwnerCall - Date.now();
      if (remaining > 0) await new Promise<void>((resolve) => { setTimeout(resolve, remaining); });
      nextOwnerCall = Date.now() + 1500;
    });
    queued = pending;
    return pending;
  };
  return {
  run: async <T>(args: readonly string[], schema: z.ZodType<T>, tokenFile?: string, echoStderr?: (line: string) => void): Promise<ZtabResult<T>> => {
    if (tokenFile === undefined) await paceOwner();
    const childEnv = { ...env };
    delete childEnv.ZTAB_TOKEN;
    const invocation = [
      join(root, 'apps/cli/src/main.ts'),
      '--json',
      ...(tokenFile === undefined ? [] : ['--token-file', tokenFile]),
      ...args,
    ];
    return new Promise((resolve) => {
      const child = spawn(join(root, 'node_modules/.bin/tsx'), invocation, { cwd: root, env: childEnv });
      let stdout = '';
      let stderr = '';
      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      child.stdout.on('data', (chunk: string) => { stdout += chunk; });
      child.stderr.on('data', (chunk: string) => {
        stderr += chunk;
        if (echoStderr !== undefined) echoStderr(redactDiagnostic(chunk));
      });
      child.once('error', () => { resolve({ ok: false, diagnostic: 'Could not start bridge CLI' }); });
      child.once('close', () => {
        let raw: unknown;
        try {
          raw = JSON.parse(stdout);
        } catch {
          resolve({ ok: false, diagnostic: redactDiagnostic(stderr || 'Bridge CLI did not return a JSON envelope') });
          return;
        }
        const envelope = looseEnvelopeSchema.safeParse(raw);
        if (!envelope.success) {
          resolve({ ok: false, diagnostic: 'Bridge CLI returned an invalid envelope' });
          return;
        }
        if (!envelope.data.ok) {
          resolve({ ok: false, error: envelope.data.error });
          return;
        }
        const value = schema.safeParse(envelope.data.data);
        resolve(value.success ? { ok: true, value: value.data } : { ok: false, diagnostic: 'Bridge CLI returned an invalid command payload' });
      });
    });
  },
  };
};
