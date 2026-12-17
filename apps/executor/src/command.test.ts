import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { describe, expect, it, vi } from 'vitest';

import { runExecutorCommand } from './command.ts';
import * as composition from './composition.ts';

const main = fileURLToPath(new URL('./main.ts', import.meta.url));
const launch = (args: string[]) => spawnSync(process.execPath, [main, ...args], { encoding: 'utf8', timeout: 5000 });

const callCommand = async (args: string[]) => {
  const out = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  const err = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
  try {
    const code = await runExecutorCommand(args);
    return { code, out: out.mock.calls.map(([line]) => line), err: err.mock.calls.map(([line]) => line) };
  } finally {
    err.mockRestore();
    out.mockRestore();
  }
};

describe('offline executor CLI', () => {
  it('exits promptly after exercising the cryptographic self-test and emits only fixed status', async () => {
    const result = await callCommand(['self-test']);
    expect(result.code).toBe(0);
    expect(result.out).toEqual(['executor self-test: PASS\n']);
    expect(result.err).toEqual([]);
    const child = launch(['self-test']);
    expect({ code: child.status, out: child.stdout, err: child.stderr }).toEqual({ code: 0, out: 'executor self-test: PASS\n', err: '' });
  });

  it('does not echo malformed arguments on either output stream', async () => {
    const child = launch(['self-test', 'synthetic-extra-argument']);
    expect({ code: child.status, out: child.stdout, err: child.stderr }).toEqual({ code: 2, out: '', err: 'Usage: executor self-test|propose|prove|accept|accept-chain|open|pin-static|checkpoint|backup|verify-backup|restore|intent|resume-intent|receive-intent|receive-review|receive-decision|receive-receipt|receipt-status|receipt-outbox\n' });
    const result = await callCommand([]);
    expect(result.code).toBe(2);
    expect(result.out).toEqual([]);
    expect(result.err).toEqual(['Usage: executor self-test|propose|prove|accept|accept-chain|open|pin-static|checkpoint|backup|verify-backup|restore|intent|resume-intent|receive-intent|receive-review|receive-decision|receive-receipt|receipt-status|receipt-outbox\n']);
  });

  it('reports both failed invariants and implementation errors without exporting their details', async () => {
    const test = vi.spyOn(composition, 'runExecutorSelfTest');
    test.mockResolvedValueOnce(false).mockRejectedValueOnce(new Error('synthetic-private-exception'));
    try {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const result = await callCommand(['self-test']);
        expect(result.code).toBe(10);
        expect(result.out).toEqual([]);
        expect(result.err).toEqual(['executor self-test: FAIL\n']);
      }
    } finally {
      test.mockRestore();
    }
  });
});
