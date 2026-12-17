import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  projectCreateOutputSchema,
  projectGetOutputSchema,
  projectOperationProposeOutputSchema,
} from '#core/contract/index.js';
import { err, ok, rateLimited } from '#core/domain/index.js';

import { Bridge, envelopeData, unwrap, type CliRun } from './harness.js';

let bridge: Bridge;

const succeeded = (run: CliRun): unknown => {
  expect({ code: run.code, stdout: run.stdout }).toEqual({ code: 0, stdout: run.stdout });
  return envelopeData(run);
};

const issueModifier = async (requestsPerMinute: number, mode: 'auto' | 'approval'): Promise<string> =>
  unwrap(
    await bridge.owner.credentialIssue({
      name: `modifier ${mode}`,
      connectionId: bridge.connection,
      executionMode: mode,
      grants: [{ operationId: 'gmail.messages.modify', constraints: {} }],
      rateLimit: { requestsPerMinute },
    }),
  ).token;

beforeEach(async () => {
  bridge = await Bridge.start();
});

afterEach(async () => {
  await bridge.close();
});

describe('e2e/agent CLI commands', () => {
  it('proposes a 400-line JSONL batch in one request and replays it idempotently', async () => {
    const token = await issueModifier(3, 'approval');
    const dir = await mkdtemp(join(tmpdir(), 'ztab-e2e-agent-cli-'));
    try {
      const created = projectCreateOutputSchema.parse(
        succeeded(await bridge.cli(['project', 'create', '--name', 'bulk triage'], token)),
      );
      const batchFile = join(dir, 'batch.jsonl');
      await writeFile(
        batchFile,
        Array.from({ length: 400 }, (_value, index) =>
          JSON.stringify({
            input: { id: 'msg-1', addLabelIds: ['STARRED'] },
            clientRef: `bulk-${String(index).padStart(3, '0')}`,
          }),
        ).join('\n'),
      );

      const first = projectOperationProposeOutputSchema.parse(
        succeeded(
          await bridge.cli(
            ['op', 'propose', 'gmail.messages.modify', '--project', created.project.id, '--batch', batchFile],
            token,
          ),
        ),
      );
      const replay = projectOperationProposeOutputSchema.parse(
        succeeded(
          await bridge.cli(
            ['op', 'propose', 'gmail.messages.modify', '--project', created.project.id, '--batch', batchFile],
            token,
          ),
        ),
      );

      expect(first.records).toHaveLength(400);
      expect(first.items).toHaveLength(400);
      expect(first.items?.every((item) => item.created)).toBe(true);
      expect(replay.records).toHaveLength(400);
      expect(replay.items?.every((item) => !item.created)).toBe(true);
      expect(unwrap(await bridge.owner.projectGet(created.project.id)).operations).toHaveLength(400);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 90_000);

  it('accepts --input-file and polls submit --wait to a terminal project status', async () => {
    const token = await issueModifier(20, 'auto');
    const dir = await mkdtemp(join(tmpdir(), 'ztab-e2e-agent-cli-wait-'));
    try {
      const inputFile = join(dir, 'modify.json');
      await writeFile(inputFile, '{"id":"msg-2","addLabelIds":["STARRED"]}\n');
      const created = projectCreateOutputSchema.parse(
        succeeded(await bridge.cli(['project', 'create', '--name', 'waited triage'], token)),
      );

      succeeded(
        await bridge.cli(
          ['op', 'propose', 'gmail.messages.modify', '--project', created.project.id, '--input-file', inputFile],
          token,
        ),
      );
      const waited = projectGetOutputSchema.parse(
        succeeded(await bridge.cli(['project', 'submit', created.project.id, '--wait', '--wait-timeout', '5'], token)),
      );

      expect(waited.project.status).toBe('executed');
      expect(bridge.gmail.labelsForMessage('msg-2')).toContain('STARRED');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('keeps polling submit --wait after transient rate-limited project reads', async () => {
    const token = await issueModifier(3, 'auto');
    const created = projectCreateOutputSchema.parse(
      succeeded(await bridge.cli(['project', 'create', '--name', 'rate limited wait'], token)),
    );
    succeeded(
      await bridge.cli(
        [
          'op',
          'propose',
          'gmail.messages.modify',
          '--project',
          created.project.id,
          '--input',
          '{"id":"msg-2","addLabelIds":["STARRED"]}',
        ],
        token,
      ),
    );
    const originalConsume = bridge.app.rateLimits.consumeInboundRequest;
    let consumed = 0;
    bridge.app.rateLimits.consumeInboundRequest = () => {
      consumed += 1;
      return Promise.resolve(consumed === 2 || consumed === 3 ? err(rateLimited()) : ok(undefined));
    };
    try {
      const waited = projectGetOutputSchema.parse(
        succeeded(await bridge.cli(['project', 'submit', created.project.id, '--wait', '--wait-timeout', '5'], token)),
      );

      expect(waited.project.status).toBe('executed');
      expect(consumed).toBeGreaterThanOrEqual(4);
    } finally {
      bridge.app.rateLimits.consumeInboundRequest = originalConsume;
    }
  });
});
