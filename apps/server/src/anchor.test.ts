import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { auditAnchorLine, auditRestoreMarkerLine } from '#core/contract/index.js';
import { ok } from '#core/domain/index.js';
import type { AuditEventPlaintext } from '#core/server/index.js';

import { syncAuditAnchor } from './anchor.js';
import type { AppDeps } from './composition.js';

const event = (seq: number, hash: string): AuditEventPlaintext => ({
  id: `00000000-0000-4000-8000-${String(seq).padStart(12, '0')}`,
  seq,
  at: '2026-09-22T08:00:00.000Z',
  actor: { kind: 'system' },
  action: 'project.created',
  subject: {},
  callKind: null,
  payload: null,
  payloadHash: 'payload',
  prevHash: 'prev',
  hash,
});

const deps = (head: { seq: number; hash: string }, chain: readonly AuditEventPlaintext[]) =>
  ({
    auditHead: head,
    auditEvents: {
      append: () => Promise.reject(new Error('unused')),
      findById: () => Promise.resolve(null),
      findBySeq: (seq: number) => Promise.resolve(chain.find((row) => row.seq === seq) ?? null),
      list: () => Promise.resolve(chain),
      verifyChain: () => Promise.resolve(ok(head)),
    },
  }) satisfies Pick<AppDeps, 'auditEvents' | 'auditHead'>;

const fileIo = (initial: string) => {
  let contents = initial;
  return {
    io: {
      read: () => Promise.resolve(contents),
      append: (_path: string, line: string) => {
        contents += line;
        return Promise.resolve();
      },
    },
    read: () => contents,
  };
};

describe('syncAuditAnchor', () => {
  it('does nothing without an anchor path', async () => {
    const file = fileIo('');

    await syncAuditAnchor(deps({ seq: 3, hash: 'c' }, []), undefined, file.io);

    expect(file.read()).toBe('');
  });

  it('appends the current head when the anchor file is empty or unparsable', async () => {
    const file = fileIo('not json\n');

    await syncAuditAnchor(deps({ seq: 3, hash: 'c' }, [event(3, 'c')]), 'anchor.jsonl', file.io);

    expect(file.read()).toBe('not json\n{"seq":3,"hash":"c"}\n');
  });

  it('appends the current head when the anchored event still matches', async () => {
    const file = fileIo('{"seq":2,"hash":"b"}\n');
    const chain = [event(1, 'a'), event(2, 'b'), event(3, 'c')];

    await syncAuditAnchor(deps({ seq: 3, hash: 'c' }, chain), 'anchor.jsonl', file.io);

    expect(file.read()).toBe('{"seq":2,"hash":"b"}\n{"seq":3,"hash":"c"}\n');
  });

  it('fails boot when the chain was rewritten under an unchanged length', async () => {
    const file = fileIo('{"seq":2,"hash":"b"}\n');
    const rewritten = [event(1, 'a'), event(2, 'rewritten'), event(3, 'also-rewritten')];

    await expect(
      syncAuditAnchor(deps({ seq: 3, hash: 'also-rewritten' }, rewritten), 'anchor.jsonl', file.io),
    ).rejects.toThrow('audit chain head regressed: anchor seq=2 hash=b');
    expect(file.read()).toBe('{"seq":2,"hash":"b"}\n');
  });

  it('fails boot when the chain head regressed below the anchor', async () => {
    const file = fileIo('{"seq":5,"hash":"e"}\n');

    await expect(syncAuditAnchor(deps({ seq: 2, hash: 'b' }, [event(2, 'b')]), 'anchor.jsonl', file.io)).rejects.toThrow(
      'audit chain head regressed: anchor seq=5 hash=e',
    );
  });

  it('reads and appends a real anchor file through the default node adapter', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ztab-anchor-'));
    const path = join(dir, 'audit.anchor');
    try {
      await syncAuditAnchor(deps({ seq: 1, hash: 'a' }, [event(1, 'a')]), path);
      await expect(readFile(path, 'utf8')).resolves.toBe('{"seq":1,"hash":"a"}\n');

      await syncAuditAnchor(deps({ seq: 2, hash: 'b' }, [event(1, 'a'), event(2, 'b')]), path);
      await expect(readFile(path, 'utf8')).resolves.toBe('{"seq":1,"hash":"a"}\n{"seq":2,"hash":"b"}\n');

      await writeFile(path, '{"seq":9,"hash":"future"}\n');
      await expect(syncAuditAnchor(deps({ seq: 2, hash: 'b' }, [event(2, 'b')]), path)).rejects.toThrow(
        'audit chain head regressed',
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('fails boot when the anchored sequence disappeared', async () => {
    const file = fileIo('{"seq":2,"hash":"b"}\n');

    await expect(syncAuditAnchor(deps({ seq: 4, hash: 'd' }, [event(4, 'd')]), 'anchor.jsonl', file.io)).rejects.toThrow(
      'audit chain head regressed',
    );
  });

  it('boots after a forced restore marker followed by the restored head', async () => {
    const restored = { seq: 2, hash: 'b' };
    const marker = auditRestoreMarkerLine({
      kind: 'restore',
      at: '2026-09-22T08:00:00.000Z',
      from: '/backups/one',
      forced: true,
      ...restored,
    });
    const file = fileIo(`${auditAnchorLine({ seq: 5, hash: 'e' })}${marker}${auditAnchorLine(restored)}`);

    await expect(syncAuditAnchor(deps(restored, [event(2, 'b')]), 'anchor.jsonl', file.io)).resolves.toBeUndefined();
    expect(file.read()).toBe(`${auditAnchorLine({ seq: 5, hash: 'e' })}${marker}${auditAnchorLine(restored)}${auditAnchorLine(restored)}`);
  });
});
