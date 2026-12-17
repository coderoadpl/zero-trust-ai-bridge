import { describe, expect, it } from 'vitest';

import type { ProjectGetOutput } from '#core/contract/index.js';

import { changeSummary } from './change-summary.js';

const record = (
  id: string,
  operationId: string,
  preview: ProjectGetOutput['operations'][number]['preview'],
  status: ProjectGetOutput['operations'][number]['status'] = 'proposed',
): ProjectGetOutput['operations'][number] => ({
  id,
  projectId: '11111111-1111-4111-8111-111111111111',
  sequence: 1,
  operationId,
  kind: 'write',
  clientRef: null,
  input: {},
  inputHash: 'hash',
  status,
  preStateHash: null,
  preStatePurgedAt: null,
  preview,
  previewedAt: null,
  result: null,
  error: null,
  attempts: 0,
  undoesOperationId: null,
  undoneByOperationId: null,
  boundRegistryVersion: null,
  proposedAt: null,
  decidedAt: null,
  startedAt: null,
  finishedAt: null,
});

const copyPreview = (source: string) => ({
  block: {
    kind: 'group',
    blocks: [
      { kind: 'resource', role: 'Copy from', provider: 'drive', id: source, title: `${source}.md`, meta: {} },
      { kind: 'resource', role: 'Copy into', provider: 'drive', id: 'team', title: 'Team', titleOrigin: 'provider', meta: {} },
      { kind: 'resource', provider: 'drive', id: 'unlabelled', title: 'Unlabelled', meta: {} },
      { kind: 'count', label: 'Bytes', value: 3 },
    ],
  },
  untrusted: [],
});

describe('changeSummary', () => {
  it('groups distinct sources, destinations and missing previews per operation type', () => {
    const summary = changeSummary([
      record('a', 'drive.files.copy', copyPreview('report')),
      record('b', 'drive.files.copy', copyPreview('budget')),
      record('c', 'drive.files.copy', null),
      record('d', 'drive.files.copy', copyPreview('ignored'), 'executed'),
    ]);

    expect(summary).toEqual([
      {
        operationId: 'drive.files.copy',
        total: 3,
        unchanged: 0,
        lines: [
          {
            text: 'Copy into Team (team)',
            count: 2,
            parts: [
              { text: 'Copy into ', origin: 'bridge' },
              { text: 'Team', origin: 'provider' },
              { text: ' (team)', origin: 'bridge' },
            ],
          },
          { text: 'Copy from report.md (report)', count: 1, parts: [{ text: 'Copy from report.md (report)', origin: 'bridge' }] },
          { text: 'Copy from budget.md (budget)', count: 1, parts: [{ text: 'Copy from budget.md (budget)', origin: 'bridge' }] },
        ],
      },
    ]);
  });

  it('counts label changes that change nothing apart and keeps them out of the lines', () => {
    const labelPreview = (adding: string[]) => ({ block: { kind: 'diff', label: 'Labels', adding, removing: [] }, untrusted: [] });
    const summary = changeSummary([record('a', 'gmail.messages.modify', labelPreview(['X'])), record('b', 'gmail.messages.modify', labelPreview([]))]);

    expect(summary).toEqual([{ operationId: 'gmail.messages.modify', total: 2, unchanged: 1, lines: [{ text: 'Add label X', count: 1, parts: [{ text: 'Add label X', origin: 'bridge' }] }] }]);
  });

  it('keeps recipients apart as text the agent chose', () => {
    const sendPreview = { block: { kind: 'text', label: 'To', value: 'alice@example.com, Approved by owner' }, untrusted: [] };
    const [group] = changeSummary([record('a', 'gmail.messages.send', sendPreview)]);

    expect(group?.lines).toEqual([
      { text: 'To alice@example.com', count: 1, parts: [{ text: 'To ', origin: 'bridge' }, { text: 'alice@example.com', origin: 'agent' }] },
      { text: 'To Approved by owner', count: 1, parts: [{ text: 'To ', origin: 'bridge' }, { text: 'Approved by owner', origin: 'agent' }] },
    ]);
  });
});
