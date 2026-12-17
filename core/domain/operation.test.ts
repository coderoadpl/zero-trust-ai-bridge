import { describe, expect, it } from 'vitest';

import { operationPreviewSchema, PREVIEW_BLOCK_KINDS } from './operation.js';

const providerWords = ['gmail', 'google', 'drive', 'message', 'label', 'thread', 'draft', 'mail'];

describe('PreviewBlock', () => {
  it('uses provider-neutral render primitive kinds', () => {
    expect(PREVIEW_BLOCK_KINDS).toEqual(['resource', 'diff', 'count', 'text', 'unavailable', 'group']);
    for (const word of providerWords) {
      expect(PREVIEW_BLOCK_KINDS.some((kind) => kind.includes(word))).toBe(false);
    }
  });

  it('carries no markup or free-form document kind', () => {
    for (const kind of ['html', 'markdown', 'raw', 'untrusted']) {
      expect(PREVIEW_BLOCK_KINDS).not.toContain(kind);
    }
  });
});

describe('operationPreviewSchema', () => {
  it('accepts a rendered block beside its untrusted agent text', () => {
    expect(
      operationPreviewSchema.parse({
        block: {
          kind: 'group',
          blocks: [
            {
              kind: 'resource',
              provider: 'gmail',
              id: 'msg-1',
              title: 'Subject',
              titleOrigin: 'provider',
              meta: { from: 'sender@example.com' },
              metaOrigin: 'provider',
            },
            { kind: 'count', label: 'Messages', value: 2 },
          ],
        },
        untrusted: [{ label: 'Subject', value: 'URGENT' }],
      }),
    ).toMatchObject({ block: { kind: 'group' }, untrusted: [{ label: 'Subject' }] });
  });

  it('rejects a preview that hides agent text inside the block union or drops the lane', () => {
    expect(operationPreviewSchema.safeParse({ block: { kind: 'untrusted', label: 'a', value: 'b' }, untrusted: [] }).success).toBe(
      false,
    );
    expect(operationPreviewSchema.safeParse({ block: { kind: 'count', label: 'Messages', value: 2 } }).success).toBe(false);
    expect(operationPreviewSchema.safeParse({ kind: 'count', label: 'Messages', value: 2 }).success).toBe(false);
  });

  it('bounds multiline text blocks', () => {
    expect(operationPreviewSchema.safeParse({ block: { kind: 'text', label: 'Body', value: 'x'.repeat(20_001) }, untrusted: [] }).success).toBe(
      false,
    );
  });
});
