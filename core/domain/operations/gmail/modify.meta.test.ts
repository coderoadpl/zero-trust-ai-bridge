import { describe, expect, it } from 'vitest';

import { gmailMessagesModifyMeta } from './messages-modify.meta.js';
import { gmailThreadsModifyMeta } from './threads-modify.meta.js';

describe('Gmail modify label schemas', () => {
  it.each([gmailMessagesModifyMeta, gmailThreadsModifyMeta])('routes TRASH and SPAM additions through the high-risk operation for %s', (meta) => {
    expect(meta.input.safeParse({ id: 'id-1', addLabelIds: ['TRASH'] })).toMatchObject({ success: false });
    expect(meta.input.safeParse({ id: 'id-1', addLabelIds: ['SPAM'] })).toMatchObject({ success: false });
    expect(meta.input.safeParse({ id: 'id-1', removeLabelIds: ['TRASH', 'SPAM'] })).toMatchObject({ success: true });
    expect(meta.input.safeParse({ id: 'id-1', addLabelIds: ['Label_123'] })).toMatchObject({ success: true });
  });
});
