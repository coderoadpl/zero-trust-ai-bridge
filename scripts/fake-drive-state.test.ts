import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { armTrigger, moveItem, readItem, seedTree } from './fake-drive-state.js';

describe('fake Drive state helpers', () => {
  it('seeds, mutates, reads and arms the file-backed fake Drive tree', async () => {
    const dataDir = await mkdtemp(join(tmpdir(), 'ztab-fake-drive-script-'));
    try {
      const stateFile = join(dataDir, 'drive-state.json');

      const seeded = await seedTree(stateFile);
      expect(seeded.files.map((file) => file.id)).toEqual(expect.arrayContaining(['agents', 'report-md', 'native-doc']));
      await expect(moveItem(stateFile, 'draft-x', 'outside')).resolves.toMatchObject({
        id: 'draft-x',
        parents: ['outside'],
      });
      await expect(readItem(stateFile, 'draft-x')).resolves.toMatchObject({ parents: ['outside'] });
      await expect(
        armTrigger(stateFile, {
          after: { method: 'uploadContent', fileId: 'report-md' },
          then: { trash: { id: 'draft-x' } },
        }),
      ).resolves.toMatchObject({
        triggers: [
          {
            after: { method: 'uploadContent', fileId: 'report-md' },
            then: { trash: { id: 'draft-x' } },
          },
        ],
      });
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  });
});
