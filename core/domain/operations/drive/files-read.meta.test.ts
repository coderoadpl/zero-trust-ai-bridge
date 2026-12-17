import { describe, expect, it } from 'vitest';

import { compileGrantConstraints, type ConstraintPatternEngine } from '../../constraints.js';
import {
  driveFilesGetMeta,
  driveFilesListMeta,
  driveFilesReadContentMeta,
} from './index.js';
import { DRIVE_READONLY_SCOPE } from './scopes.js';

const unusedPatternEngine: ConstraintPatternEngine = {
  compile: () => {
    throw new Error('unexpected pattern constraint');
  },
};

describe('Drive read operation metadata', () => {
  it('declares the US-046 Drive read descriptors with containment-required arguments', () => {
    expect(driveFilesListMeta).toMatchObject({
      id: 'drive.files.list',
      readOnly: true,
      scopes: [DRIVE_READONLY_SCOPE],
    });
    expect(driveFilesListMeta.constrainable).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          path: 'parentId',
          absenceWidens: true,
          containment: { relation: 'drive.parents', self: 'allowed', required: true },
        }),
        expect.objectContaining({ path: 'includeTrashed', absenceWidens: true }),
      ]),
    );
    expect(driveFilesGetMeta).toMatchObject({
      id: 'drive.files.get',
      readOnly: true,
      scopes: [DRIVE_READONLY_SCOPE],
      constrainable: [{ path: 'fileId', containment: { relation: 'drive.parents', self: 'allowed', required: true } }],
    });
    expect(driveFilesReadContentMeta).toMatchObject({
      id: 'drive.files.readContent',
      readOnly: true,
      scopes: [DRIVE_READONLY_SCOPE],
      constrainable: [
        { path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } },
        { path: 'exportMimeType' },
      ],
    });
  });

  it('requires an explicit within root for drive.files.list parentId', () => {
    const result = compileGrantConstraints(
      {
        operationId: 'drive.files.list',
        constraints: {
          includeTrashed: { kind: 'exact', value: false, required: true },
        },
      },
      { constrainable: [...driveFilesListMeta.constrainable] },
      unusedPatternEngine,
    );

    expect(result).toMatchObject({
      ok: false,
      error: {
        code: 'validation',
        details: { path: 'parentId', reason: 'containment_required' },
      },
    });
  });
});
