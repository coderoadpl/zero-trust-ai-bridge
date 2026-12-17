import { describe, expect, it } from 'vitest';

import { compileGrantConstraints, evaluate, type ConstraintPatternEngine } from '../../constraints.js';
import {
  driveFilesCopyMeta,
  driveFilesCreateMeta,
  driveFilesMoveMeta,
  driveFilesRenameMeta,
  driveFilesReplaceDocContentMeta,
  driveFilesTrashMeta,
  driveFilesUntrashMeta,
  driveFilesUpdateContentMeta,
} from './index.js';
import { DRIVE_SCOPE } from './scopes.js';

const unusedPatternEngine: ConstraintPatternEngine = {
  compile: () => {
    throw new Error('unexpected pattern constraint');
  },
};

describe('Drive metadata operation metadata', () => {
  it('declares create, copy, updateContent, rename, move, trash and untrash with the §3.20 containment and risk classes', () => {
    expect(driveFilesCreateMeta).toMatchObject({
      id: 'drive.files.create',
      readOnly: false,
      reversible: true,
      undoReversible: false,
      idempotent: false,
      riskClass: 'medium',
      scopes: [DRIVE_SCOPE],
      constrainable: [
        { path: 'parentId', absenceWidens: true, containment: { relation: 'drive.parents', self: 'allowed', required: true } },
        { path: 'name' },
        { path: 'mimeType' },
        { path: 'convertTo' },
      ],
    });
    expect(driveFilesCopyMeta).toMatchObject({
      id: 'drive.files.copy',
      readOnly: false,
      reversible: true,
      undoReversible: false,
      idempotent: false,
      riskClass: 'low',
      scopes: [DRIVE_SCOPE],
      constrainable: [
        { path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } },
        { path: 'parentId', absenceWidens: true, containment: { relation: 'drive.parents', self: 'allowed', required: true } },
        { path: 'name' },
      ],
    });
    expect(driveFilesUpdateContentMeta).toMatchObject({
      id: 'drive.files.updateContent',
      readOnly: false,
      reversible: true,
      undoReversible: true,
      idempotent: false,
      riskClass: 'medium',
      scopes: [DRIVE_SCOPE],
      constrainable: [{ path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } }],
    });
    expect(driveFilesReplaceDocContentMeta).toMatchObject({
      id: 'drive.files.replaceDocContent',
      readOnly: false,
      reversible: false,
      idempotent: false,
      riskClass: 'irreversible',
      scopes: [DRIVE_SCOPE],
      constrainable: [
        { path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } },
        { path: 'sourceMimeType' },
      ],
    });
    expect(driveFilesRenameMeta).toMatchObject({
      id: 'drive.files.rename',
      readOnly: false,
      reversible: true,
      undoReversible: true,
      riskClass: 'low',
      scopes: [DRIVE_SCOPE],
      constrainable: [
        { path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } },
        { path: 'name' },
      ],
    });
    expect(driveFilesMoveMeta).toMatchObject({
      id: 'drive.files.move',
      riskClass: 'medium',
      constrainable: [
        { path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } },
        { path: 'newParentId', containment: { relation: 'drive.parents', self: 'allowed', required: true } },
      ],
    });
    expect(driveFilesTrashMeta).toMatchObject({
      id: 'drive.files.trash',
      riskClass: 'high',
      constrainable: [{ path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } }],
    });
    expect(driveFilesUntrashMeta).toMatchObject({
      id: 'drive.files.untrash',
      riskClass: 'medium',
      constrainable: [{ path: 'fileId', containment: { relation: 'drive.parents', self: 'denied', required: true } }],
    });
  });

  it('requires explicit within roots for every containment-required metadata path', () => {
    const result = compileGrantConstraints(
      {
        operationId: 'drive.files.copy',
        constraints: { fileId: { kind: 'within', roots: ['agents'], allowShared: false } },
      },
      { constrainable: [...driveFilesCopyMeta.constrainable] },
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

  it('accepts only one encoded content source for binary content updates', () => {
    expect(driveFilesUpdateContentMeta.input.safeParse({ fileId: 'report-md' }).success).toBe(false);
    expect(driveFilesUpdateContentMeta.input.safeParse({ fileId: 'report-md', content: '' }).success).toBe(true);
    expect(driveFilesUpdateContentMeta.input.safeParse({ fileId: 'report-md', contentBase64: '' }).success).toBe(true);
    expect(driveFilesUpdateContentMeta.input.safeParse({ fileId: 'report-md', content: '', contentBase64: '' }).success).toBe(false);
  });

  it('proves create name is closed-world constrained when present', () => {
    const compiled = compileGrantConstraints(
      {
        operationId: 'drive.files.create',
        constraints: {
          parentId: { kind: 'within', roots: ['agents'], allowShared: false, required: true },
          mimeType: { kind: 'exact', value: 'text/markdown' },
          convertTo: { kind: 'exact', value: 'document' },
        },
      },
      { constrainable: [...driveFilesCreateMeta.constrainable] },
      unusedPatternEngine,
    );

    if (!compiled.ok) throw new Error('expected compiled grant');

    expect(
      evaluate(compiled.value.grant, { constrainable: [...driveFilesCreateMeta.constrainable] }, {
        parentId: 'drafts',
        name: 'proposal.md',
        mimeType: 'text/markdown',
        convertTo: 'document',
      }),
    ).toMatchObject({
      ok: false,
      error: { reason: 'unconstrained_present', path: 'name' },
    });
  });
});
