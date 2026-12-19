import { appendFile, readFile } from 'node:fs/promises';

import {
  anchorContradicted,
  anchorRegressionMessage,
  auditAnchorLine,
  corruptAuditAnchorMessage,
  firstCorruptAuditAnchorLine,
  parseLastAuditAnchor,
} from '#core/contract/index.js';
import type { AuditVerifyHead, LedgerRepositories } from '#core/server/index.js';

interface AnchorFileIo {
  read: (path: string) => Promise<string>;
  append: (path: string, line: string) => Promise<void>;
}

export const readAuditAnchorFile = async (path: string): Promise<string> => {
  try {
    return await readFile(path, 'utf8');
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'ENOENT') return '';
    throw cause;
  }
};

const nodeAnchorFileIo: AnchorFileIo = {
  read: readAuditAnchorFile,
  append: (path, line) => appendFile(path, line),
};

type AnchorDeps = { auditEvents: Pick<LedgerRepositories['auditEvents'], 'findBySeq'>; auditHead: AuditVerifyHead };

export const assertAuditAnchorHolds = async (
  deps: AnchorDeps,
  path: string | undefined,
  io: Pick<AnchorFileIo, 'read'> = nodeAnchorFileIo,
): Promise<void> => {
  if (path === undefined) return;
  const contents = await io.read(path);
  const corrupt = firstCorruptAuditAnchorLine(contents);
  if (corrupt !== null) throw new Error(corruptAuditAnchorMessage(corrupt));
  const anchor = parseLastAuditAnchor(contents);
  if (anchor !== null && anchor.seq > 0) {
    const anchored = await deps.auditEvents.findBySeq(anchor.seq);
    if (anchorContradicted(anchor, { ...deps.auditHead, hashAtSeq: anchored?.hash ?? null })) {
      throw new Error(anchorRegressionMessage(anchor));
    }
  }
};

export const syncAuditAnchor = async (
  deps: AnchorDeps,
  path: string | undefined,
  io: AnchorFileIo = nodeAnchorFileIo,
): Promise<void> => {
  if (path === undefined) return;
  await assertAuditAnchorHolds(deps, path, io);
  await io.append(path, auditAnchorLine(deps.auditHead));
};
