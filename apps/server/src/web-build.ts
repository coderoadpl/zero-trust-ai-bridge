import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import type { PublicBasePath } from '#core/contract/index.js';
import { err, ok, validation, type AppError, type Result } from '#core/domain/index.js';

const assetPrefix = (indexHtml: string): string | null =>
  /(?:src|href)="((?:\/[a-z0-9-]+)*)\/assets\//u.exec(indexHtml)?.[1] ?? null;

export const webBuildMatchesBasePath = (indexHtml: string | null, publicBasePath: PublicBasePath): Result<void, AppError> => {
  const prefix = indexHtml === null ? null : assetPrefix(indexHtml);
  if (prefix === null || prefix === publicBasePath) return ok(undefined);
  return err(
    validation(
      `The web build serves its assets under "${prefix}/" but ZTAB_PUBLIC_BASE_PATH is "${publicBasePath}"; rebuild the web app for this base path or set the variable to the one it was built for`,
    ),
  );
};

export const readWebIndex = async (webDistDir: string): Promise<string | null> => {
  try {
    return await readFile(join(webDistDir, 'index.html'), 'utf8');
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'ENOENT') return null;
    throw cause;
  }
};
