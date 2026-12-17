import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { CLI_BUNDLE_FILE, CLI_BUNDLE_MANIFEST_FILE, cliBundleManifestSchema } from '#core/contract/index.js';
import { err, ok, validation, type AppError, type Result } from '#core/domain/index.js';

export interface CliBundle {
  body: Uint8Array<ArrayBuffer>;
  sha256: string;
}

const errorCode = (cause: unknown): string => (cause instanceof Error && 'code' in cause && typeof cause.code === 'string' ? cause.code : 'unknown');

const rebuildRemedy = 'rebuild it with pnpm run build:cli for this commit, or remove the directory to serve no bundle';

const readManifest = async (dir: string): Promise<Result<{ commit: string; sha256: string }, AppError>> => {
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(join(dir, CLI_BUNDLE_MANIFEST_FILE), 'utf8'));
  } catch {
    return err(validation(`The CLI bundle in ${dir} has no readable ${CLI_BUNDLE_MANIFEST_FILE}; it is not served`, { remedy: rebuildRemedy }));
  }
  const parsed = cliBundleManifestSchema.safeParse(raw);
  return parsed.success ? ok(parsed.data) : err(validation(`The CLI bundle manifest in ${dir} is malformed; the bundle is not served`, { remedy: rebuildRemedy }));
};

export const loadCliBundle = async (dir: string, commit: string): Promise<Result<CliBundle | null, AppError>> => {
  let body: Uint8Array<ArrayBuffer>;
  try {
    body = new Uint8Array(await readFile(join(dir, CLI_BUNDLE_FILE)));
  } catch (cause) {
    if (errorCode(cause) === 'ENOENT') return ok(null);
    return err(validation(`The CLI bundle in ${dir} cannot be read; it is not served`, { reason: errorCode(cause), remedy: rebuildRemedy }));
  }
  const manifest = await readManifest(dir);
  if (!manifest.ok) return manifest;
  if (manifest.value.commit !== commit) {
    return err(validation(`The CLI bundle in ${dir} was built for commit ${manifest.value.commit}, but this server runs ${commit}; it is not served`, { remedy: rebuildRemedy }));
  }
  const sha256 = createHash('sha256').update(body).digest('hex');
  if (sha256 !== manifest.value.sha256) {
    return err(validation(`The CLI bundle in ${dir} does not match the digest in its manifest; it is not served`, { remedy: rebuildRemedy }));
  }
  return ok({ body, sha256 });
};
