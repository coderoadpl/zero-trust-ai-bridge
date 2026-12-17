import { createHash, randomUUID } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import { API_PATHS, CLI_BUNDLE_FILE, cliBundleManifestSchema } from '#core/contract/index.js';

const limit = 12 * 1024 * 1024;
const envelope = z.object({ ok: z.literal(true), data: cliBundleManifestSchema });

export const updateTrialA1Client = async (origin: string, directory: string) => {
  const options = { redirect: 'error' as const, signal: AbortSignal.timeout(10_000) };
  const manifest = await fetch(`${origin}${API_PATHS.cliBundleManifest}`, options);
  if (!manifest.ok) throw new Error('A1 release manifest unavailable');
  const { data: { sha256 } } = envelope.parse(await manifest.json());
  const bundle = await fetch(`${origin}${API_PATHS.cliBundle}`, options);
  if (!bundle.ok || !bundle.body) throw new Error('A1 release bundle unavailable');
  const reader = bundle.body.getReader();
  const digest = createHash('sha256');
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      length += next.value.byteLength;
      if (length > limit) throw new Error('A1 release bundle too large');
      chunks.push(next.value);
      digest.update(next.value);
    }
  } finally { await reader.cancel(); reader.releaseLock(); }
  if (digest.digest('hex') !== sha256) throw new Error('A1 release SHA-256 mismatch');
  const executable = join(directory, CLI_BUNDLE_FILE);
  const candidate = join(directory, `.candidate-${randomUUID()}.mjs`);
  await writeFile(candidate, Buffer.concat(chunks), { flag: 'wx', mode: 0o700 });
  try { await rename(candidate, executable); } finally { await rm(candidate, { force: true }); }
  if (createHash('sha256').update(await readFile(executable)).digest('hex') !== sha256) throw new Error('A1 update readback failed');
  return { executable, sha256 };
};
