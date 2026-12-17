import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach } from 'vitest';

import { sha256Hasher } from '#adapters/crypto/hasher.js';
import { serverEnvSchema, type EncryptorPort } from '#core/server/index.js';

import { createDb } from './client.js';
import { releaseLifecycleRepositorySuite, releaseProfileRepositorySuite, releaseRepositorySuite } from './release-repository-suite.js';
import { repositorySuite, secretRepositorySuite } from './repository-suite.js';

const tempDirs: string[] = [];
const masterKey = Buffer.alloc(32).toString('base64');

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const openPglite = async (encryptor: EncryptorPort) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ztab-repository-'));
  tempDirs.push(dataDir);
  return createDb(serverEnvSchema.parse({ ZTAB_MASTER_KEY: masterKey, ZTAB_DB_PATH: dataDir }), encryptor, sha256Hasher);
};

repositorySuite('PGlite', openPglite);
secretRepositorySuite('PGlite', openPglite);
releaseRepositorySuite('PGlite', openPglite);
releaseProfileRepositorySuite('PGlite', openPglite);
releaseLifecycleRepositorySuite('PGlite', openPglite);
