import { writeFileSync } from 'node:fs';
import { lstat, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import { v7FixturePeerName } from '#core/contract/v7-scoped-read.ts';
import { v7CanonicalBytes } from '#core/contract/v7-wire.ts';

import { createV7FixtureAuthority, startV7FixtureProvider } from './v7-fixture-provider.ts';

const run = async () => {
  const [directory, input] = z.tuple([z.string().min(1), z.string().min(1)]).parse(process.argv.slice(2));
  const [folder, seed] = await Promise.all([lstat(directory), lstat(input)]);
  if (!folder.isDirectory() || !seed.isFile() || (folder.mode & 0o077) !== 0 || (seed.mode & 0o077) !== 0) throw new Error('fixture paths must be private');
  const sentinel = z.string().regex(/^synthetic-v7-[0-9a-f]{48}$/u).parse(await readFile(input, 'utf8'));
  let reads = 0;
  let unexpected = 0;
  const observed = join(directory, 'observed');
  const observation = () => `PROVIDER_READS=${reads} PROVIDER_UNEXPECTED=${unexpected}\n`;
  await writeFile(observed, observation(), { mode: 0o600, flag: 'wx' });
  const authority = await createV7FixtureAuthority(join(directory, 'ca'));
  const leaf = await authority.leaf('intended');
  const provider = await startV7FixtureProvider(leaf, (req, res) => {
    const matches = req.headers.authorization === `Bearer ${sentinel}` && req.headers.host === v7FixturePeerName &&
      req.method === 'GET' && req.url === '/v7/metric';
    if (matches) reads++;
    else unexpected++;
    res.writeHead(matches ? 200 : 403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'healthy', count: 37, reflected: req.headers.authorization, private: 'private fixture detail' }));
    writeFileSync(observed, observation());
    process.stdout.write(observation());
  });
  process.once('SIGTERM', () => { void provider.close(); });
  await writeFile(join(directory, 'peer.json'), v7CanonicalBytes(provider.peer), { mode: 0o600, flag: 'wx' });
};

await run().catch(() => { process.stderr.write('fixture: refused\n'); process.exit(1); });
