import { lstat, readFile } from 'node:fs/promises';
import { createServer } from 'node:http';

import { z } from 'zod';

import { createA1Fixture } from './v7-a1-https-fixture.ts';
import { v7TrialHostExcluding } from './v7-trial-manifest.ts';

try {
  const trialHost = v7TrialHostExcluding(process.env.ZTAB_A1_HOST);
  const [host, valueFile] = z.tuple([trialHost, z.string().min(1)]).parse(process.argv.slice(2));
  const stat = await lstat(valueFile);
  if (!stat.isFile() || (stat.mode & 0o777) !== 0o600 || stat.uid !== process.getuid?.()) throw new Error('invalid fixture token file');
  const token = z.string().regex(/^[a-f0-9]{64}$/u).parse((await readFile(valueFile, 'utf8')).trimEnd());
  const server = createServer(createA1Fixture(host, token));
  server.once('error', () => { process.stderr.write('A1 fixture listener refused\n'); process.exitCode = 1; });
  server.listen(9473, '127.0.0.1', () => { process.stdout.write('A1_FIXTURE_LOOPBACK=READY\n'); });
} catch {
  process.stderr.write('A1 fixture refused\n');
  process.exitCode = 1;
}
