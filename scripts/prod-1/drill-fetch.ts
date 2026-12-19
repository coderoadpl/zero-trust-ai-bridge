import { chmod, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Prod1Failure, sha256Hex } from './envelope.js';
import { loadFetchConfig, offNodeTarget } from './off-node-target.js';

const restoreAuthorityEnv = ['ZTAB_MASTER_KEY'] as const;

export interface FetchReport {
  object: string;
  out: string;
  bytes: number;
  envelopeSha256: string;
}

interface FetchArgs {
  config: string;
  object: string;
  out: string;
}

const usage = 'usage: drill-fetch --config <fetch config> --object <name> --out <new file>';

const parseArgs = (argv: readonly string[]): FetchArgs => {
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index] ?? '';
    if (flag === '--') continue;
    if (!['--config', '--object', '--out'].includes(flag)) {
      throw new Prod1Failure(`Unknown option ${flag}; the fetch stage never takes an envelope key, master key or anchor`);
    }
    const value = argv[index + 1];
    if (value === undefined || value.startsWith('--')) throw new Prod1Failure(`${flag} requires a value`);
    values.set(flag, value);
    index += 1;
  }
  const config = values.get('--config');
  const object = values.get('--object');
  const out = values.get('--out');
  if (config === undefined || object === undefined || out === undefined) throw new Prod1Failure(usage);
  return { config, object, out: resolve(out) };
};

export const runDrillFetch = async (
  argv: readonly string[],
  options: { fetcher?: typeof fetch; env?: NodeJS.ProcessEnv } = {},
): Promise<FetchReport> => {
  const env = options.env ?? process.env;
  const held = restoreAuthorityEnv.filter((key) => env[key] !== undefined);
  if (held.length > 0) throw new Prod1Failure(`The fetch stage refuses to run while it holds restore authority (${held.join(', ')})`);
  const args = parseArgs(argv);
  const config = await loadFetchConfig(args.config);
  const envelope = await offNodeTarget(config, options.fetcher ?? fetch).get(args.object);
  try {
    await writeFile(args.out, envelope, { mode: 0o600, flag: 'wx' });
  } catch {
    throw new Prod1Failure('--out must name a new file in an existing directory');
  }
  await chmod(args.out, 0o600);
  return { object: args.object, out: args.out, bytes: envelope.length, envelopeSha256: sha256Hex(envelope) };
};

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.stdout.write(`${JSON.stringify(await runDrillFetch(process.argv.slice(2)))}\n`);
  } catch (cause) {
    process.stderr.write(`drill fetch failed: ${cause instanceof Prod1Failure ? cause.message : 'unexpected error'}\n`);
    process.exitCode = 1;
  }
}
