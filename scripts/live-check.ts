import { rename, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { z } from 'zod';

import { LiveEngine, KitStop, type EngineDeps } from './live/engine.js';
import { createZtabRunner } from './live/ztab.js';
import { dryRun, flagsSchema, plan } from './live/plan.js';
import { terminalPrompt } from './live/prompt.js';
import { renderReport } from './live/report.js';
import { loadState, saveState, statePath, transition } from './live/state.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const optionsSchema = z.object({
  execute: z.boolean(), report: z.boolean(), teardown: z.boolean(), newRun: z.boolean(), phase: z.enum(['expiry']).optional(),
  skip: z.string().optional(), flags: flagsSchema,
});

const parseOptions = (argv: readonly string[]): z.output<typeof optionsSchema> => {
  const options: { execute: boolean; report: boolean; teardown: boolean; newRun: boolean; flags: z.input<typeof flagsSchema>; phase: 'expiry' | undefined; skip: string | undefined } = {
    execute: false, report: false, teardown: false, newRun: false,
    flags: { withDocReplace: false, withSharing: false, withDriveFile: false, withRevocation: false, keepWorkspace: false, draftOnly: false },
    phase: undefined, skip: undefined,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--execute') options.execute = true;
    else if (arg === '--new-run') options.newRun = true;
    else if (arg === '--report') options.report = true;
    else if (arg === '--teardown') options.teardown = true;
    else if (arg === '--with-doc-replace') options.flags.withDocReplace = true;
    else if (arg === '--with-sharing') options.flags.withSharing = true;
    else if (arg === '--with-drive-file') options.flags.withDriveFile = true;
    else if (arg === '--with-revocation') options.flags.withRevocation = true;
    else if (arg === '--keep-workspace') options.flags.keepWorkspace = true;
    else if (arg === '--draft-only') options.flags.draftOnly = true;
    else if (arg === '--phase' && argv[index + 1] === 'expiry') { options.phase = 'expiry'; index += 1; }
    else if (arg === '--skip' && argv[index + 1] !== undefined) { options.skip = argv[index + 1]; index += 1; }
    else throw new KitStop(3, `Unknown option: ${arg ?? '<empty>'}`);
  }
  return optionsSchema.parse(options);
};

export const main = async (argv: readonly string[], deps: EngineDeps): Promise<number> => {
  try {
    const options = parseOptions(argv);
    let prior = await loadState(deps.repoRoot);
    if (options.newRun) {
      if (!options.execute || options.teardown || options.phase !== undefined || options.skip !== undefined) throw new KitStop(3, '--new-run requires --execute');
      if (prior !== null && prior.steps.T1?.status !== 'done') throw new KitStop(3, 'Teardown must complete before --new-run');
      if (prior !== null) await rename(statePath(deps.repoRoot), join(deps.repoRoot, '.live-check', `state-${prior.runId}.json`));
      prior = null;
    }
    if (!options.execute && !options.report && !options.teardown && options.phase === undefined && options.skip === undefined) {
      deps.prompt.show(dryRun(plan(prior?.flags ?? options.flags), Object.fromEntries(Object.entries(prior?.steps ?? {}).map(([id, step]) => [id, step.status]))));
      return 0;
    }
    if (options.report) {
      if (prior === null) throw new KitStop(3, 'No live-test state to report');
      await writeFile(join(deps.repoRoot, 'docs', `live-results-${prior.startedAt.slice(0, 10)}.md`), renderReport(prior));
      return 0;
    }
    if ((options.teardown || options.phase !== undefined || options.skip !== undefined) && prior === null) throw new KitStop(3, 'No live-test state to resume');
    if (prior !== null && options.execute && !options.newRun && Object.values(options.flags).some(Boolean) && JSON.stringify(options.flags) !== JSON.stringify(prior.flags)) {
      throw new KitStop(3, 'Resume flags differ from the saved run; use the original flags');
    }
    if (options.skip !== undefined && prior !== null) {
      if (!plan(prior.flags).some((item) => item.id === options.skip)) throw new KitStop(3, `Unknown step: ${options.skip}`);
      if (['P0', 'G8', 'D7e', 'T1'].includes(options.skip)) throw new KitStop(3, `Cannot skip required safety step ${options.skip}`);
      if (prior.steps[options.skip]?.status === 'done') throw new KitStop(3, `Step ${options.skip} has already completed`);
      await saveState(deps.repoRoot, transition(prior, options.skip, 'skipped', deps.now()));
    }
    if (options.teardown && prior?.flags.keepWorkspace === true && !options.flags.keepWorkspace) {
      await saveState(deps.repoRoot, {
        ...prior,
        flags: { ...prior.flags, keepWorkspace: false },
        steps: { ...prior.steps, T1: { status: 'pending', attempt: prior.steps.T1?.attempt ?? 1, observations: prior.steps.T1?.observations ?? {} } },
      });
    }
    const engine = await LiveEngine.open(deps, options.flags);
    if (options.teardown) await engine.teardown();
    else if (options.phase === 'expiry') await engine.expiry();
    else if (options.execute) await engine.execute();
    return 0;
  } catch (error) {
    if (error instanceof KitStop) {
      if (error.exitCode === 2 || error.exitCode === 4) {
        const state = await loadState(deps.repoRoot);
        if (state !== null) {
          const active = Object.entries(state.steps).reverse().find(([, step]) => step.status === 'in_progress');
          if (active !== undefined) await saveState(deps.repoRoot, transition(state, active[0], 'failed', deps.now()));
        }
      }
      deps.prompt.show(error.message);
      return error.exitCode;
    }
    deps.prompt.show('The live kit stopped on an internal error. State was left for inspection.');
    return 4;
  }
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const exit = await main(process.argv.slice(2), {
    ztab: createZtabRunner(root), prompt: terminalPrompt(), repoRoot: root, now: () => new Date().toISOString(),
  });
  process.exitCode = exit;
}
