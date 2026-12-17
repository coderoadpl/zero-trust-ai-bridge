import { randomUUID } from 'node:crypto';
import { chmod, mkdir, open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';

import { z } from 'zod';

import { flagsSchema } from './plan.js';

const stepSchema = z.object({
  status: z.enum(['pending', 'in_progress', 'done', 'skipped', 'failed']),
  startedAt: z.iso.datetime().optional(),
  finishedAt: z.iso.datetime().optional(),
  projectId: z.string().optional(),
  operationId: z.string().optional(),
  attempt: z.number().int().positive().default(1),
  observations: z.record(z.string(), z.unknown()).default({}),
}).strict();

export const stateSchema = z.object({
  schemaVersion: z.literal(1),
  runId: z.uuid(),
  startedAt: z.iso.datetime(),
  flags: flagsSchema,
  publishingStatus: z.enum(['testing', 'production']).optional(),
  testingSince: z.iso.datetime().optional(),
  accountEmail: z.email().optional(),
  backupManifest: z.string().optional(),
  bridgeVersion: z.string().optional(),
  bridgeSha: z.string().optional(),
  connections: z.record(z.string(), z.string()).default({}),
  credentials: z.record(z.string(), z.string()).default({}),
  credentialExpiresAt: z.record(z.string(), z.iso.datetime()).default({}),
  dummyIds: z.string().array().default([]),
  activeCredentialName: z.string().optional(),
  resources: z.record(z.string(), z.string()).default({}),
  steps: z.record(z.string(), stepSchema).default({}),
  observations: z.record(z.string(), z.unknown()).default({}),
}).strict();

export type LiveState = z.output<typeof stateSchema>;
export type LiveStepState = z.output<typeof stepSchema>;

export const newState = (flags: LiveState['flags'], now: string): LiveState => stateSchema.parse({
  schemaVersion: 1, runId: randomUUID(), startedAt: now, flags,
});

export const statePath = (root: string): string => join(root, '.live-check', 'state.json');
export const tokenPath = (root: string): string => join(root, '.live-check', 'agent-token');

export const loadState = async (root: string): Promise<LiveState | null> => {
  try {
    return stateSchema.parse(JSON.parse(await readFile(statePath(root), 'utf8')));
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return null;
    throw error;
  }
};

export const savePrivate = async (path: string, content: string): Promise<void> => {
  const directory = dirname(path);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await chmod(directory, 0o700);
  const temporary = `${path}.${randomUUID()}.tmp`;
  const file = await open(temporary, 'wx', 0o600);
  try {
    await file.writeFile(content);
    await file.sync();
    await file.close();
    await rename(temporary, path);
  } catch (error) {
    await file.close().catch(() => {});
    await unlink(temporary).catch(() => {});
    throw error;
  }
};

export const saveState = async (root: string, state: LiveState): Promise<void> => {
  await savePrivate(statePath(root), `${JSON.stringify(stateSchema.parse(state), null, 2)}\n`);
};

export const transition = (state: LiveState, id: string, status: LiveStepState['status'], now: string): LiveState => {
  const previous = state.steps[id];
  const next: LiveStepState = {
    status,
    observations: previous?.observations ?? {},
    ...(previous?.projectId === undefined ? {} : { projectId: previous.projectId }),
    ...(previous?.operationId === undefined ? {} : { operationId: previous.operationId }),
    attempt: previous?.attempt ?? 1,
    ...(previous?.startedAt === undefined && status !== 'in_progress' ? {} : { startedAt: previous?.startedAt ?? now }),
    ...(['done', 'skipped', 'failed'].includes(status) ? { finishedAt: now } : {}),
  };
  return { ...state, steps: { ...state.steps, [id]: next } };
};

export const reconcileAction = (
  step: LiveStepState,
  ledgerStatus: string | null,
  nonIdempotent: boolean,
): 'repeat' | 'inspect' | 'complete' => {
  if (step.status === 'done' || step.status === 'skipped') return 'complete';
  if (step.status !== 'in_progress') return 'repeat';
  if (ledgerStatus === 'executed' || ledgerStatus === 'undone') return 'complete';
  if (nonIdempotent && ledgerStatus !== null && ledgerStatus !== 'proposed') return 'inspect';
  return 'repeat';
};
