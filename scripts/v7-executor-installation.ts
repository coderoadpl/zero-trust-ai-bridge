import { z } from 'zod';

const service = 'ztab-v7-executor';
const base = '/opt/ztab-v7';
const device = `${base}/executor/ztab-v7-device.mjs`;
const step = `${base}/executor/ztab-v7-executor-step.mjs`;
const node = `${base}/node/bin/node`;
const settings = '/etc/ztab-v7/executor.json';
const state = `/var/lib/${service}`;
export const executorUnit = `${service}.service`;
export const executorUser = service;
export const executorPaths = { base, device, step, node, settings, state };
const invocation = z.string().regex(/^[0-9a-f]{32}$/u).refine((value) => /[1-9a-f]/u.test(value));
const properties = z.object({ User: z.literal(service), Group: z.literal(service), Result: z.literal('success'),
  ExecMainStatus: z.literal('0'), Type: z.literal('oneshot'), ExecMainStartTimestampMonotonic: z.string().regex(/^[1-9][0-9]{0,20}$/u), ExecStart: z.string() });

export const verifyExecutorInvocation = (output: string) => {
  const values = properties.parse(Object.fromEntries(output.trim().split('\n').map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])));
  const command = `${node} --tls-min-v1.3 ${step} ${settings} ${state}`;
  if (!values.ExecStart.includes(`; argv[]=${command} ;`)) throw new Error('unexpected installed executor command');
  return BigInt(values.ExecMainStartTimestampMonotonic);
};

export const verifyExecutorJournal = (output: string, started: bigint, uid: number) => {
  const row = z.object({ _SYSTEMD_UNIT: z.literal(executorUnit), _SYSTEMD_INVOCATION_ID: invocation, __MONOTONIC_TIMESTAMP: z.string().regex(/^[1-9][0-9]{0,20}$/u).transform(BigInt),
    _UID: z.literal(String(z.int().positive().parse(uid))), MESSAGE: z.literal('deliveries=0') });
  const matches = output.trim().split('\n').filter((line) => {
    if (!line) return false;
    const parsed = row.safeParse(JSON.parse(line));
    return parsed.success && parsed.data.__MONOTONIC_TIMESTAMP >= started;
  });
  if (matches.length !== 1) throw new Error('installed executor did not confirm one empty poll under its own UID');
};
