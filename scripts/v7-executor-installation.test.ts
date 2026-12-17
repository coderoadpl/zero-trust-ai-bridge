import { readFileSync } from 'node:fs';

import { expect, it } from 'vitest';

import { executorUnit, verifyExecutorInvocation, verifyExecutorJournal } from './v7-executor-installation.ts';

const unit = readFileSync(new URL('../ops/systemd/ztab-v7-executor.service', import.meta.url), 'utf8');
const start = /^ExecStart=(.+)$/mu.exec(unit)?.[1];
const id = 'a'.repeat(32);
const started = 1000n;
const snapshot = `User=ztab-v7-executor\nGroup=ztab-v7-executor\nType=oneshot\nResult=success\nExecMainStatus=0\nExecMainStartTimestampMonotonic=${started}\nExecStart={ path=/opt/ztab-v7/node/bin/node ; argv[]=${start} ; ignore_errors=no }\n`;

it('requires the real installed command, successful oneshot and private systemd user', () => {
  expect(verifyExecutorInvocation(snapshot)).toBe(started);
  for (const wrong of [snapshot.replace('User=ztab-v7-executor', 'User=builder'), snapshot.replace('ExecMainStatus=0', 'ExecMainStatus=1'),
    snapshot.replace('ztab-v7-executor-step.mjs', 'builder-step.mjs'), snapshot.replace(' ; ignore_errors', ' /opt/ztab-v7/executor/ztab-v7-device.mjs ; ignore_errors'), snapshot.replace('Monotonic=1000', 'Monotonic=0')]) {
    expect(() => verifyExecutorInvocation(wrong)).toThrow();
  }
});

it('does not count the builder, an earlier invocation or a failed poll as an installed executor cycle', () => {
  const proof = { _SYSTEMD_UNIT: executorUnit, _SYSTEMD_INVOCATION_ID: id, _UID: '974', __MONOTONIC_TIMESTAMP: '1001', MESSAGE: 'deliveries=0' };
  expect(() => { verifyExecutorJournal(JSON.stringify(proof), started, 974); }).not.toThrow();
  for (const wrong of [{ ...proof, _UID: '1000' }, { ...proof, __MONOTONIC_TIMESTAMP: '999' }, { ...proof, MESSAGE: 'refused' }]) {
    expect(() => { verifyExecutorJournal(JSON.stringify(wrong), started, 974); }).toThrow();
  }
  expect(() => { verifyExecutorJournal(`${JSON.stringify(proof)}\n${JSON.stringify(proof)}`, started, 974); }).toThrow();
});
