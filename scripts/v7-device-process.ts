import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { v7DeviceTimeoutMs } from '#core/contract/v7-approval.ts';

export const runV7Process = promisify(execFile);
export { v7DeviceTimeoutMs };

const entry = fileURLToPath(new URL('../apps/executor/src/main.ts', import.meta.url));
export const v7DeviceTool = (...args: string[]) => runV7Process(process.execPath, [entry, ...args], { timeout: v7DeviceTimeoutMs });
