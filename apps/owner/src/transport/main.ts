import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7TransferArgsSchema } from '#core/contract/v7-relay.ts';

import { executeV7Transfer } from './composition.ts';

const run = async () => {
  const command = v7TransferArgsSchema.safeParse(process.argv.slice(2));
  const minimum = process.execArgv.filter((arg) => arg.startsWith('--tls-min-'));
  if (!command.success || minimum.length !== 1 || minimum[0] !== '--tls-min-v1.3' || process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    process.stderr.write('Usage: node --tls-min-v1.3 transport/main.ts put|get\n');
    return EXIT_CODE_BY_ERROR_CODE.validation;
  }
  try {
    const result = await executeV7Transfer(command.data);
    if (result.ok) {
      process.stdout.write(`${result.value}\n`);
      return 0;
    }
    process.stderr.write(`v7 transfer: ${result.error.code}\n`);
    return EXIT_CODE_BY_ERROR_CODE[result.error.code];
  } catch {
    process.stderr.write('v7 transfer: internal\n');
    return EXIT_CODE_BY_ERROR_CODE.internal;
  }
};

process.exitCode = await run();
