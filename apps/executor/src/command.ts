import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7ExecutorArgsSchema } from '#core/contract/v7-enrollment.ts';

import { executeV7Participant, runExecutorSelfTest } from './composition.ts';

export const runExecutorCommand = async (args: readonly string[]): Promise<number> => {
  const command = v7ExecutorArgsSchema.safeParse(args);
  if (!command.success) {
    process.stderr.write('Usage: executor self-test|propose|prove|accept|accept-chain|open|pin-static|checkpoint|backup|verify-backup|restore|intent|resume-intent|receive-intent|receive-review|receive-decision|receive-receipt|receipt-status|receipt-outbox\n');
    return EXIT_CODE_BY_ERROR_CODE.validation;
  }
  if (command.data[0] === 'self-test') {
    if (!await runExecutorSelfTest().catch(() => false)) {
      process.stderr.write('executor self-test: FAIL\n');
      return EXIT_CODE_BY_ERROR_CODE.internal;
    }
    process.stdout.write('executor self-test: PASS\n');
    return 0;
  }
  return executeV7Participant(command.data);
};
