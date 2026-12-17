import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7OwnerArgsSchema } from '#core/contract/v7-enrollment.ts';

import { executeV7Owner } from './composition.ts';

export const runV7Owner = async (args: readonly string[], out: (status: string) => void, err: (status: string) => void,
  clock: () => number = Date.now): Promise<number> => {
  const command = v7OwnerArgsSchema.safeParse(args);
  if (!command.success) {
    err('Usage: owner init|verify-kit|challenge|certify-executor|certify-agent|issue|export|seal-static|export-static|review-open|review|review-decide\n');
    return EXIT_CODE_BY_ERROR_CODE.validation;
  }
  try {
    const result = await executeV7Owner(command.data, clock);
    if (result.ok) {
      out(`${result.value}\n`);
      return 0;
    }
    err(`owner: ${result.error.code}\n`);
    return EXIT_CODE_BY_ERROR_CODE[result.error.code];
  } catch (error) {
    if (error instanceof Error && 'code' in error && (error.code === 'EACCES' || error.code === 'EPERM')) {
      err('owner: forbidden\n');
      return EXIT_CODE_BY_ERROR_CODE.forbidden;
    }
    err('owner: internal\n');
    return EXIT_CODE_BY_ERROR_CODE.internal;
  }
};
