import { runV7Owner } from './command.ts';

process.exitCode = await runV7Owner(
  process.argv.slice(2),
  (status) => process.stdout.write(status),
  (status) => process.stderr.write(status),
);
