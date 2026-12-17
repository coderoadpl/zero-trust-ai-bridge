import { runExecutorCommand } from './command.ts';

process.exitCode = await runExecutorCommand(process.argv.slice(2));
