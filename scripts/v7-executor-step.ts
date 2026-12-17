import { runV7ScheduledPass } from '../apps/executor/src/mailbox-effect.ts';

if (import.meta.main) process.exitCode = await runV7ScheduledPass(process.argv.slice(2));
