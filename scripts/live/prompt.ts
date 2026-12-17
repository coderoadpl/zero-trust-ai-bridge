import { createInterface } from 'node:readline/promises';

export interface Prompt {
  answer(question: string): Promise<string>;
  show(message: string): void;
}

export const confirm = async (prompt: Prompt, message: string): Promise<boolean> =>
  (await prompt.answer(`${message} [y/N] `)).trim().toLowerCase() === 'y';

export const confirmTyped = async (prompt: Prompt, message: string, expected: string): Promise<boolean> =>
  (await prompt.answer(`${message} Type ${expected}: `)).trim() === expected;

export const terminalPrompt = (): Prompt => {
  const interface_ = createInterface({ input: process.stdin, output: process.stderr });
  return {
    answer: (question) => interface_.question(question),
    show: (message) => { process.stderr.write(`${message}\n`); },
  };
};
