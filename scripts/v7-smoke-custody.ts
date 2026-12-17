import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

export const assertV7CredentialAbsent = (data: string | Uint8Array, sentinel: string) => {
  if (Buffer.from(data).includes(sentinel)) throw new Error('V7 credential reached a forbidden smoke surface');
};

export const assertV7CustodyFiles = async (directory: string, sentinel: string) => {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    assertV7CredentialAbsent(entry.name, sentinel);
    const path = join(directory, entry.name);
    if (entry.isDirectory()) await assertV7CustodyFiles(path, sentinel);
    else if (entry.isFile()) assertV7CredentialAbsent(await readFile(path), sentinel);
    else throw new Error('Unexpected V7 custody file type');
  }
};
