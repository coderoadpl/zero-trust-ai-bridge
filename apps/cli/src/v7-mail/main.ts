import { open, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';

import { z } from 'zod';

import { createV7MailboxClient } from '#core/client/v7-mailbox.ts';
import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/http-status.ts';
import { v7InboxSchema, v7MailboxLimits, v7MailSendSchema } from '#core/contract/v7-mailbox.ts';
import { v7MailboxClientConfigSchema } from '#core/contract/v7-relay.ts';
import { parseV7Wire, v7CanonicalBytes, v7DigestSchema } from '#core/contract/v7-wire.ts';

const path = z.string().min(1).max(4096);
const argsSchema = z.union([
  z.tuple([path, z.literal('send'), v7InboxSchema, path]),
  z.tuple([path, z.literal('poll'), v7InboxSchema, path]),
  z.tuple([path, z.literal('ack'), v7InboxSchema, v7DigestSchema, v7DigestSchema]),
]);
const read = async (file: string, limit: number, privateFile = false) => {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > limit || (privateFile && (info.mode & 0o077) !== 0)) throw new Error('Invalid v7 input');
    const data = Buffer.alloc(limit + 1);
    let size = 0;
    while (size < data.length) {
      const { bytesRead } = await handle.read(data, size, data.length - size, size);
      if (bytesRead === 0) break;
      size += bytesRead;
    }
    if (size > limit) throw new Error('Invalid v7 input');
    return data.subarray(0, size);
  } finally {
    await handle.close();
  }
};

const run = async () => {
  const args = argsSchema.safeParse(process.argv.slice(2));
  if (!args.success) return EXIT_CODE_BY_ERROR_CODE.validation;
  const [configFile, , inbox] = args.data;
  const config = parseV7Wire(v7MailboxClientConfigSchema, await read(configFile, 2048, true));
  if (!config.ok) return EXIT_CODE_BY_ERROR_CODE[config.error.code];
  const client = createV7MailboxClient(config.value);
  const operation = async () => {
    if (args.data[1] === 'ack') return client.ack(inbox, args.data[3], args.data[4]);
    if (args.data[1] === 'poll') {
      const polled = await client.poll(inbox);
      if (!polled.ok) return polled;
      const { record, delivery } = polled.value;
      if (record) await writeFile(args.data[3], v7CanonicalBytes(record), { mode: 0o600, flag: 'wx' });
      return { ok: true as const, value: { format: 7, recordId: record?.id ?? null, delivery, executorConnectivity: 'unknown' } };
    }
    const record = parseV7Wire(v7MailSendSchema, await read(args.data[3], v7MailboxLimits.requestBytes));
    return record.ok ? client.send(inbox, record.value) : record;
  };
  const result = await operation();
  if (!result.ok) {
    process.stderr.write(`v7-mail: ${result.error.code}\n`);
    return EXIT_CODE_BY_ERROR_CODE[result.error.code];
  }
  process.stdout.write(v7CanonicalBytes(result.value));
  return 0;
};

process.exitCode = await run().catch(() => {
  process.stderr.write('v7-mail: internal\n');
  return EXIT_CODE_BY_ERROR_CODE.internal;
});
