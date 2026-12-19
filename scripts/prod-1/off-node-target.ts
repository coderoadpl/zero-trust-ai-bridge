import { chmod, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { z } from 'zod';

import { Prod1Failure, sha256Hex } from './envelope.js';

const maxObjectBytes = 1024 * 1024 * 1024;
const objectNamePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,191}$/u;
const prefixPattern = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/u;
const loopbackHosts = new Set(['127.0.0.1', 'localhost', '[::1]']);

const httpsTargetSchema = z.strictObject({
  kind: z.literal('https'),
  endpoint: z.url().refine((value) => {
    const url = new URL(value);
    const secure = url.protocol === 'https:' || (url.protocol === 'http:' && loopbackHosts.has(url.hostname));
    return secure && url.username === '' && url.password === '' && url.search === '' && url.hash === '';
  }, 'endpoint must be an https origin without credentials, query or fragment'),
  prefix: z.string().regex(prefixPattern),
  tokenFile: z.string().startsWith('/'),
});

const directoryTargetSchema = z.strictObject({
  kind: z.literal('directory'),
  path: z.string().startsWith('/'),
});

const targetSchema = z.discriminatedUnion('kind', [httpsTargetSchema, directoryTargetSchema]);

const shippingConfigSchema = z.strictObject({
  target: targetSchema,
  keyFile: z.string().startsWith('/'),
});

const fetchConfigSchema = z.strictObject({ target: targetSchema });

export type ShippingConfig = z.output<typeof shippingConfigSchema>;
type TargetConfig = z.output<typeof fetchConfigSchema>;

interface OffNodeTarget {
  put: (object: string, bytes: Buffer) => Promise<'created' | 'already-present'>;
  get: (object: string) => Promise<Buffer>;
}

export const loadShippingConfig = async (path: string): Promise<ShippingConfig> => {
  try {
    return shippingConfigSchema.parse(JSON.parse(await readFile(path, 'utf8')));
  } catch {
    throw new Prod1Failure('Shipping config is missing or invalid');
  }
};

export const loadFetchConfig = async (path: string): Promise<TargetConfig> => {
  try {
    return fetchConfigSchema.parse(JSON.parse(await readFile(path, 'utf8')));
  } catch {
    throw new Prod1Failure('Fetch config is missing or invalid; it names only the object-store target, never an envelope key');
  }
};

const checkedObject = (object: string): string => {
  if (!objectNamePattern.test(object)) throw new Prod1Failure('Object name is not a safe name');
  return object;
};

const isErrno = (cause: unknown, code: string): boolean => cause instanceof Error && 'code' in cause && cause.code === code;

const directoryTarget = (root: string): OffNodeTarget => ({
  put: async (object, bytes) => {
    const path = join(root, checkedObject(object));
    try {
      await writeFile(path, bytes, { mode: 0o600, flag: 'wx' });
      await chmod(path, 0o600);
      return 'created';
    } catch (cause) {
      if (!isErrno(cause, 'EEXIST')) throw new Prod1Failure('Off-node directory write failed');
      return 'already-present';
    }
  },
  get: async (object) => {
    try {
      return await readFile(join(root, checkedObject(object)));
    } catch {
      throw new Prod1Failure('Off-node object is missing');
    }
  },
});

const readBody = async (response: Response): Promise<Buffer> => {
  const declared = Number(response.headers.get('content-length') ?? '0');
  if (declared > maxObjectBytes) throw new Prod1Failure('Off-node object exceeds the size limit');
  const body = Buffer.from(await response.arrayBuffer());
  if (body.length > maxObjectBytes) throw new Prod1Failure('Off-node object exceeds the size limit');
  return body;
};

const httpsTarget = (target: z.output<typeof httpsTargetSchema>, fetcher: typeof fetch): OffNodeTarget => {
  const url = (object: string): string => `${target.endpoint.replace(/\/+$/u, '')}/${target.prefix}/${checkedObject(object)}`;
  const token = async (): Promise<string> => {
    const value = (await readFile(target.tokenFile, 'utf8')).trim();
    if (value.length === 0) throw new Prod1Failure('Object store token file is empty');
    return value;
  };
  const get = async (object: string): Promise<Buffer> => {
    const response = await fetcher(url(object), {
      method: 'GET',
      redirect: 'error',
      headers: { authorization: `Bearer ${await token()}`, 'accept-encoding': 'identity' },
    });
    if (response.status !== 200) throw new Prod1Failure(`Off-node GET returned ${String(response.status)}`);
    return readBody(response);
  };
  return {
    put: async (object, bytes) => {
      const response = await fetcher(url(object), {
        method: 'PUT',
        redirect: 'error',
        headers: {
          authorization: `Bearer ${await token()}`,
          'content-type': 'application/json',
          'if-none-match': '*',
          'x-ztab-sha256': sha256Hex(bytes),
        },
        body: new Uint8Array(bytes),
      });
      if (response.status === 200 || response.status === 201) return 'created';
      if (response.status === 412) return 'already-present';
      throw new Prod1Failure(`Off-node PUT returned ${String(response.status)}`);
    },
    get,
  };
};

export const offNodeTarget = (config: TargetConfig, fetcher: typeof fetch = fetch): OffNodeTarget =>
  config.target.kind === 'directory' ? directoryTarget(config.target.path) : httpsTarget(config.target, fetcher);

export const objectNameFor = (snapshotId: string): string => checkedObject(`${snapshotId}.ztab-backup.json`);
