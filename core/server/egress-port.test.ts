import { describe, expectTypeOf, it } from 'vitest';

import type { JsonValue } from '#core/domain/index.js';

import type { EgressPort } from './ports.js';

type Sent = Awaited<ReturnType<EgressPort['send']>>;

type Scalar = string | number | boolean | bigint | symbol | null | undefined;

type Raw = Uint8Array | ArrayBuffer | SharedArrayBuffer | Blob | ReadableStream | AsyncIterable<unknown> | ((...args: never[]) => unknown);

type IsJsonValue<T> = [T] extends [JsonValue] ? ([JsonValue] extends [T] ? true : false) : false;

type NamedKeys<T> = keyof { [K in keyof T as string extends K ? never : number extends K ? never : K]: true };

type FieldNames<T> = unknown extends T
  ? never
  : IsJsonValue<T> extends true
    ? never
    : T extends Scalar | Raw
      ? never
      : T extends readonly (infer Item)[]
        ? FieldNames<Item>
        : T extends object
          ? NamedKeys<T> | { [K in keyof T]-?: FieldNames<T[K]> }[keyof T]
          : never;

type FieldTypes<T> = unknown extends T
  ? never
  : IsJsonValue<T> extends true
    ? T
    : T extends Scalar | Raw
      ? T
      : T extends readonly (infer Item)[]
        ? FieldTypes<Item>
        : T extends object
          ? { [K in keyof T]-?: FieldTypes<T[K]> }[keyof T]
          : T;

type RawFieldName = `raw${string}` | `${string}Raw` | `${string}Bytes` | 'bytes' | 'buffer' | 'stream' | 'chunks' | 'plaintext' | 'secretValue';

type ResponseOf<Outcome> = Outcome extends { ok: true; value: { response: infer Response } } ? Response : never;

describe('EgressPort.send result type', () => {
  it('carries no raw body: no binary, stream or callback field and no field named for raw data', () => {
    expectTypeOf<Extract<FieldTypes<Sent>, Raw>>().toBeNever();
    expectTypeOf<Extract<FieldNames<Sent>, RawFieldName>>().toBeNever();
  });

  it('delivers a body only as scrubbed text or parsed JSON, on the result and on the record', () => {
    type ScrubbedBody = { encoding: 'json'; value: JsonValue } | { encoding: 'text'; value: string } | null;

    expectTypeOf<ResponseOf<Sent['outcome']>['body']>().toEqualTypeOf<ScrubbedBody>();
    expectTypeOf<NonNullable<Sent['record']['response']>['body']>().toEqualTypeOf<ScrubbedBody>();
    expectTypeOf<keyof NonNullable<Sent['record']['response']>>().toEqualTypeOf<'status' | 'headers' | 'body' | 'bodyOmitted' | 'scrubbed'>();
  });
});
