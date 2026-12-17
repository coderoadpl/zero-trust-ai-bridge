import { z } from 'zod';

import { EXIT_CODE_BY_ERROR_CODE } from '#core/contract/index.js';
import type { AppError, Result } from '#core/domain/index.js';

export type CliActor = 'agent' | 'owner' | 'anonymous';

const terminalUnsafe = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

export const escaped = (value: unknown): string =>
  String(value).replace(terminalUnsafe, (char) =>
    char === '\n' || char === '\t' ? char : `\\u{${char.codePointAt(0)?.toString(16) ?? 'fffd'}}`,
  );

export const providerTextLines = (value: unknown): readonly string[] => escaped(value).split('\n').map((line) => `! ${line}`);

const humanDetailsSchema = z.looseObject({
  remedy: z.string().optional(),
  message: z.string().optional(),
  path: z.string().optional(),
  reason: z.string().optional(),
  operationId: z.string().optional(),
  items: z
    .looseObject({
      index: z.number(),
      line: z.number().nullable().optional(),
      ok: z.boolean(),
      error: z.looseObject({ code: z.string(), message: z.string(), path: z.string().optional() }).optional(),
    })
    .array()
    .optional(),
});

const humanDetailKeys = ['message', 'path', 'reason', 'operationId'] as const;

const batchItemLine = (item: NonNullable<z.output<typeof humanDetailsSchema>['items']>[number]): string[] => {
  if (item.ok || item.error === undefined) return [];
  const position = item.line === undefined || item.line === null ? `item ${String(item.index)}` : `line ${String(item.line)}`;
  const path = item.error.path === undefined ? '' : ` (${item.error.path})`;
  return [`${position}: ${item.error.code}: ${item.error.message}${path}`];
};

const humanErrorDetails = (details: unknown): string[] => {
  const parsed = humanDetailsSchema.safeParse(details);
  if (!parsed.success) return [];
  return [
    ...humanDetailKeys.flatMap((key) => {
      const value = parsed.data[key];
      return value === undefined ? [] : [`${key}: ${value}`];
    }),
    ...(parsed.data.items ?? []).flatMap(batchItemLine),
    ...(parsed.data.remedy === undefined ? [] : [`remedy: ${parsed.data.remedy}`]),
  ].map(escaped);
};

export const exitCodeFor = (error: AppError): number => EXIT_CODE_BY_ERROR_CODE[error.code];

export const emit = <T>(
  result: Result<T, AppError>,
  json: boolean,
  human: (value: T) => string,
  actor?: CliActor,
  envelopeStream: 'stdout' | 'stderr' = 'stdout',
): void => {
  if (json) {
    const envelope = JSON.stringify(
      result.ok ? { ok: true, actor: actor ?? 'anonymous', data: result.value } : { ok: false, actor: actor ?? 'anonymous', error: result.error },
      null,
      2,
    );
    if (envelopeStream === 'stdout') console.log(envelope);
    else console.error(envelope);
  } else if (result.ok) {
    console.error(`actor: ${actor ?? 'anonymous'}`);
    console.log(human(result.value));
  } else {
    console.error(`error(${result.error.code}): ${escaped(result.error.message)}`);
    for (const line of humanErrorDetails(result.error.details)) console.error(line);
  }
  process.exitCode = result.ok ? 0 : exitCodeFor(result.error);
};

export const table = (rows: ReadonlyArray<readonly [string, string]>): string => {
  const width = rows.reduce((max, [label]) => Math.max(max, label.length), 0);
  return rows.map(([label, value]) => `${label.padEnd(width)}  ${value}`).join('\n');
};
