import { z } from 'zod';

const probeObservationSchema = z.object({
  operationId: z.string(),
  outcome: z.enum(['granted', 'scope_missing', 'inconclusive']),
  status: z.number().int().nullable(),
  errorCode: z.string().nullable(),
  at: z.iso.datetime(),
}).strict();

export type ProbeObservation = z.output<typeof probeObservationSchema>;

export const rewriteObserved = (source: string, observations: readonly ProbeObservation[]): string => {
  const byOperation = new Map(observations.map((item) => probeObservationSchema.parse(item)).map((item) => [item.operationId, item]));
  const seen = new Set<string>();
  let inside = false;
  const output = source.split('\n').map((line) => {
    if (line === '## Observed matrix' || line === '## Observed Drive matrix') inside = true;
    else if (inside && line.startsWith('# ')) inside = false;
    if (!inside || !line.startsWith('| `')) return line;
    const cells = line.split('|').map((cell) => cell.trim());
    const operationId = cells[1]?.replaceAll('`', '');
    if (operationId === undefined) return line;
    const observation = byOperation.get(operationId);
    if (observation === undefined) return line;
    seen.add(operationId);
    return `| \`${operationId}\` | ${cells[2] ?? ''} | ${observation.outcome} | ${observation.status === null ? '—' : String(observation.status)} | ${observation.errorCode ?? '—'} | ${observation.at} |`;
  });
  const unknown = [...byOperation.keys()].filter((id) => !seen.has(id));
  if (unknown.length > 0) throw new Error(`Unknown scope-matrix operation ids: ${unknown.join(', ')}`);
  return output.join('\n');
};
