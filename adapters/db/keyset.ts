export const LEDGER_SCAN_BATCH_ROWS = 16;

export async function* keysetBatches<Row, Key>(
  fetchAfter: (after: Key | undefined, limit: number) => Promise<readonly Row[]>,
  keyOf: (row: Row) => Key,
  batchRows: number = LEDGER_SCAN_BATCH_ROWS,
): AsyncGenerator<readonly Row[]> {
  let after: Key | undefined;
  for (;;) {
    const rows = await fetchAfter(after, batchRows);
    if (rows.length > 0) yield rows;
    const last = rows.at(-1);
    if (rows.length < batchRows || last === undefined) return;
    after = keyOf(last);
  }
}
