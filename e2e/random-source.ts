export const randomSource = (seed: number) => {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
  const int = (min: number, max: number): number => min + Math.floor(next() * (max - min + 1));
  const pick = <Item>(items: readonly Item[]): Item => {
    const item = items[int(0, items.length - 1)];
    if (item === undefined) throw new Error('empty choice');
    return item;
  };
  const chance = (probability: number): boolean => next() < probability;
  const bytes = (length: number): Buffer => Buffer.from(Array.from({ length }, () => int(0, 255)));
  return { int, pick, chance, bytes };
};

export type Random = ReturnType<typeof randomSource>;
