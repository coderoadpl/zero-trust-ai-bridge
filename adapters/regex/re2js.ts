import { RE2JS } from 're2js';

import { err, ok, validation, type ConstraintPatternEngine } from '#core/domain/index.js';

const flagsFor = (flags: string | undefined): number => flags?.includes('i') === true ? RE2JS.CASE_INSENSITIVE : 0;
const repeatUpperBoundLimit = 64;
const highBoundedRepeatLimit = 2;
const programSizeLimit = 2000;

const isDigit = (char: string | undefined): char is string => char !== undefined && char >= '0' && char <= '9';

const skipSpaces = (regex: string, start: number): number => {
  let index = start;
  while (regex[index] === ' ') index += 1;
  return index;
};

const readNumber = (regex: string, start: number): { value: number; next: number } | null => {
  let index = start;
  let value = 0;
  if (!isDigit(regex[index])) return null;
  while (isDigit(regex[index])) {
    value = value * 10 + Number(regex[index]);
    index += 1;
  }
  return { value, next: index };
};

const repeatUpperBoundAt = (regex: string, start: number): { value: number; end: number } | null => {
  const lower = readNumber(regex, start + 1);
  if (lower === null) return null;
  let index = skipSpaces(regex, lower.next);
  if (regex[index] === '}') return { value: lower.value, end: index };
  if (regex[index] !== ',') return null;
  index = skipSpaces(regex, index + 1);
  const upper = readNumber(regex, index);
  if (upper === null) return null;
  index = skipSpaces(regex, upper.next);
  return regex[index] === '}' ? { value: upper.value, end: index } : null;
};

const exceedsLargeBoundedRepeatLimit = (regex: string): boolean => {
  let count = 0;
  let escaped = false;
  let inClass = false;
  for (let index = 0; index < regex.length; index += 1) {
    const char = regex[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (char === '\\') {
      escaped = true;
      continue;
    }
    if (char === '[') {
      inClass = true;
      continue;
    }
    if (char === ']') {
      inClass = false;
      continue;
    }
    if (inClass || char !== '{') continue;
    const repeat = repeatUpperBoundAt(regex, index);
    if (repeat === null) continue;
    if (repeat.value > repeatUpperBoundLimit) count += 1;
    if (count > highBoundedRepeatLimit) return true;
    index = repeat.end;
  }
  return false;
};

export const re2PatternEngine: ConstraintPatternEngine = {
  compile: ({ regex, flags }) => {
    if (exceedsLargeBoundedRepeatLimit(regex)) {
      return err(validation('Constraint pattern exceeds bounded repetition limits', { kind: 'pattern' }));
    }
    try {
      const compiled = RE2JS.compile(regex, flagsFor(flags));
      if (compiled.programSize() > programSizeLimit) {
        return err(validation('Constraint pattern exceeds compiled size limits', { kind: 'pattern' }));
      }
      return ok({ test: (input) => compiled.matches(input) });
    } catch {
      return err(validation('Constraint pattern is not a valid regular expression', { kind: 'pattern' }));
    }
  },
};
