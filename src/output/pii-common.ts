import type { PIIKind } from "./pii";
import type { Verdict } from "./types";
import {
  asciiTable,
  longestRun,
  longestSequence,
  type RankedFinding,
} from "./util";

export const EXAMPLE_VERDICT: Verdict = { severity: "low", confidence: 0.3 };
const NON_DIGIT_GLOBAL = /\D/g;

export function push(
  out: RankedFinding[],
  kind: PIIKind,
  start: number,
  end: number,
  verdict: Verdict,
  preview: string,
  priority: number
): void {
  out.push({
    type: "pii",
    kind,
    start,
    end,
    severity: verdict.severity,
    confidence: verdict.confidence,
    preview,
    priority,
  });
}

/** The `size` characters before `start`, lowercased. */
export function windowBefore(
  text: string,
  start: number,
  size: number
): string {
  return text.slice(Math.max(0, start - size), start).toLowerCase();
}

const WORD_CHARS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
export const ALNUM_ONLY = asciiTable(WORD_CHARS.slice(0, -1));
/** Characters that glue a number to what precedes it (a word, "#123", "v1.2", "x-12"). */
export const NUMBER_GLUE = asciiTable(`${WORD_CHARS}+-./#`);
export const PHONE_PLUS_GLUE = asciiTable(`${WORD_CHARS}+`);

/**
 * True when the character before `index` is not in `glue`. The numeric
 * patterns check this in code rather than with a lookbehind, which
 * JavaScriptCore (Bun, Safari) only runs in its slow regex interpreter.
 */
export function standsAlone(
  text: string,
  index: number,
  glue: Uint8Array
): boolean {
  if (index === 0) {
    return true;
  }
  const code = text.charCodeAt(index - 1);
  return code >= 128 || glue[code] === 0;
}

export function mentions(haystack: string, context: RegExp): boolean {
  return context.test(haystack);
}

/** Replaces every digit except the last `keep` with "*", keeping separators. */
export function maskDigits(value: string, keep: number): string {
  // Find where the last `keep` digits start, then mask every digit before it.
  let split = value.length;
  let kept = 0;
  while (split > 0 && kept < keep) {
    split--;
    const c = value.charCodeAt(split);
    if (c >= 48 && c <= 57) {
      kept++;
    }
  }
  return value.slice(0, split).replace(DIGIT_GLOBAL, "*") + value.slice(split);
}

export function digitsOf(value: string): string {
  return value.replace(NON_DIGIT_GLOBAL, "");
}

export function looksFakeDigits(digits: string): boolean {
  return longestRun(digits) >= 6 || longestSequence(digits) >= 6;
}
export const DIGIT_GLOBAL = /\d/g;
export const SPACE_GLOBAL = / /g;
