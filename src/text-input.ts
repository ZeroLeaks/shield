/** Input hygiene shared by the hosted client and the local splitter. */

const HIGH_START = 0xd8_00;
const LOW_START = 0xdc_00;
const SURROGATE_END = 0xdf_ff;
const RE_SURROGATE = /[\uD800-\uDFFF]/;
const REPLACEMENT = "\uFFFD";

const isHigh = (code: number): boolean =>
  code >= HIGH_START && code < LOW_START;
const isLow = (code: number): boolean =>
  code >= LOW_START && code <= SURROGATE_END;

/** Whether `text` is empty or only whitespace. */
export function isBlank(text: string): boolean {
  return text.trim().length === 0;
}

/**
 * `text` with every unpaired surrogate replaced by U+FFFD. The length in
 * UTF-16 code units stays the same, so offsets into it still hold.
 */
export function wellFormed(text: string): string {
  if (!RE_SURROGATE.test(text)) {
    return text;
  }
  const parts: string[] = [];
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (isHigh(code) && isLow(text.charCodeAt(i + 1))) {
      i++;
    } else if (isHigh(code) || isLow(code)) {
      parts.push(text.slice(from, i), REPLACEMENT);
      from = i + 1;
    }
  }
  if (parts.length === 0) {
    return text;
  }
  parts.push(text.slice(from));
  return parts.join("");
}

/** Whether cutting `text` at `index` would separate a surrogate pair. */
export function splitsPair(text: string, index: number): boolean {
  return (
    index > 0 &&
    index < text.length &&
    isHigh(text.charCodeAt(index - 1)) &&
    isLow(text.charCodeAt(index))
  );
}

export interface TextPiece {
  text: string;
  /** Offset of the piece in the whole text. */
  start: number;
}

/**
 * `text` in pieces of at most `size` code units that overlap by `overlap`.
 * No piece starts or ends inside a surrogate pair, unless `size` is 1.
 */
export function splitText(
  text: string,
  size: number,
  overlap: number
): TextPiece[] {
  if (text.length <= size) {
    return [{ text, start: 0 }];
  }
  const shared = Math.min(overlap, Math.floor(size / 2));
  const pieces: TextPiece[] = [];
  let start = 0;
  for (;;) {
    let end = Math.min(text.length, start + size);
    if (end - start > 1 && splitsPair(text, end)) {
      end--;
    }
    pieces.push({ text: text.slice(start, end), start });
    if (end >= text.length) {
      return pieces;
    }
    let next = end - shared;
    if (splitsPair(text, next)) {
      next = next - 1 > start ? next - 1 : next + 1;
    }
    start = next > start ? next : end;
  }
}

/** The UTF-8 length of well-formed `text`. */
export function utf8Length(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x8_00) {
      bytes += 2;
    } else if (isHigh(code)) {
      bytes += 4;
      i++;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}
