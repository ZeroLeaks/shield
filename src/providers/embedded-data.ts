/**
 * Removes encoded binary data from the text of a file: email attachments,
 * pictures in RTF, and images inlined in HTML or notebooks. Such data says
 * nothing to a detector and often reads as an attack. Encoded text stays,
 * so that hidden payloads are still decoded and checked.
 */

/** Shorter runs are identifiers or hashes, and cost little to keep. */
const MIN_RUN = 256;
/** A line this long made only of encoded characters may continue a block. */
const MIN_LINE = 40;
/** Characters decoded to tell text from binary data. */
const SAMPLE = 1024;
const MAX_NOISE = 0.1;

const BASE64 = 1;
const HEX = 2;

const KINDS = new Uint8Array(128);
for (const ch of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
  KINDS[ch.charCodeAt(0)] = BASE64;
}
for (const ch of "0123456789abcdefABCDEF") {
  KINDS[ch.charCodeAt(0)] = BASE64 + HEX;
}

const kindAt = (text: string, i: number): number =>
  KINDS[text.charCodeAt(i)] ?? 0;

function isNoise(code: number): boolean {
  return (
    (code < 0x20 && !(code >= 0x09 && code <= 0x0d) && code !== 0x1b) ||
    code === 0xff_fd ||
    (code >= 0x7f && code < 0xa0)
  );
}

function isBinary(bytes: Uint8Array): boolean {
  // `stream` keeps a character cut by the sample from counting as noise.
  const text = new TextDecoder().decode(bytes, { stream: true });
  const allowed = Math.floor(text.length * MAX_NOISE);
  let noise = 0;
  for (let i = 0; i < text.length; i++) {
    if (isNoise(text.charCodeAt(i)) && ++noise > allowed) {
      return true;
    }
  }
  return false;
}

function decode(sample: string, hex: boolean): Uint8Array {
  if (hex) {
    const bytes = new Uint8Array(Math.floor(sample.length / 2));
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Number.parseInt(sample.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }
  const binary = atob(sample.slice(0, sample.length - (sample.length % 4)));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

interface Run {
  start: number;
  end: number;
  hex: boolean;
}

/** The run of encoded characters at `start`, with its base64 padding. */
function runAt(text: string, start: number): Run {
  let end = start;
  let hex = true;
  for (; end < text.length; end++) {
    const kind = kindAt(text, end);
    if (kind === 0) {
      break;
    }
    hex &&= kind > BASE64;
  }
  if (end - start >= MIN_RUN && !hex) {
    for (let pad = 0; pad < 2 && text[end] === "="; pad++) {
      end++;
    }
  }
  return { start, end, hex };
}

const RE_BREAKS = /[\s=]/g;

function holdsBinary(text: string, { start, end, hex }: Run): boolean {
  // Twice the sample leaves room for line breaks.
  const sample = text
    .slice(start, Math.min(end, start + SAMPLE * 2))
    .replace(RE_BREAKS, "")
    .slice(0, SAMPLE);
  return isBinary(decode(sample, hex));
}

/** `text` without the binary runs found in it. */
function withoutRuns(text: string): string {
  const kept: string[] = [];
  let from = 0;
  let i = 0;
  while (i < text.length) {
    if (kindAt(text, i) === 0) {
      i++;
      continue;
    }
    const run = runAt(text, i);
    if (run.end - run.start >= MIN_RUN && holdsBinary(text, run)) {
      kept.push(text.slice(from, run.start));
      from = run.end;
    }
    i = run.end;
  }
  return from === 0 ? text : kept.join("") + text.slice(from);
}

interface Line {
  start: number;
  end: number;
  /** Where the next line starts. */
  next: number;
  hex: boolean;
}

/** The line at `at` when it holds nothing but encoded characters. */
function encodedLine(text: string, at: number): Line | undefined {
  let start = at;
  while (text[start] === " " || text[start] === "\t") {
    start++;
  }
  let end = start;
  let hex = true;
  for (; end < text.length; end++) {
    const kind = kindAt(text, end);
    if (kind === 0) {
      break;
    }
    hex &&= kind > BASE64;
  }
  if (end === start) {
    return;
  }
  for (let pad = 0; pad < 2 && text[end] === "="; pad++) {
    end++;
    hex = false;
  }
  let next = end;
  while (text[next] === " " || text[next] === "\t" || text[next] === "\r") {
    next++;
  }
  if (next < text.length && text[next] !== "\n") {
    return;
  }
  return { start, end, next: next + 1, hex };
}

function afterLine(text: string, at: number): number {
  const newline = text.indexOf("\n", at);
  return newline === -1 ? text.length : newline + 1;
}

/** A block of wrapped encoded lines starting at `at`. */
function blockAt(
  text: string,
  at: number
): (Run & { next: number }) | undefined {
  const first = encodedLine(text, at);
  // A line long enough on its own is left to `withoutRuns`.
  if (!first || first.end - first.start < MIN_LINE) {
    return;
  }
  const width = first.end - first.start;
  if (width >= MIN_RUN) {
    return;
  }
  let { end, next, hex } = first;
  let size = width;
  while (next < text.length) {
    const line = encodedLine(text, next);
    const length = line ? line.end - line.start : 0;
    if (!line || length > width) {
      break;
    }
    if (length < width) {
      // The short last line. A word that follows a hex block isn't one.
      if (line.hex || !hex) {
        ({ end, next } = line);
        size += length;
      }
      break;
    }
    ({ end, next } = line);
    hex &&= line.hex;
    size += length;
  }
  return size >= MIN_RUN ? { start: first.start, end, next, hex } : undefined;
}

/** `text` without blocks of wrapped base64 or hex that encode binary data. */
function withoutBlocks(text: string): string {
  const kept: string[] = [];
  let from = 0;
  let at = 0;
  while (at < text.length) {
    const block = blockAt(text, at);
    if (!block) {
      at = afterLine(text, at);
      continue;
    }
    if (holdsBinary(text, block)) {
      kept.push(text.slice(from, block.start));
      from = block.end;
    }
    at = block.next;
  }
  return from === 0 ? text : kept.join("") + text.slice(from);
}

/** The text of a file without the encoded binary data embedded in it. */
export function withoutEmbeddedBinary(text: string): string {
  return text.length < MIN_RUN ? text : withoutRuns(withoutBlocks(text));
}
