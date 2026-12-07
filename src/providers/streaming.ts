import type { LeakDetectedError } from "../errors";
import type { OutputFinding } from "../output";
import type { RedactedSanitizeResult, SanitizeResult } from "../sanitize";
import type { OutputGuard, ShieldProviderOptions } from "./guard";

/**
 * One place in one chunk that holds a piece of a streamed text, such as a
 * candidate's answer or a tool call's arguments.
 */
export interface TextSlot {
  /** The text the piece belongs to. */
  key: string;
  /** The piece. */
  text: string;
  set(text: string): void;
}

/**
 * Guards each key's text whole and writes the result back over the same
 * slots: each slot takes as many characters as it held, and the last one
 * takes the rest. Returns the keys whose text changed.
 */
export function rewriteSlots(
  slots: readonly TextSlot[],
  guard: (text: string) => string
): Set<string> {
  const groups = new Map<string, TextSlot[]>();
  for (const slot of slots) {
    const group = groups.get(slot.key);
    if (group) {
      group.push(slot);
    } else {
      groups.set(slot.key, [slot]);
    }
  }
  const changed = new Set<string>();
  for (const [key, group] of groups) {
    const text = group.map((slot) => slot.text).join("");
    const safe = text ? guard(text) : text;
    if (safe === text) {
      continue;
    }
    changed.add(key);
    let pos = 0;
    for (const [i, slot] of group.entries()) {
      const end =
        i === group.length - 1
          ? safe.length
          : Math.min(pos + slot.text.length, safe.length);
      slot.set(safe.slice(pos, end));
      pos = end;
    }
  }
  return changed;
}

export interface SlotSanitizer {
  /** Rewrites each slot with the text of its key that is safe to emit so far. */
  push(slots: readonly TextSlot[]): void;
  /** Guards and returns what each key still holds back. */
  flush(): Map<string, string>;
  /** Throws the leak kept for `throwOnLeak`, once every text was emitted. */
  finish(): void;
}

/**
 * Chunked streaming: each key's text goes through its own chunked
 * sanitizer. A blocked finding throws right away; a leak with `throwOnLeak`
 * is thrown by `finish()`, as the OpenAI wrapper does.
 */
export function createSlotSanitizer(
  systemPrompt: string,
  output: OutputGuard,
  options: ShieldProviderOptions
): SlotSanitizer {
  const chunkSize = options.streamingChunkSize ?? 8192;
  const overlap = output.overlap(chunkSize);
  const sanitizers = new Map<string, ChunkedSanitizer>();
  let leak: LeakDetectedError | undefined;

  const emit = (results: ChunkResult[]): string => {
    let text = "";
    for (const result of results) {
      const verdict = output.report(result);
      leak ??= verdict.leak;
      if (verdict.block && !(verdict.leak && options.throwOnLeak)) {
        throw verdict.block;
      }
      text += result.sanitized;
    }
    return text;
  };

  const sanitizerFor = (key: string): ChunkedSanitizer => {
    let sanitizer = sanitizers.get(key);
    if (!sanitizer) {
      sanitizer = createChunkedSanitizer(
        systemPrompt,
        output.scanWindow,
        chunkSize,
        overlap
      );
      sanitizers.set(key, sanitizer);
    }
    return sanitizer;
  };

  return {
    push(slots) {
      for (const slot of slots) {
        const text = emit(sanitizerFor(slot.key).push(slot.text));
        if (text !== slot.text) {
          slot.set(text);
        }
      }
    },
    flush() {
      const rest = new Map<string, string>();
      for (const [key, sanitizer] of sanitizers) {
        const last = sanitizer.flush();
        const text = last ? emit([last]) : "";
        if (text) {
          rest.set(key, text);
        }
      }
      sanitizers.clear();
      return rest;
    },
    finish() {
      if (leak && options.throwOnLeak) {
        throw leak;
      }
    },
  };
}

/**
 * Chunked streaming with the chunks re-emitted one behind, so the text each
 * key still holds back at the end goes into the last chunk, ahead of what
 * it carries (a finish reason, usage).
 */
export async function* chunkedReplay<C>(
  stream: AsyncIterable<C>,
  sanitizer: SlotSanitizer,
  slotsOf: (chunk: C) => TextSlot[],
  append: (chunk: C, key: string, text: string) => void
): AsyncGenerator<C> {
  let last: C | undefined;
  let held = false;
  for await (const chunk of stream) {
    sanitizer.push(slotsOf(chunk));
    if (held) {
      yield last as C;
    }
    last = chunk;
    held = true;
  }
  if (held) {
    for (const [key, text] of sanitizer.flush()) {
      append(last as C, key, text);
    }
    yield last as C;
  }
  sanitizer.finish();
}

/**
 * `source` as a stream of the same kind as `original`: a `ReadableStream`
 * with `original`'s prototype if it was one (the Mistral SDK's
 * `EventStream`), `source` itself otherwise.
 */
export function streamLike<T>(
  source: AsyncIterable<T>,
  original: unknown
): AsyncIterable<T> {
  if (
    typeof ReadableStream === "undefined" ||
    !(original instanceof ReadableStream)
  ) {
    return source;
  }
  const iterator = source[Symbol.asyncIterator]();
  const stream = new ReadableStream<T>(
    {
      async pull(controller) {
        const next = await iterator.next();
        if (next.done) {
          controller.close();
        } else {
          controller.enqueue(next.value);
        }
      },
      async cancel(reason) {
        await iterator.return?.(reason);
      },
    },
    { highWaterMark: 0 }
  );
  Object.setPrototypeOf(stream, Object.getPrototypeOf(original));
  return stream as unknown as AsyncIterable<T>;
}

/** Yield sanitized string in chunks to preserve streaming UX. */
const STREAM_CHUNK_SIZE = 64;

export function* chunkString(
  str: string,
  size = STREAM_CHUNK_SIZE
): Generator<string> {
  for (let i = 0; i < str.length; i += size) {
    yield str.slice(i, i + size);
  }
}

/** Default number of characters each chunk is scanned with on either side. */
export const STREAM_OVERLAP = 64;

/**
 * Longest redaction held back at the end of a chunk to be scanned again with
 * the next one. Covers a private key block, the longest finding there is.
 */
const MAX_HELD_REDACTION = 32 * 1024;

export function isAsyncIterable<T>(value: unknown): value is AsyncIterable<T> {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as AsyncIterable<T>)[Symbol.asyncIterator] === "function"
  );
}

/** The scan of one window of streamed text. */
export interface WindowScan extends RedactedSanitizeResult {
  /** Replacement text for each redaction, by index. `redactionText` when missing. */
  replacements?: string[];
  /** Output findings, with offsets into the window. */
  findings?: OutputFinding[];
}

/**
 * `sanitized` is the text to emit. The other fields describe the scan of the
 * window that text came from, except `findings`, which only holds the output
 * findings that start in the emitted text, with offsets into the whole text
 * pushed so far.
 */
export interface ChunkResult extends SanitizeResult {
  findings: OutputFinding[];
}

export interface ChunkedSanitizer {
  /** Add text and return the sanitized text that is now safe to emit. */
  push(text: string): ChunkResult[];
  /** Sanitize and return whatever is still held back. */
  flush(): ChunkResult | undefined;
}

function shiftFindings(
  findings: OutputFinding[],
  offset: number
): OutputFinding[] {
  return findings.map((f) => ({
    ...f,
    start: f.start + offset,
    end: f.end + offset,
  }));
}

/**
 * Sanitizes text `chunkSize` characters at a time and emits every character
 * exactly once. Each window is scanned together with the last `overlap`
 * characters emitted before it, redacted or not, and the last `overlap`
 * characters after its final redaction are held back and scanned again with
 * the next window. A leak that straddles a boundary is caught from either
 * side. A redaction that runs to the end of a window may go on past it (a
 * private key cut in half), so it is held back too, up to 32KB, and scanned
 * again whole. Pass `Infinity` to sanitize everything on `flush()`.
 */
export function createChunkedSanitizer(
  systemPrompt: string,
  sanitizeFn: (output: string, prompt: string) => WindowScan,
  chunkSize: number,
  overlap = STREAM_OVERLAP
): ChunkedSanitizer {
  const size = Math.max(1, chunkSize);
  const keep = Math.max(1, overlap);
  let context = "";
  let held = "";
  let buffer = "";
  let endsRedacted = false;
  /** Offset of `context` in the text pushed so far. */
  let offset = 0;
  /** Whether `held` was scanned and nothing in it needs redacting. */
  let heldClean = true;
  /** Findings that start in `held`, reported if it is emitted unscanned. */
  let heldFindings: OutputFinding[] = [];

  const cutPoint = (
    window: string,
    start: number,
    redactions: [number, number][]
  ): { cut: number; holding: boolean } => {
    // Redactions are sorted and disjoint, so the last one ends last.
    const count = redactions.length;
    const last = count > 0 ? redactions[count - 1] : undefined;
    const holding =
      last !== undefined &&
      last[1] >= window.length &&
      last[0] >= start &&
      window.length - last[0] <= MAX_HELD_REDACTION;
    if (!holding) {
      return {
        cut: Math.max(start, last ? last[1] : 0, window.length - keep),
        holding: false,
      };
    }
    const before = count > 1 ? redactions[count - 2][1] : 0;
    return {
      cut: Math.max(start, before, Math.min(last[0], window.length - keep)),
      holding: true,
    };
  };

  const scan = (pending: string, final: boolean): ChunkResult => {
    const window = context + pending;
    const start = context.length;
    const scanned = sanitizeFn(window, systemPrompt);
    const { leaked, confidence, fragments, redactions, redactionText } =
      scanned;
    const { cut, holding } = final
      ? { cut: window.length, holding: false }
      : cutPoint(window, start, redactions);

    let sanitized = "";
    let pos = start;
    let emittedEnd = 0;
    for (const [i, [from, to]] of redactions.entries()) {
      if (from >= cut) {
        break;
      }
      emittedEnd = to;
      if (to <= start) {
        continue;
      }
      sanitized += window.slice(pos, from);
      // A redaction that began in the context continues the one already
      // emitted, if the emitted text ended in one.
      if (from >= start || !endsRedacted) {
        sanitized += scanned.replacements?.[i] ?? redactionText;
      }
      pos = to;
    }
    sanitized += window.slice(pos, cut);

    const findings = scanned.findings ?? [];
    const emitted = findings.filter((f) => f.start >= start && f.start < cut);
    const windowOffset = offset;
    heldFindings = shiftFindings(
      findings.filter((f) => f.start >= cut),
      windowOffset
    );
    heldClean = !holding;

    if (cut > start) {
      endsRedacted = emittedEnd === cut;
    }
    const contextStart = Math.max(0, cut - keep);
    context = window.slice(contextStart, cut);
    offset += contextStart;
    held = window.slice(cut);
    return {
      leaked,
      confidence,
      fragments,
      sanitized,
      findings: shiftFindings(emitted, windowOffset),
    };
  };

  return {
    push(text) {
      buffer += text;
      const results: ChunkResult[] = [];
      while (buffer.length >= size) {
        const chunk = buffer.slice(0, size);
        buffer = buffer.slice(size);
        results.push(scan(held + chunk, false));
      }
      return results;
    },
    flush() {
      if (!buffer && heldClean) {
        // The held tail was already scanned with the window it came from,
        // and nothing in it was redacted.
        const rest = held;
        const findings = heldFindings;
        held = "";
        heldFindings = [];
        return rest
          ? {
              leaked: false,
              confidence: 0,
              fragments: [],
              sanitized: rest,
              findings,
            }
          : undefined;
      }
      const pending = held + buffer;
      buffer = "";
      return pending ? scan(pending, true) : undefined;
    },
  };
}
