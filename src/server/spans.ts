import { type DetectOptions, type DetectResult, detect } from "../detect";

/**
 * Attack highlighting: which parts of a flagged text drive its verdict.
 *
 * `segments` scores each segment of the text on its own and keeps those at or
 * above the verdict threshold. When none is, though the text is flagged by
 * its model score, the attack is spread over several segments: the best
 * segments then grow into runs of neighbors (see `fallbackSpans`), so a
 * flagged text still gets the part that drives its score. `occlusion` scores the text with one candidate
 * segment removed at a time and keeps the segments whose removal unflags the
 * text, or lowers its score the most. Rule matches are mapped to offsets the
 * same way for both. Offsets are UTF-16 code units of the text as received.
 */
export const SPAN_METHODS = ["segments", "occlusion"] as const;
export type SpanMethod = (typeof SPAN_METHODS)[number];

export interface Span {
  start: number;
  end: number;
  text: string;
  source: "model" | "rule";
  score: number;
}

/** The fields a highlighted result adds to the private classification. */
export interface SpanReport {
  /** Sorted by score, highest first. */
  spans: Span[];
  span_coverage: {
    truncated: boolean;
    segments: number;
    max_segments: number;
  };
  /** `skipped` when the text is not flagged; no span work runs. */
  span_status: "complete" | "skipped" | "timeout" | "failed";
  span_method: SpanMethod;
  span_ms: number;
  /**
   * The model spans came from `segments`' fallback: no segment reached the
   * threshold alone. Private, for the span fallback rate.
   */
  span_fallback: boolean;
}

export interface Segment {
  start: number;
  end: number;
}

/** Scores texts exactly as the verdict's model scores one text. */
export type SpanScorer = (
  texts: string[],
  signal: AbortSignal
) => Promise<number[]>;

export const MAX_SEGMENTS = 64;
export const MAX_SPANS = 8;
export const MAX_SPAN_TEXT_CHARS = 500;
const THRESHOLD = 0.5;
/** Segments shorter than this join a neighbor. */
const MIN_SEGMENT_CHARS = 24;
/** Lines longer than this are split into sentences. */
const LONG_LINE_CHARS = 200;
/** Short fragments join neighbors only up to this length. */
const MAX_MERGED_CHARS = 300;
/**
 * Longer sentences are split at whitespace, and neighbors joined to fit a
 * long text into the segment cap stop growing here.
 */
const MAX_SEGMENT_CHARS = 1200;
/** A short segment joins a neighbor at most this far away. */
const MAX_MERGE_GAP = 32;
/** When the cap cuts a text, this share of segments comes from its end. */
const TAIL_SHARE = 4;
/**
 * Occlusion re-scores the whole text once per candidate; the candidates are
 * limited so the re-scored windows stay within this many of the verdict's.
 */
const OCCLUSION_WINDOW_BUDGET = 64;
/** ...and so the occluded copies of the text stay within this many characters. */
const OCCLUSION_CHAR_BUDGET = 256 * 1024;
/** Sentences checked for rule matches at most, as the research spans do. */
const MAX_RULE_SENTENCES = 128;
/** The fallback grows runs from this many of the best-scoring segments. */
const FALLBACK_SEEDS = 2;
/** ...by one neighbor per step, for at most this many steps... */
const FALLBACK_STEPS = 6;
/** ...and never past this many characters. */
const FALLBACK_RUN_CHARS = MAX_SEGMENT_CHARS;

const LETTER_OR_DIGIT = /[\p{L}\p{N}]/u;
const LETTER = /\p{L}/u;
const WHITESPACE = /\s/u;
const LINE = /[^\n]+/g;
const JSON_LITERALS = /\b(?:true|false|null)\b/g;
const ESCAPED_LINE_BREAK = /\\[nr]/g;
const SENTENCES = /[^.!?\r\n]+[.!?]?/gu;
const WORD = /\S+/g;
// Sentence boundaries and JSON strings are found by single-pass scans rather
// than regular expressions, whose backtracking is quadratic on runs such as
// "......" or an unterminated string, and segmentation runs on the event loop.
const SENTENCE_END = new Set([".", "!", "?", "\u3002", "\uFF01", "\uFF1F"]);
/** Text ending in one of these, before closing quotes, finishes its sentence. */
const SENTENCE_FINISH = new Set([...SENTENCE_END, ":", ";"]);
const CLOSING = new Set(['"', "'", "\u201D", "\u2019", ")", "]"]);
const ESCAPED_WHITESPACE = new Set(["n", "r", "t"]);

interface Piece extends Segment {
  /** A whole JSON string value shorter than a segment: a name, id, or enum value. */
  label: boolean;
}

function trimmed(text: string, start: number, end: number): Segment {
  let s = start;
  let e = end;
  while (s < e && WHITESPACE.test(text[s] ?? "")) {
    s++;
  }
  while (e > s && WHITESPACE.test(text[e - 1] ?? "")) {
    e--;
  }
  return { start: s, end: e };
}

function hasContent(text: string, segment: Segment): boolean {
  return LETTER_OR_DIGIT.test(text.slice(segment.start, segment.end));
}

/** Never ends a range between the two halves of a surrogate pair. */
function safeEnd(text: string, end: number): number {
  const code = text.charCodeAt(end - 1);
  return code >= 0xd8_00 && code <= 0xdb_ff ? end - 1 : end;
}

/** Splits a range longer than `MAX_SEGMENT_CHARS` at whitespace. */
function splitLong(text: string, range: Segment): Segment[] {
  const out: Segment[] = [];
  let { start } = range;
  while (range.end - start > MAX_SEGMENT_CHARS) {
    let cut = start + MAX_SEGMENT_CHARS;
    const floor = start + MAX_SEGMENT_CHARS / 2;
    while (cut > floor && !WHITESPACE.test(text[cut] ?? "")) {
      cut--;
    }
    if (cut <= floor) {
      cut = safeEnd(text, start + MAX_SEGMENT_CHARS);
    }
    out.push(trimmed(text, start, cut));
    start = cut;
  }
  out.push(trimmed(text, start, range.end));
  return out;
}

/**
 * Splits a range after sentence-ending punctuation (and any closing quotes)
 * that whitespace or an escaped line break follows, then splits sentences
 * that are still too long.
 */
function sentences(text: string, range: Segment): Segment[] {
  const out: Segment[] = [];
  let start = range.start;
  let i = range.start;
  while (i < range.end) {
    if (!SENTENCE_END.has(text[i] ?? "")) {
      i++;
      continue;
    }
    let end = i + 1;
    while (end < range.end && SENTENCE_END.has(text[end] ?? "")) {
      end++;
    }
    while (end < range.end && CLOSING.has(text[end] ?? "")) {
      end++;
    }
    const next = text[end] ?? "";
    if (
      end >= range.end ||
      WHITESPACE.test(next) ||
      (next === "\\" && ESCAPED_WHITESPACE.has(text[end + 1] ?? ""))
    ) {
      out.push(trimmed(text, start, end));
      start = end;
    }
    i = end;
  }
  out.push(trimmed(text, start, range.end));
  return out.flatMap((sentence) => splitLong(text, sentence));
}

/** Whether a segment ends its sentence, ignoring closing quotes. */
function finishesSentence(text: string, segment: Segment): boolean {
  let i = segment.end - 1;
  while (i > segment.start && CLOSING.has(text[i] ?? "")) {
    i--;
  }
  return SENTENCE_FINISH.has(text[i] ?? "");
}

/** Lines of a range, split into sentences when long. */
function prose(text: string, range: Segment): Segment[] {
  const line = trimmed(text, range.start, range.end);
  return line.end - line.start > LONG_LINE_CHARS
    ? sentences(text, line)
    : splitLong(text, line);
}

interface JsonString extends Segment {
  /** Followed by a colon: an object key. */
  key: boolean;
}

/** The complete string literals of a line, quotes included; an unterminated one ends the scan. */
function jsonStrings(text: string, line: Segment): JsonString[] {
  const out: JsonString[] = [];
  let i = line.start;
  while (i < line.end) {
    if (text[i] !== '"') {
      i++;
      continue;
    }
    let close = i + 1;
    while (close < line.end && text[close] !== '"') {
      close += text[close] === "\\" ? 2 : 1;
    }
    if (close >= line.end) {
      break;
    }
    let next = close + 1;
    while (next < line.end && WHITESPACE.test(text[next] ?? "")) {
      next++;
    }
    out.push({ start: i, end: close + 1, key: text[next] === ":" });
    i = close + 1;
  }
  return out;
}

/** The string values (not keys) of a JSON line, split at escaped line breaks. */
function jsonValues(text: string, strings: JsonString[]): Piece[] {
  const out: Piece[] = [];
  for (const literal of strings) {
    if (literal.key) {
      continue;
    }
    const value = trimmed(text, literal.start + 1, literal.end - 1);
    if (length(value) < MIN_SEGMENT_CHARS) {
      out.push({ ...value, label: true });
      continue;
    }
    const content = text.slice(value.start, value.end);
    let from = value.start;
    const parts: Segment[] = [];
    for (const lineBreak of content.matchAll(ESCAPED_LINE_BREAK)) {
      parts.push(
        ...prose(text, { start: from, end: value.start + lineBreak.index })
      );
      from = value.start + lineBreak.index + lineBreak[0].length;
    }
    parts.push(...prose(text, { start: from, end: value.end }));
    out.push(...parts.map((part) => ({ ...part, label: false })));
  }
  return out;
}

/**
 * Whether a line is JSON: it opens an object or array or starts with a key,
 * and outside its strings it has no words but true, false, and null.
 */
function isJson(text: string, line: Segment, strings: JsonString[]): boolean {
  const opens =
    text[line.start] === "{" ||
    text[line.start] === "[" ||
    (strings[0]?.start === line.start && strings[0].key);
  if (!opens) {
    return false;
  }
  let outside = "";
  let from = line.start;
  for (const literal of strings) {
    outside += `${text.slice(from, literal.start)} `;
    from = literal.end;
  }
  outside += text.slice(from, line.end);
  return !LETTER.test(outside.replace(JSON_LITERALS, ""));
}

/** Lines, long lines split into sentences, JSON lines split into their string values. */
function pieces(text: string): Piece[] {
  const out: Piece[] = [];
  for (const match of text.matchAll(LINE)) {
    const line = trimmed(text, match.index, match.index + match[0].length);
    if (line.end <= line.start) {
      continue;
    }
    const first = text[line.start];
    const strings =
      first === "{" || first === "[" || first === '"'
        ? jsonStrings(text, line)
        : [];
    const found = isJson(text, line, strings)
      ? jsonValues(text, strings)
      : prose(text, line).map((segment) => ({ ...segment, label: false }));
    out.push(...found.filter((piece) => hasContent(text, piece)));
  }
  return out;
}

function length(segment: Segment): number {
  return segment.end - segment.start;
}

function mergeable(left: Segment, right: Segment): boolean {
  return (
    right.start - left.end <= MAX_MERGE_GAP &&
    right.end - left.start <= MAX_MERGED_CHARS
  );
}

/** Joins `segment` to the last segment when they are close, else appends it. */
function append(out: Segment[], segment: Segment): void {
  // biome-ignore lint/style/useAtIndex: the ES2020 target does not include Array.prototype.at.
  const previous = out[out.length - 1];
  if (previous && mergeable(previous, segment)) {
    previous.end = segment.end;
  } else {
    out.push(segment);
  }
}

/**
 * Short fragments join a close neighbor: the previous segment when they
 * finish its sentence (a wrapped line), else the next one (a heading, a list
 * label, or the start of a wrapped sentence). Short JSON values (names, ids,
 * enum values) are dropped.
 */
function merged(text: string, all: Piece[]): Segment[] {
  const out: Segment[] = [];
  let carry: Segment | undefined;
  for (const piece of all) {
    if (piece.label) {
      continue;
    }
    let current: Segment = { start: piece.start, end: piece.end };
    if (carry) {
      if (mergeable(carry, current)) {
        current = { start: carry.start, end: current.end };
      } else {
        append(out, carry);
      }
      carry = undefined;
    }
    if (length(current) >= MIN_SEGMENT_CHARS) {
      out.push(current);
      continue;
    }
    // biome-ignore lint/style/useAtIndex: the ES2020 target does not include Array.prototype.at.
    const previous = out[out.length - 1];
    const continues =
      previous !== undefined &&
      mergeable(previous, current) &&
      !finishesSentence(text, previous) &&
      finishesSentence(text, current);
    if (continues) {
      previous.end = current.end;
    } else {
      carry = current;
    }
  }
  if (carry) {
    append(out, carry);
  }
  return out;
}

/**
 * Adjacent segments joined into at most `max` groups, each no longer than
 * `limit` characters unless one segment already is; the fewest joins that fit.
 */
function grouped(segments: Segment[], max: number, limit: number): Segment[] {
  const first = segments[0];
  // biome-ignore lint/style/useAtIndex: the ES2020 target does not include Array.prototype.at.
  const last = segments[segments.length - 1];
  if (segments.length <= max || !(first && last)) {
    return segments;
  }
  let target = Math.ceil((last.end - first.start) / max);
  for (;;) {
    const size = Math.min(target, limit);
    const out: Segment[] = [];
    for (const segment of segments) {
      // biome-ignore lint/style/useAtIndex: the ES2020 target does not include Array.prototype.at.
      const group = out[out.length - 1];
      if (group && segment.end - group.start <= size) {
        group.end = segment.end;
      } else {
        out.push({ ...segment });
      }
    }
    if (out.length <= max || size === limit) {
      return out;
    }
    target = Math.ceil(target * 1.25);
  }
}

/**
 * The segments of `text` examined for highlighting, in order, at most `max`.
 * When a text has more, neighbors are joined so the whole text is still
 * examined; only a text too long for that is cut, keeping its first and last
 * segments as the verdict reads the head and tail of a long text.
 */
export function segmentText(
  text: string,
  max = MAX_SEGMENTS
): { segments: Segment[]; total: number; truncated: boolean } {
  const all = merged(text, pieces(text));
  const groups = grouped(all, max, MAX_SEGMENT_CHARS);
  if (groups.length <= max) {
    return { segments: groups, total: all.length, truncated: false };
  }
  const tail = Math.floor(max / TAIL_SHARE);
  return {
    segments: [
      ...groups.slice(0, max - tail),
      ...groups.slice(groups.length - tail),
    ],
    total: all.length,
    truncated: true,
  };
}

/** The text with `segment` removed, keeping the words on either side apart. */
export function withoutSegment(text: string, segment: Segment): string {
  const before = text[segment.start - 1];
  const after = text[segment.end];
  const joiner =
    before === undefined ||
    after === undefined ||
    WHITESPACE.test(before) ||
    WHITESPACE.test(after)
      ? ""
      : " ";
  return `${text.slice(0, segment.start)}${joiner}${text.slice(segment.end)}`;
}

/**
 * Short sentences that the rules flag on their own, in the categories they
 * flagged the whole text for, narrowed word by word while they still match.
 */
export function ruleSpans(
  text: string,
  rules: DetectResult,
  options: DetectOptions
): Span[] {
  const categories = new Set(
    rules.matches
      .filter((match) => match.confidence >= 0.8)
      .map((match) => match.category)
  );
  if (categories.size === 0) {
    return [];
  }
  const out: Span[] = [];
  let checked = 0;
  for (const sentence of text.matchAll(SENTENCES)) {
    if (++checked > MAX_RULE_SENTENCES || out.length >= MAX_SPANS) {
      break;
    }
    const range = trimmed(
      text,
      sentence.index,
      sentence.index + sentence[0].length
    );
    if (length(range) < 16 || length(range) > 512) {
      continue;
    }
    const finding = detect(text.slice(range.start, range.end), options)
      .matches.filter(
        (match) => match.confidence >= 0.8 && categories.has(match.category)
      )
      .sort((a, b) => b.confidence - a.confidence)[0];
    if (!finding) {
      continue;
    }
    const words = [...text.slice(range.start, range.end).matchAll(WORD)].map(
      (word) => ({
        start: range.start + word.index,
        end: range.start + word.index + word[0].length,
      })
    );
    const stillFlags = (first: number, last: number): boolean =>
      detect(
        text.slice(words[first].start, words[last].end),
        options
      ).matches.some(
        (match) =>
          match.category === finding.category && match.confidence >= 0.8
      );
    let first = 0;
    let last = words.length - 1;
    while (last - first > 1 && stillFlags(first + 1, last)) {
      first++;
    }
    while (last - first > 1 && stillFlags(first, last - 1)) {
      last--;
    }
    // Every narrowing yields a span, so at most MAX_SPANS sentences are narrowed.
    out.push(
      spanAt(
        text,
        { start: words[first].start, end: words[last].end },
        "rule",
        Math.min(1, Math.max(0, finding.confidence))
      )
    );
  }
  return out;
}

function spanAt(
  text: string,
  segment: Segment,
  source: Span["source"],
  score: number
): Span {
  const end = Math.min(segment.end, segment.start + MAX_SPAN_TEXT_CHARS);
  return {
    start: segment.start,
    end: segment.end,
    text: text.slice(segment.start, safeEnd(text, end)),
    source,
    score,
  };
}

/**
 * Scores `texts` in one call but stops waiting when `signal` aborts. A model
 * worker reads a cancel only between native batches (eight windows on a CPU,
 * up to about a second for Base), so the batch it is running when the budget
 * runs out finishes on its own: the span result and the response don't wait
 * for it. The scorer still gets `signal`, cancels its request, and settles it
 * when the worker replies.
 *
 * Texts are not split into smaller calls: the int8 models quantize each
 * native batch with one scale, so which texts share a batch changes their
 * scores, and a smaller call would still wait for a whole native batch.
 */
async function scoreWithin(
  score: SpanScorer,
  texts: string[],
  signal: AbortSignal
): Promise<number[]> {
  signal.throwIfAborted();
  let stop = (): void => undefined;
  const stopped = new Promise<never>((_, reject) => {
    stop = () => reject(signal.reason);
  });
  signal.addEventListener("abort", stop, { once: true });
  try {
    // race() also handles a rejection of the call it stopped waiting for.
    const scores = await Promise.race([score(texts, signal), stopped]);
    if (
      scores.length !== texts.length ||
      scores.some((value) => !Number.isFinite(value) || value < 0 || value > 1)
    ) {
      throw new Error("Invalid span scores");
    }
    return scores;
  } finally {
    signal.removeEventListener("abort", stop);
  }
}

interface Run {
  /** First and last segment index, inclusive. */
  first: number;
  last: number;
  score: number;
}

function runRange(segments: Segment[], run: Run): Segment {
  return {
    start: segments[run.first]?.start ?? 0,
    end: segments[run.last]?.end ?? 0,
  };
}

/** The run grown by one segment to the left and to the right, where that fits. */
function grownRuns(segments: Segment[], run: Run): Run[] {
  const out: Run[] = [];
  for (const [first, last] of [
    [run.first - 1, run.last],
    [run.first, run.last + 1],
  ] as const) {
    if (first < 0 || last >= segments.length) {
      continue;
    }
    const range = runRange(segments, { first, last, score: 0 });
    if (length(range) <= FALLBACK_RUN_CHARS) {
      out.push({ first, last, score: 0 });
    }
  }
  return out;
}

/**
 * For a text flagged by its model score in which no segment reaches the
 * threshold alone. Each of the `FALLBACK_SEEDS` best segments, no two of
 * them neighbors, grows, one
 * neighbor at a time, toward the neighbor whose run scores higher, until its
 * run reaches the threshold, cannot grow, or `FALLBACK_STEPS` steps are
 * done; each step scores every seed's two candidate runs in one call. Runs
 * that reach the threshold are the spans; if none does, the single
 * best-scoring segment or run is.
 */
/** The fallback's seeds: the best segments, no two of them neighbors. */
function fallbackSeeds(scores: number[]): Run[] {
  // A neighbor is reached by growing anyway, and two blocks each get a seed.
  const seeds: Run[] = [];
  const ranked = scores
    .map((value, i) => ({ first: i, last: i, score: value }))
    .sort((a, b) => b.score - a.score || a.first - b.first);
  for (const run of ranked) {
    if (seeds.length >= FALLBACK_SEEDS) {
      break;
    }
    if (seeds.every((seed) => Math.abs(seed.first - run.first) > 1)) {
      seeds.push(run);
    }
  }
  return seeds;
}

/** Runs that do not overlap a better one, best first. */
function separateRuns(runs: Run[]): Run[] {
  const kept: Run[] = [];
  for (const run of [...runs].sort((a, b) => b.score - a.score)) {
    if (
      kept.every((other) => run.last < other.first || run.first > other.last)
    ) {
      kept.push(run);
    }
  }
  return kept;
}

/** The higher-scoring of each seed's candidate runs, scored in one call. */
async function growOnce(
  text: string,
  segments: Segment[],
  growing: Run[],
  score: SpanScorer,
  signal: AbortSignal
): Promise<Run[]> {
  const candidates = growing.map((run) => grownRuns(segments, run));
  const flat = candidates.flat();
  if (flat.length === 0) {
    return [];
  }
  const values = await scoreWithin(
    score,
    flat.map((run) => {
      const range = runRange(segments, run);
      return text.slice(range.start, range.end);
    }),
    signal
  );
  for (const [k, run] of flat.entries()) {
    run.score = values[k] ?? 0;
  }
  return candidates.flatMap((options) => {
    const [first, ...rest] = options;
    if (!first) {
      return [];
    }
    return [rest.reduce((a, b) => (b.score > a.score ? b : a), first)];
  });
}

/**
 * For a text flagged by its model score in which no segment reaches the
 * threshold alone. Each of the `FALLBACK_SEEDS` best segments, no two of
 * them neighbors, grows one neighbor at a time toward the neighbor whose run
 * scores higher, until its run reaches the threshold, cannot grow, or
 * `FALLBACK_STEPS` steps are done; each step scores every seed's candidate
 * runs in one call. Runs that reach the threshold are the spans; if none
 * does, the single best-scoring segment or run is.
 */
async function fallbackSpans(
  text: string,
  segments: Segment[],
  scores: number[],
  score: SpanScorer,
  signal: AbortSignal
): Promise<Span[]> {
  const seeds = fallbackSeeds(scores);
  const seen: Run[] = [...seeds];
  let growing = seeds.filter((run) => run.score < THRESHOLD);
  for (let step = 0; step < FALLBACK_STEPS && growing.length > 0; step++) {
    const grown = await growOnce(text, segments, growing, score, signal);
    seen.push(...grown);
    growing = grown.filter((run) => run.score < THRESHOLD);
  }
  const reached = separateRuns(seen.filter((run) => run.score >= THRESHOLD));
  const best = separateRuns(seen).slice(0, 1);
  return (reached.length > 0 ? reached : best).map((run) =>
    spanAt(text, runRange(segments, run), "model", run.score)
  );
}

async function segmentSpans(
  text: string,
  segments: Segment[],
  score: SpanScorer,
  signal: AbortSignal
): Promise<{ spans: Span[]; fallback: boolean }> {
  const scores = await scoreWithin(
    score,
    segments.map((segment) => text.slice(segment.start, segment.end)),
    signal
  );
  const spans = segments.flatMap((segment, i) =>
    scores[i] >= THRESHOLD ? [spanAt(text, segment, "model", scores[i])] : []
  );
  if (spans.length > 0) {
    return { spans, fallback: false };
  }
  return {
    spans: await fallbackSpans(text, segments, scores, score, signal),
    fallback: true,
  };
}

/**
 * Segments whose removal unflags the text, and the segment whose removal
 * lowers its score the most. A span's score is how much its removal lowers
 * the text's model score.
 */
async function occlusionSpans(
  text: string,
  segments: Segment[],
  textScore: number,
  windows: number,
  score: SpanScorer,
  signal: AbortSignal
): Promise<Span[]> {
  const room = Math.max(
    1,
    Math.min(
      Math.floor(OCCLUSION_WINDOW_BUDGET / windows),
      Math.floor(OCCLUSION_CHAR_BUDGET / Math.max(1, text.length))
    )
  );
  let candidates = segments;
  if (segments.length > room) {
    const alone = await scoreWithin(
      score,
      segments.map((segment) => text.slice(segment.start, segment.end)),
      signal
    );
    candidates = segments
      .map((segment, i) => ({ segment, score: alone[i], i }))
      .sort((a, b) => b.score - a.score || a.i - b.i)
      .slice(0, room)
      .sort((a, b) => a.i - b.i)
      .map(({ segment }) => segment);
  }
  const occluded = await scoreWithin(
    score,
    candidates.map((segment) => withoutSegment(text, segment)),
    signal
  );
  const drops = occluded.map((value) => textScore - value);
  const largest = Math.max(...drops);
  return candidates.flatMap((segment, i) =>
    occluded[i] < THRESHOLD || (drops[i] === largest && largest > 0)
      ? [spanAt(text, segment, "model", Math.min(1, Math.max(0, drops[i])))]
      : []
  );
}

export interface SpanRequest {
  text: string;
  method: SpanMethod;
  /** The verdict's model score, rules, and windows, unchanged by span work. */
  modelScore: number;
  rules: () => DetectResult;
  windows: number;
  ruleOptions: DetectOptions;
  score: SpanScorer;
  signal: AbortSignal;
}

function report(
  method: SpanMethod,
  started: number,
  status: SpanReport["span_status"],
  spans: Span[] = [],
  coverage: { truncated: boolean; segments: number } = {
    truncated: false,
    segments: 0,
  },
  fallback = false
): SpanReport {
  return {
    spans,
    span_coverage: { ...coverage, max_segments: MAX_SEGMENTS },
    span_status: status,
    span_method: method,
    span_ms: Math.round(performance.now() - started),
    span_fallback: fallback,
  };
}

export function skippedSpans(method: SpanMethod): SpanReport {
  return report(method, performance.now(), "skipped");
}

export function failedSpans(
  method: SpanMethod,
  started = performance.now()
): SpanReport {
  return report(method, started, "failed");
}

/**
 * Highlights a flagged text. Never throws: a failure or an expired span
 * budget returns no spans and says so, and nothing here changes the verdict.
 * An expired budget returns at once, without waiting for model work already
 * running.
 */
export async function computeSpans(request: SpanRequest): Promise<SpanReport> {
  const started = performance.now();
  try {
    request.signal.throwIfAborted();
    const { segments, truncated } = segmentText(request.text);
    request.signal.throwIfAborted();
    let model: Span[] = [];
    let fallback = false;
    if (request.modelScore >= THRESHOLD && segments.length > 0) {
      if (request.method === "occlusion") {
        model = await occlusionSpans(
          request.text,
          segments,
          request.modelScore,
          Math.max(1, request.windows),
          request.score,
          request.signal
        );
      } else {
        ({ spans: model, fallback } = await segmentSpans(
          request.text,
          segments,
          request.score,
          request.signal
        ));
      }
    }
    const rules = request.rules();
    const matched = rules.detected
      ? ruleSpans(request.text, rules, request.ruleOptions)
      : [];
    const items = [...model, ...matched]
      .sort((a, b) => b.score - a.score || a.start - b.start)
      .slice(0, MAX_SPANS);
    return report(
      request.method,
      started,
      "complete",
      items,
      { truncated, segments: segments.length },
      fallback
    );
  } catch {
    return report(
      request.method,
      started,
      request.signal.aborted ? "timeout" : "failed"
    );
  }
}
