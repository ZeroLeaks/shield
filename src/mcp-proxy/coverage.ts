/**
 * Full coverage for hosted checks in the proxy. A hosted model reads a
 * bounded number of tokens of one input, so long text is checked here in
 * overlapping pieces small enough to be read whole.
 */

import { DEFAULT_SHIELD_CHANNEL, type ShieldChannel } from "../channels";
import {
  type DetectContext,
  type DetectOptions,
  type DetectResult,
  mergeDetectResults,
} from "../detect";
import {
  attachHooks,
  type BatchItem,
  type DetectorHooks,
  hostedHooks,
} from "../detector-hooks";
import { ShieldError } from "../errors";
import type { BatchingHostedDetector } from "../hosted";
import {
  type HostedFields,
  isHostedResult,
  wasSkipped,
} from "../hosted-result";
import { isBlank, splitsPair, type TextPiece, wellFormed } from "../text-input";

/** The most text one piece holds, in ASCII characters. */
export const PIECE_SIZE = 10_000;
const PIECE_OVERLAP = 1000;
/** The most text of one input that is checked. */
export const MAX_CHECKED_LENGTH = 200_000;
/** How often a piece that still came back truncated is halved. */
const MAX_RESPLITS = 3;
const MIN_RESPLIT_LENGTH = 500;
/** Extra text resplitting may send for one input. */
const MAX_RESPLIT_LENGTH = 100_000;
const MAX_GROUP_PIECES = 8;

/** Text per request, so each stays well inside the API's deadline. */
function groupSize(model: string | undefined): number {
  switch (model) {
    case "shield":
      return 40_000;
    case "shield-base":
      return 30_000;
    default:
      return 20_000;
  }
}

/** Whether a clean verdict covered only part of its input. */
export function isIncomplete(result: DetectResult): boolean {
  return (
    !result.detected &&
    isHostedResult(result) &&
    !wasSkipped(result) &&
    result.shield.coverage?.truncated === true
  );
}

/** What one code unit costs of a piece: non-ASCII text takes more tokens. */
function weight(code: number): number {
  if (code < 0x80) {
    return 1;
  }
  return code < 0x8_00 ? 2 : 3;
}

function weightOf(text: string): number {
  let total = 0;
  for (let i = 0; i < text.length; i++) {
    total += weight(text.charCodeAt(i));
  }
  return total;
}

function fits(text: string): boolean {
  if (text.length > PIECE_SIZE) {
    return false;
  }
  return text.length * 3 <= PIECE_SIZE || weightOf(text) <= PIECE_SIZE;
}

function cut(text: string, index: number): number {
  return splitsPair(text, index) ? index - 1 : index;
}

/** Where the piece starting at `start` ends. */
function pieceEnd(text: string, start: number, limit: number): number {
  let total = 0;
  let end = start;
  while (end < limit) {
    total += weight(text.charCodeAt(end));
    if (total > PIECE_SIZE) {
      break;
    }
    end++;
  }
  return cut(text, end);
}

/** Where the last piece of `text` starts. */
function tailStart(text: string): number {
  let total = 0;
  let start = text.length;
  while (start > 0) {
    total += weight(text.charCodeAt(start - 1));
    if (total > PIECE_SIZE) {
      break;
    }
    start--;
  }
  return splitsPair(text, start) ? start + 1 : start;
}

function piecesBetween(text: string, limit: number): TextPiece[] {
  const pieces: TextPiece[] = [];
  let start = 0;
  for (;;) {
    const end = pieceEnd(text, start, limit);
    pieces.push({ text: text.slice(start, end), start });
    if (end >= limit) {
      return pieces;
    }
    const overlap = Math.min(PIECE_OVERLAP, Math.floor((end - start) / 4));
    start = cut(text, end - overlap);
  }
}

/**
 * The pieces of `text` to check. Past the cap, its beginning and its last
 * piece are checked and `whole` is false.
 */
export function coveragePieces(text: string): {
  pieces: TextPiece[];
  whole: boolean;
} {
  if (text.length <= MAX_CHECKED_LENGTH) {
    return { pieces: piecesBetween(text, text.length), whole: true };
  }
  const start = tailStart(text);
  const tail = { text: text.slice(start), start };
  const head = cut(text, MAX_CHECKED_LENGTH - tail.text.length);
  return { pieces: [...piecesBetween(text, head), tail], whole: false };
}

function halves(piece: TextPiece): TextPiece[] {
  const { text, start } = piece;
  const middle = Math.floor(text.length / 2);
  const shared = Math.floor(
    Math.min(PIECE_OVERLAP, Math.floor(text.length / 8)) / 2
  );
  const from = cut(text, middle - shared);
  return [
    { text: text.slice(0, cut(text, middle + shared)), start },
    { text: text.slice(from), start: start + from },
  ];
}

function shifted(result: DetectResult, start: number): DetectResult {
  if (start === 0 || !(isHostedResult(result) && result.shield.spans)) {
    return result;
  }
  const moved: HostedFields = {
    ...result,
    shield: {
      ...result.shield,
      spans: result.shield.spans.map((span) => ({
        ...span,
        start: span.start + start,
        end: span.end + start,
      })),
    },
  };
  return moved;
}

function truncated(result: DetectResult): DetectResult {
  if (!isHostedResult(result)) {
    return result;
  }
  const coverage = result.shield.coverage ?? { windows: 1, max_windows: 1 };
  const out: HostedFields = {
    ...result,
    shield: { ...result.shield, coverage: { ...coverage, truncated: true } },
  };
  return out;
}

function aborted(): ShieldError {
  return new ShieldError("Shield detection was canceled.", "SHIELD_ABORTED");
}

type Batch = (
  items: BatchItem[],
  signal: AbortSignal | undefined
) => Promise<DetectResult[]>;

async function checkedBatch(
  batch: Batch,
  items: BatchItem[],
  signal: AbortSignal | undefined
): Promise<DetectResult[]> {
  if (signal?.aborted) {
    throw aborted();
  }
  const results = await batch(items, signal);
  if (results.length !== items.length || results.some((r) => !r)) {
    throw new ShieldError(
      "Shield returned an invalid detection response.",
      "SHIELD_INVALID_RESPONSE"
    );
  }
  return results;
}

interface Checker {
  batch: Batch;
  group: number;
  /** Whether a partly covered verdict is refused anyway, so checking on is wasted. */
  refusesPartial: boolean;
}

/** Takes the next pieces that fit one request off `queue`. */
function nextGroup(queue: TextPiece[], size: number): TextPiece[] {
  const group: TextPiece[] = [];
  let total = 0;
  while (queue.length > 0 && group.length < MAX_GROUP_PIECES) {
    const cost = weightOf(queue[0].text);
    if (group.length > 0 && total + cost > size) {
      break;
    }
    total += cost;
    group.push(queue.shift() as TextPiece);
  }
  return group;
}

interface Run {
  checker: Checker;
  item: BatchItem;
  signal: AbortSignal | undefined;
  /** Text resplitting may still send. */
  spare: number;
  /** Set once part of the input is known to stay unchecked. */
  partial: boolean;
}

function canResplit(run: Run, piece: TextPiece, depth: number): boolean {
  return (
    depth < MAX_RESPLITS &&
    piece.text.length >= MIN_RESPLIT_LENGTH &&
    run.spare >= piece.text.length
  );
}

const anyDetected = (results: DetectResult[]): boolean =>
  results.some((result) => result.detected);

/** `verdict`, or the verdict for the halves of `piece` when it was truncated. */
async function refined(
  run: Run,
  piece: TextPiece,
  verdict: DetectResult,
  depth: number
): Promise<DetectResult> {
  if (!isIncomplete(verdict)) {
    return verdict;
  }
  if (!canResplit(run, piece, depth)) {
    // Coverage of this input stays partial, so no other piece is halved.
    run.partial = true;
    run.spare = 0;
    return verdict;
  }
  run.spare -= piece.text.length;
  const again = await checkPieces(run, halves(piece), depth + 1);
  return again.length > 0 ? mergeDetectResults(again) : verdict;
}

/** Verdicts for `pieces`, a group at a time, up to the first detection. */
async function checkPieces(
  run: Run,
  pieces: TextPiece[],
  depth: number
): Promise<DetectResult[]> {
  const queue = pieces.filter((piece) => !isBlank(piece.text));
  const results: DetectResult[] = [];
  const done = () =>
    anyDetected(results) ||
    (run.partial && run.checker.refusesPartial && results.length > 0);
  while (queue.length > 0 && !done()) {
    const group = nextGroup(queue, run.checker.group);
    const verdicts = (
      await checkedBatch(
        run.checker.batch,
        group.map((piece) => ({ ...run.item, input: piece.text })),
        run.signal
      )
    ).map((verdict, i) => shifted(verdict, group[i].start));
    if (anyDetected(verdicts)) {
      return [...results, ...verdicts];
    }
    for (const [i, piece] of group.entries()) {
      const verdict = await refined(run, piece, verdicts[i], depth);
      results.push(verdict);
      if (verdict.detected) {
        break;
      }
    }
  }
  return results;
}

function newRun(
  checker: Checker,
  item: BatchItem,
  signal: AbortSignal | undefined
): Run {
  return {
    checker,
    item,
    signal,
    spare: MAX_RESPLIT_LENGTH,
    partial: false,
  };
}

/** The verdict for text too long for one piece. */
async function checkLong(
  checker: Checker,
  item: BatchItem,
  signal: AbortSignal | undefined
): Promise<DetectResult> {
  const { pieces, whole } = coveragePieces(wellFormed(item.input));
  const run = newRun(checker, item, signal);
  if (!whole) {
    run.partial = true;
    run.spare = 0;
  }
  const results = await checkPieces(run, pieces, 0);
  if (results.length === 0) {
    // Only whitespace was in reach. Ask for the verdict blank input gets.
    const [blank] = await checkedBatch(
      checker.batch,
      [{ ...item, input: "" }],
      signal
    );
    return whole ? blank : truncated(blank);
  }
  const result = mergeDetectResults(results);
  return whole || result.detected ? result : truncated(result);
}

/** The verdict for short text, checked again in halves when it was truncated. */
function complete(
  checker: Checker,
  item: BatchItem,
  result: DetectResult,
  signal: AbortSignal | undefined
): Promise<DetectResult> | DetectResult {
  if (!isIncomplete(result)) {
    return result;
  }
  const piece = { text: wellFormed(item.input), start: 0 };
  return refined(newRun(checker, item, signal), piece, result, 0);
}

type SlowDetector = NonNullable<DetectOptions["secondaryDetector"]>;

/** Decides what a verdict becomes before the wrappers see it. */
export type Settle = (result: DetectResult) => DetectResult;

interface Layer {
  one(
    input: string,
    result: DetectResult,
    context: DetectContext | undefined
  ): Promise<DetectResult | null>;
  many: Batch;
  each?(
    items: BatchItem[],
    signal: AbortSignal | undefined
  ): Promise<DetectResult>[];
}

const WRAPPED = new WeakSet<object>();

/** `options` with its hosted detector replaced by `layer`, hooks kept. */
function layered(
  options: DetectOptions,
  hooks: DetectorHooks,
  layer: Layer
): DetectOptions {
  const next: DetectorHooks = { ...hooks, detectMany: layer.many };
  if (hooks.settleMany && layer.each) {
    next.settleMany = layer.each;
  }
  const detector = attachHooks<SlowDetector>(
    (input, result, context) => layer.one(input, result, context),
    next
  );
  if (WRAPPED.has(hooks)) {
    WRAPPED.add(next);
  }
  return {
    ...options,
    secondaryDetector: detector,
    escalate: { ...options.escalate, minScore: 0, detector },
  };
}

/** Keeps a rejection nobody awaits yet from surfacing as unhandled. */
function quiet<T>(promise: Promise<T>): Promise<T> {
  promise.catch(() => undefined);
  return promise;
}

function isLong(item: BatchItem): boolean {
  return !(fits(item.input) || isBlank(item.input));
}

function coverageLayer(
  inner: SlowDetector,
  hooks: DetectorHooks,
  checker: Checker
): Layer {
  const settleMany = hooks.settleMany?.bind(hooks);
  return {
    async one(input, result, context) {
      const item: BatchItem = {
        input,
        channel: context?.channel ?? DEFAULT_SHIELD_CHANNEL,
      };
      if (isLong(item)) {
        return await checkLong(checker, item, context?.signal);
      }
      const verdict = await inner(input, result, context);
      return (
        verdict && (await complete(checker, item, verdict, context?.signal))
      );
    },
    async many(items, signal) {
      const short = items.filter((item) => !isLong(item));
      const known =
        short.length > 0
          ? await checkedBatch(
              (batch, s) => hooks.detectMany(batch, s),
              short,
              signal
            )
          : [];
      const results: DetectResult[] = [];
      let next = 0;
      for (const item of items) {
        results.push(
          isLong(item)
            ? await checkLong(checker, item, signal)
            : await complete(checker, item, known[next++], signal)
        );
      }
      return results;
    },
    each:
      settleMany &&
      ((items, signal) => {
        const short = items.filter((item) => !isLong(item));
        const known = short.length > 0 ? settleMany(short, signal) : [];
        let next = 0;
        return items.map((item) =>
          quiet(
            isLong(item)
              ? checkLong(checker, item, signal)
              : Promise.resolve(known[next++]).then((verdict) =>
                  complete(checker, item, verdict, signal)
                )
          )
        );
      }),
  };
}

function withCoverage(
  options: DetectOptions,
  batch: Batch | undefined,
  model: string | undefined,
  refusesPartial: boolean
): DetectOptions {
  const hooks = hostedHooks(options);
  const inner = options.secondaryDetector;
  if (!(hooks && inner) || WRAPPED.has(hooks)) {
    return options;
  }
  const checker: Checker = {
    batch: batch ?? ((items, signal) => hooks.detectMany(items, signal)),
    group: groupSize(model),
    refusesPartial,
  };
  const wrapped = layered(options, hooks, coverageLayer(inner, hooks, checker));
  WRAPPED.add(hostedHooks(wrapped) as DetectorHooks);
  return wrapped;
}

/** The channel the detector's hooks would send `item` under. */
function channelOf(item: BatchItem, own: ShieldChannel | undefined) {
  return item.exact || item.channel !== DEFAULT_SHIELD_CHANNEL
    ? item.channel
    : (own ?? DEFAULT_SHIELD_CHANNEL);
}

/**
 * `detector.options()`, checking long text in overlapping pieces through
 * `detectBatch`. A clean verdict stays truncated only when part of the text
 * could not be checked. With `refusesPartial`, checking stops soon after
 * that is certain.
 */
export function fullCoverageOptions(
  detector: BatchingHostedDetector<string>,
  refusesPartial = false
): DetectOptions {
  const options = detector.options();
  const own = hostedHooks(options)?.channel;
  return withCoverage(
    options,
    (items, signal) =>
      detector.detectBatch(
        items.map((item) => ({
          text: item.input,
          channel: channelOf(item, own),
        })),
        signal ? { signal } : {}
      ),
    detector.model,
    refusesPartial
  );
}

/** The same for hosted options whose detector isn't at hand. Other options pass unchanged. */
export function ensureFullCoverage(
  options: DetectOptions,
  refusesPartial = false
): DetectOptions {
  return withCoverage(options, undefined, undefined, refusesPartial);
}

/** Hosted `options` whose every verdict goes through `settle`. */
export function settleVerdicts(
  options: DetectOptions,
  settle: Settle
): DetectOptions {
  const hooks = hostedHooks(options);
  const inner = options.secondaryDetector;
  if (!(hooks && inner)) {
    return options;
  }
  const settleMany = hooks.settleMany?.bind(hooks);
  return layered(options, hooks, {
    async one(input, result, context) {
      const verdict = await inner(input, result, context);
      return verdict && settle(verdict);
    },
    many: async (items, signal) =>
      (await hooks.detectMany(items, signal)).map(settle),
    each:
      settleMany &&
      ((items, signal) =>
        settleMany(items, signal).map((verdict) =>
          quiet(Promise.resolve(verdict).then(settle))
        )),
  });
}

export const INCOMPLETE = "incomplete_coverage";

export function incompleteError(): ShieldError {
  return new ShieldError(
    "Shield did not confirm full input coverage.",
    "SHIELD_INCOMPLETE_COVERAGE"
  );
}

export function isIncompleteError(error: unknown): boolean {
  return (
    error instanceof ShieldError && error.code === "SHIELD_INCOMPLETE_COVERAGE"
  );
}

/** Whether `categories` name incomplete coverage and nothing else. */
export function onlyIncomplete(categories: readonly string[]): boolean {
  return categories.length > 0 && categories.every((c) => c === INCOMPLETE);
}

/** `result` as a detection, so a partly checked tool is handled as a flagged one. */
export function flaggedIncomplete(result: DetectResult): DetectResult {
  return {
    ...result,
    detected: true,
    risk: "medium",
    matches: [{ category: INCOMPLETE, pattern: INCOMPLETE, confidence: 1 }],
  };
}
