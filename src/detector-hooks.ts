/**
 * What the hosted client tells `detect.ts` and the wrappers about the
 * detector functions it hands out, without either importing the client.
 */

import type { ShieldChannel } from "./channels";
import type { DetectContext, DetectOptions, DetectResult } from "./detect";

export interface BatchItem {
  input: string;
  channel: ShieldChannel;
  /**
   * The caller resolved `channel`, so `unspecified` is meant and does not
   * fall back to the detector's own channel.
   */
  exact?: boolean;
  /**
   * Check `input` in overlapping pieces of at most this many UTF-16 code
   * units. Only hooks with `splitsInput` honor it.
   */
  pieceSize?: number;
  /**
   * Check at most this many UTF-16 code units from the start of `input`
   * and report the rest as not covered.
   */
  limit?: number;
}

export interface DetectorHooks {
  /** The channel set when the hosted detector was created. */
  channel?: ShieldChannel;
  /** Whether `BatchItem.pieceSize` is honored. */
  splitsInput?: boolean;
  /** Whether `BatchItem.limit` is honored. */
  limitsInput?: boolean;
  /** Verdicts for several inputs, in order. The first failure rejects all. */
  detectMany(
    items: BatchItem[],
    signal: AbortSignal | undefined
  ): Promise<DetectResult[]>;
  /**
   * Like `detectMany`, but each verdict settles on its own, as soon as it
   * is known, so one failure does not hide an earlier detection.
   */
  settleMany?(
    items: BatchItem[],
    signal: AbortSignal | undefined
  ): Promise<DetectResult>[];
}

// A registered symbol, so a CommonJS and an ES module copy of the SDK in
// one process recognize each other's detectors.
const HOOKS = Symbol.for("@zeroleaks/shield/detector-hooks");

interface Hooked {
  [HOOKS]?: DetectorHooks;
}

export function attachHooks<F extends object>(
  detector: F,
  hooks: DetectorHooks
): F {
  Object.defineProperty(detector, HOOKS, { value: hooks });
  return detector;
}

export function hooksOf(detector: unknown): DetectorHooks | undefined {
  return typeof detector === "function"
    ? (detector as unknown as Hooked)[HOOKS]
    : undefined;
}

/** The hooks of `options` when every input goes to one hosted detector. */
export function hostedHooks(options: DetectOptions): DetectorHooks | undefined {
  const { secondaryDetector, escalate } = options;
  if (
    !escalate ||
    escalate.detector !== secondaryDetector ||
    (escalate.minScore ?? 0.15) > 0
  ) {
    return;
  }
  return hooksOf(secondaryDetector);
}

/** The detector's own channel, while `options` still carry it unchanged. */
export function detectorChannel(
  options: DetectOptions
): ShieldChannel | undefined {
  const own = hooksOf(options.secondaryDetector)?.channel;
  return own !== undefined && own === options.channel ? own : undefined;
}

// Registered like `HOOKS`, so another copy of the SDK reads these marks.
const EXACT = Symbol.for("@zeroleaks/shield/exact-channel");
const HINTS = Symbol.for("@zeroleaks/shield/context-hints");

/** What a `DetectContext` carries for hosted detectors beyond its fields. */
export type ContextHints = Pick<BatchItem, "exact" | "pieceSize" | "limit">;

const LIMIT = Symbol.for("@zeroleaks/shield/input-limit");

/** A copy of `options` that has hosted detectors check `limit` characters. */
export function markLimit(
  options: DetectOptions,
  limit: number
): DetectOptions {
  const marked: DetectOptions & { [LIMIT]?: number } = {
    ...options,
    [LIMIT]: limit,
  };
  return marked;
}

export function limitOf(options: DetectOptions): number | undefined {
  return (options as { [LIMIT]?: number })[LIMIT];
}

/** A copy of `options` marked exact. Enumerable, so spreads keep the mark. */
export function markExact(options: DetectOptions): DetectOptions {
  const marked: DetectOptions & { [EXACT]?: boolean } = {
    ...options,
    [EXACT]: true,
  };
  return marked;
}

export function isExact(options: DetectOptions): boolean {
  return (options as { [EXACT]?: unknown })[EXACT] === true;
}

/** Attaches `hints` to `context` without adding a visible field. */
export function withHints(
  context: DetectContext,
  hints: ContextHints
): DetectContext {
  Object.defineProperty(context, HINTS, { value: hints });
  return context;
}

export function hintsOf(context: DetectContext | undefined): ContextHints {
  return (context as { [HINTS]?: ContextHints } | undefined)?.[HINTS] ?? {};
}

/** Runs `task` over `items` with at most `limit` running, keeping order. */
export async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  task: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  let failed = false;
  const worker = async (): Promise<void> => {
    while (!failed && next < items.length) {
      const index = next++;
      try {
        results[index] = await task(items[index], index);
      } catch (error) {
        failed = true;
        throw error;
      }
    }
  };
  const workers = Math.max(1, Math.min(limit, items.length));
  await Promise.all(Array.from({ length: workers }, worker));
  return results;
}
