/** The shape of hosted results, and how results for pieces of one input merge. */

import type { ShieldChannel } from "./channels";
import type { DetectResult } from "./detect";
import { isRecord } from "./type-guards";

export interface HostedCoverage {
  truncated: boolean;
  windows: number;
  max_windows: number;
}

/** A passage the server located as an attack. Offsets are UTF-16 code units. */
export interface HostedSpan {
  start: number;
  end: number;
  /** The start of the passage, possibly shortened. */
  text: string;
  source: "model" | "rule";
  score: number;
}

export interface HostedSpanCoverage {
  truncated: boolean;
  segments: number;
  max_segments: number;
}

// biome-ignore lint/style/useConsistentTypeDefinitions: a type alias stays assignable to Record<string, unknown>, as the inline type it replaced was.
export type HostedShieldDetails = {
  model_score: number;
  rules: boolean;
  coverage?: HostedCoverage;
  /** The channel the server applied. Absent from servers without channel support. */
  channel?: ShieldChannel;
  /** The score threshold the server applied for `channel`. */
  threshold?: number;
  /** With `includeSpans`: located passages, highest score first. */
  spans?: HostedSpan[];
  span_coverage?: HostedSpanCoverage;
  /** With `includeSpans`: true when the server could not locate spans. */
  span_error?: boolean;
};

export interface HostedFields extends DetectResult {
  model: string;
  model_revision?: string;
  requestId?: string;
  serverTiming?: Record<string, number>;
  score: number;
  flagged: boolean;
  categories: { prompt_injection: boolean };
  category_scores: { prompt_injection: number };
  shield: HostedShieldDetails;
}

const MAX_MERGED_SPANS = 8;
const SKIPPED = Symbol.for("@zeroleaks/shield/skipped-input");

export function isHostedResult(result: DetectResult): result is HostedFields {
  const { model, shield } = result as Partial<HostedFields>;
  return typeof model === "string" && isRecord(shield);
}

/** Marks the clean verdict given to blank input, which was never sent. */
export function markSkipped<T extends DetectResult>(result: T): T {
  Object.defineProperty(result, SKIPPED, { value: true });
  return result;
}

export function wasSkipped(result: DetectResult): boolean {
  return (result as unknown as Record<symbol, unknown>)[SKIPPED] === true;
}

export function flaggedRisk(score: number): "high" | "medium" {
  return score >= 0.85 ? "high" : "medium";
}

/** The piece that decides the merged verdict: flagged first, then the highest score. */
function decisive(results: HostedFields[]): HostedFields {
  let best = results[0];
  for (const result of results) {
    const stronger =
      result.detected === best.detected
        ? result.score > best.score
        : result.detected;
    if (stronger) {
      best = result;
    }
  }
  return best;
}

/**
 * Truncated when any piece was. Windows are the most any piece used, so the
 * merged value stays within `max_windows`. Absent when a piece reported none
 * and no other piece was truncated.
 */
function mergeCoverage(results: HostedFields[]): HostedCoverage | undefined {
  const known = results.flatMap((r) =>
    r.shield.coverage ? [r.shield.coverage] : []
  );
  const truncated = known.some((c) => c.truncated);
  if (known.length === 0 || (!truncated && known.length < results.length)) {
    return;
  }
  const max = Math.max(...known.map((c) => c.max_windows));
  return {
    truncated,
    windows: Math.min(max, Math.max(...known.map((c) => c.windows))),
    max_windows: max,
  };
}

function mergeSpans(
  results: HostedFields[]
): Pick<HostedShieldDetails, "spans" | "span_coverage" | "span_error"> {
  const located = results.filter((r) => r.shield.spans !== undefined);
  if (located.length === 0) {
    return {};
  }
  const seen = new Set<string>();
  const spans = located
    .flatMap((r) => r.shield.spans ?? [])
    .sort((a, b) => b.score - a.score)
    .filter((span) => {
      const key = `${span.start}:${span.end}`;
      if (seen.has(key)) {
        return false;
      }
      seen.add(key);
      return true;
    });
  const coverages = located.flatMap((r) =>
    r.shield.span_coverage ? [r.shield.span_coverage] : []
  );
  const merged: Pick<
    HostedShieldDetails,
    "spans" | "span_coverage" | "span_error"
  > = {
    spans: spans.slice(0, MAX_MERGED_SPANS),
    span_error:
      located.length < results.length ||
      located.some((r) => r.shield.span_error === true),
  };
  if (coverages.length > 0) {
    merged.span_coverage = {
      truncated:
        spans.length > MAX_MERGED_SPANS || coverages.some((c) => c.truncated),
      segments: Math.max(...coverages.map((c) => c.segments)),
      max_segments: Math.max(...coverages.map((c) => c.max_segments)),
    };
  }
  return merged;
}

/**
 * `merged` with the hosted fields of the pieces it came from: the decisive
 * piece's model and request, and the worst coverage of any piece.
 */
export function withHostedFields(
  merged: DetectResult,
  results: DetectResult[]
): DetectResult {
  const all = results.filter(isHostedResult);
  if (all.length === 0) {
    return merged;
  }
  const sent = all.filter((r) => !wasSkipped(r));
  const hosted = sent.length > 0 ? sent : all;
  const best = decisive(hosted);
  const { channel, threshold } = best.shield;
  const coverage = mergeCoverage(hosted);
  const score = Math.max(merged.score ?? 0, best.score);
  const out: HostedFields = {
    ...best,
    ...merged,
    score,
    flagged: merged.detected,
    categories: { prompt_injection: merged.detected },
    category_scores: { prompt_injection: score },
    shield: {
      model_score: Math.max(...hosted.map((r) => r.shield.model_score)),
      rules: hosted.some((r) => r.shield.rules),
      ...(coverage ? { coverage } : {}),
      ...(channel === undefined ? {} : { channel }),
      ...(threshold === undefined ? {} : { threshold }),
      ...mergeSpans(hosted),
    },
  };
  return sent.length === 0 ? markSkipped(out) : out;
}
