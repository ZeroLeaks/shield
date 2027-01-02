/** How many items share one hosted request, by estimated inference time. */

import type { SentItem } from "./hosted-protocol";
import { utf8Length } from "./text-input";

/** The most items one batched request carries. */
export const BATCH_CEILING = 32;
/** Below the API's 2 MiB body limit, leaving room for the envelope. */
const MAX_BATCH_BYTES = 2 * 1024 * 1024 - 4096;
/**
 * Estimated milliseconds of inference one request may carry. The server
 * scores a request's items one after another under a 24 second deadline,
 * so this leaves room for queueing and for texts costlier than estimated.
 */
const BATCH_BUDGET_MS = 9000;
/** Models read a bounded number of windows, so cost stops growing here. */
const SATURATION_LENGTH = 25_000;
/** Locating spans adds inference for every flagged item. */
const SPAN_FACTOR = 1.5;

interface CostModel {
  /** Milliseconds any item costs. */
  fixed: number;
  /** Milliseconds per 1,000 characters. */
  perThousand: number;
  /** Characters before `perThousand` applies. */
  free?: number;
  /** Items longer than this travel alone. */
  aloneAbove?: number;
  maxItems: number;
  budget?: number;
}

// Measured on the production GPU: one 20,000-character text takes about
// 1.6 s, 4.6 s, 7.3 s, and up to 9 s, in the order below.
const COSTS: Record<string, CostModel> = {
  shield: { fixed: 50, perThousand: 80, maxItems: BATCH_CEILING },
  "shield-base": { fixed: 120, perThousand: 225, maxItems: BATCH_CEILING },
  "shield-large": { fixed: 200, perThousand: 355, maxItems: BATCH_CEILING },
  "shield-tiered": { fixed: 200, perThousand: 400, maxItems: BATCH_CEILING },
};

// Models under `rescaled-v1` may spend about a second on any item and
// several seconds on a long one, under tighter inner timeouts.
const RESCALED_COST: CostModel = {
  fixed: 1000,
  perThousand: 375,
  free: 2000,
  aloneAbove: 10_000,
  maxItems: 8,
  budget: 8000,
};

export interface BatchPlan {
  maxItems: number;
  budget: number;
  /** Estimated milliseconds for one item. */
  cost(text: string): number;
}

function costModel(model: string, rescaled: boolean): CostModel {
  if (rescaled) {
    return RESCALED_COST;
  }
  return COSTS[model] ?? COSTS["shield-large"];
}

/** The sizing of requests for `model`, capped at `maxBatchSize` items. */
export function batchPlan(
  model: string,
  rescaled: boolean,
  spans: boolean,
  maxBatchSize?: number
): BatchPlan {
  const {
    fixed,
    perThousand,
    free = 0,
    aloneAbove,
    maxItems,
    budget = BATCH_BUDGET_MS,
  } = costModel(model, rescaled);
  const factor = spans ? SPAN_FACTOR : 1;
  return {
    maxItems: Math.min(maxBatchSize ?? maxItems, maxItems),
    budget,
    cost(text) {
      if (aloneAbove !== undefined && text.length > aloneAbove) {
        return Number.POSITIVE_INFINITY;
      }
      const length = Math.max(
        0,
        Math.min(text.length, SATURATION_LENGTH) - free
      );
      return (fixed + (length * perThousand) / 1000) * factor;
    },
  };
}

/** Estimated milliseconds for `items`, at most what one request may carry. */
export function groupCost(items: readonly SentItem[], plan: BatchPlan): number {
  let total = 0;
  for (const item of items) {
    total += plan.cost(item.text);
  }
  return Math.min(total, plan.budget);
}

/** Groups items into requests within the time, item, and body limits. */
export function chunk<T extends SentItem>(
  items: readonly T[],
  plan: BatchPlan
): T[][] {
  const chunks: T[][] = [];
  let current: T[] = [];
  let bytes = 0;
  let spent = 0;
  for (const item of items) {
    const size = utf8Length(JSON.stringify(item.text)) + 64;
    const cost = plan.cost(item.text);
    if (
      current.length > 0 &&
      (current.length >= plan.maxItems ||
        bytes + size > MAX_BATCH_BYTES ||
        spent + cost > plan.budget)
    ) {
      chunks.push(current);
      current = [];
      bytes = 0;
      spent = 0;
    }
    current.push(item);
    bytes += size;
    spent += cost;
  }
  if (current.length > 0) {
    chunks.push(current);
  }
  return chunks;
}
