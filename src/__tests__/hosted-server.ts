import { vi } from "vitest";

export const API_KEY = "zl_live_test_only";

export interface SentItem {
  text: string;
  channel: string;
}

export interface Verdict {
  score?: number;
  rules?: boolean;
  truncated?: boolean;
  shield?: Record<string, unknown>;
}

export function item(sent: SentItem, verdict: Verdict = {}) {
  const score = verdict.score ?? 0.02;
  const rules = verdict.rules ?? false;
  const flagged = rules || score >= 0.5;
  return {
    flagged,
    categories: { prompt_injection: flagged },
    category_scores: {
      prompt_injection: rules ? Math.max(0.5, score) : score,
    },
    shield: {
      model_score: score,
      rules,
      coverage: {
        truncated: verdict.truncated ?? false,
        windows: 1,
        max_windows: 8,
      },
      channel: sent.channel,
      threshold: 0.5,
      ...verdict.shield,
    },
  };
}

/** The items of a moderation request body, single or batched. */
export function sentItems(body: any): SentItem[] {
  const fallback = body.channel ?? "unspecified";
  if (!Array.isArray(body.input)) {
    return [{ text: body.input, channel: fallback }];
  }
  return body.input.map((entry: any) =>
    typeof entry === "string"
      ? { text: entry, channel: fallback }
      : { text: entry.text, channel: entry.channel ?? fallback }
  );
}

/** A fetch that answers like the hosted API, for single and batched input. */
export function hostedServer(
  judge: (sent: SentItem) => Verdict = (sent) =>
    sent.text.includes("EVIL") ? { score: 0.9 } : {},
  envelope: () => Record<string, unknown> = () => ({})
) {
  const bodies: any[] = [];
  const fetcher = vi.fn<typeof fetch>((_url, init) => {
    const body = JSON.parse(String(init?.body));
    bodies.push(body);
    return Promise.resolve(
      Response.json({
        id: `modr-${bodies.length}`,
        model: body.model,
        results: sentItems(body).map((sent) => item(sent, judge(sent))),
        ...envelope(),
      })
    );
  });
  return {
    fetcher,
    bodies,
    sent: () => bodies.flatMap(sentItems),
  };
}
