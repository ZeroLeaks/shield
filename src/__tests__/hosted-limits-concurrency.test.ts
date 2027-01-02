import { afterEach, describe, expect, it, vi } from "vitest";
import { detectAsync } from "../detect";
import {
  createHostedDetector,
  detect,
  detectBatch,
  type HostedDetectOptions,
} from "../hosted";
import {
  createLimiter,
  isolatesRequests,
  sharedPoolCount,
} from "../hosted-limiter";
import { API_KEY, item, sentItems } from "./hosted-server";

const ok = (body: any) =>
  Response.json({
    model: body.model,
    results: sentItems(body).map((sent) => item(sent)),
  });

const busy = (code: string, retryAfter: string) =>
  Response.json(
    { error: { code } },
    { status: 429, headers: { "retry-after": retryAfter } }
  );

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const never = () => new Promise<never>(() => undefined);

/** A server that records how many requests were in flight at once. */
function gauge(ms = 5) {
  const state = { active: 0, peak: 0, calls: 0 };
  const fetcher = vi.fn<typeof fetch>(async (_url, init) => {
    state.calls++;
    state.active++;
    state.peak = Math.max(state.peak, state.active);
    await wait(ms);
    state.active--;
    return ok(JSON.parse(String(init?.body)));
  });
  return { fetcher, state };
}

async function peakOf(...calls: HostedDetectOptions[]) {
  const { fetcher, state } = gauge();
  vi.stubGlobal("fetch", fetcher);
  await Promise.all(calls.map((options) => detect("text", options)));
  return state.peak;
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("account_busy", () => {
  const flaky = (times: number, response: () => Response) => {
    let left = times;
    return vi.fn<typeof fetch>((_url, init) =>
      Promise.resolve(
        left-- > 0 ? response() : ok(JSON.parse(String(init?.body)))
      )
    );
  };

  it("retries soon despite a long Retry-After", async () => {
    vi.useFakeTimers();
    const fetcher = flaky(2, () => busy("account_busy", "35"));
    const pending = detect("text", { apiKey: API_KEY, fetch: fetcher });
    await vi.advanceTimersByTimeAsync(700);
    expect(fetcher).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(600);
    expect(fetcher).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(2300);
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect((await pending).detected).toBe(false);
  });

  it("keeps waiting past maxRetries while another request runs", async () => {
    vi.useFakeTimers();
    const fetcher = flaky(8, () => busy("account_busy", "35"));
    const pending = detect("text", { apiKey: API_KEY, fetch: fetcher });
    await vi.advanceTimersByTimeAsync(25_000);
    expect((await pending).detected).toBe(false);
    expect(fetcher).toHaveBeenCalledTimes(9);
  });

  it("doesn't wait with maxRetries: 0", async () => {
    const fetcher = flaky(1, () => busy("account_busy", "1"));
    await expect(
      detect("text", { apiKey: API_KEY, fetch: fetcher, maxRetries: 0 })
    ).rejects.toMatchObject({ serverCode: "account_busy" });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("bounds the extra waits under a long deadline", async () => {
    vi.useFakeTimers();
    const fetcher = flaky(1000, () => busy("account_busy", "0"));
    const caught = detect("text", {
      apiKey: API_KEY,
      fetch: fetcher,
      timeoutMs: 600_000,
    }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(100_000);
    expect(await caught).toMatchObject({ serverCode: "account_busy" });
    expect(fetcher).toHaveBeenCalledTimes(23);
  });

  it("reports the server's Retry-After when retries run out", async () => {
    vi.useFakeTimers();
    const fetcher = flaky(1000, () => busy("account_busy", "35"));
    const caught = detect("text", { apiKey: API_KEY, fetch: fetcher }).catch(
      (e) => e
    );
    await vi.advanceTimersByTimeAsync(35_000);
    expect(await caught).toMatchObject({
      code: "SHIELD_RATE_LIMITED",
      serverCode: "account_busy",
      retryAfterMs: 35_000,
    });
    expect(fetcher.mock.calls.length).toBeGreaterThan(10);
  });

  it("honors a short Retry-After", async () => {
    vi.useFakeTimers();
    const fetcher = flaky(1, () => busy("account_busy", "2"));
    const pending = detect("text", { apiKey: API_KEY, fetch: fetcher });
    await vi.advanceTimersByTimeAsync(1990);
    expect(fetcher).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(300);
    await pending;
  });

  it("keeps honoring long values for other codes", async () => {
    const fetcher = flaky(1, () => busy("server_busy", "60"));
    await expect(
      detect("text", { apiKey: API_KEY, fetch: fetcher })
    ).rejects.toMatchObject({ serverCode: "server_busy" });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});

describe("shared limits for top-level calls", () => {
  const free = { apiKey: API_KEY };

  it("queues overlapping calls on one key", async () => {
    expect(await peakOf(free, free, free)).toBe(1);
    const { fetcher, state } = gauge();
    vi.stubGlobal("fetch", fetcher);
    await Promise.all([detect("a", free), detectBatch(["b", "c"], free)]);
    expect(state.peak).toBe(1);
    expect(sharedPoolCount()).toBe(0);
  });

  it("separates keys, endpoints, and model classes", async () => {
    expect(await peakOf(free, { apiKey: "zl_live_other" })).toBe(2);
    expect(await peakOf(free, { ...free, model: "shield-base" })).toBe(2);
    const custom = { ...free, maxConcurrency: 1 };
    expect(
      await peakOf(
        { ...custom, endpoint: "https://one.example.test/v1" },
        { ...custom, endpoint: "https://two.example.test/v1" }
      )
    ).toBe(2);
    expect(
      await peakOf(
        { ...custom, model: "shield-base" },
        { ...custom, model: "shield-large" }
      )
    ).toBe(1);
  });

  it("respects each caller's own limit", async () => {
    const wide = { ...free, maxConcurrency: 3 };
    expect(await peakOf(wide, wide, wide, wide)).toBe(3);
    expect(await peakOf(free, wide, free)).toBeLessThanOrEqual(3);
  });

  it("leaves calls with a custom fetch alone", async () => {
    const { fetcher, state } = gauge();
    const options = { ...free, fetch: fetcher };
    await Promise.all([detect("a", options), detect("b", options)]);
    expect(state.peak).toBe(2);
  });

  it("forgets idle limits after failures and cancellations", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(null, { status: 500 }))
    );
    await Promise.allSettled(
      Array.from({ length: 5 }, (_, i) =>
        detect("a", { apiKey: `zl_live_${i}` })
      )
    );
    expect(sharedPoolCount()).toBe(0);
    const { fetcher } = gauge();
    vi.stubGlobal("fetch", fetcher);
    const controller = new AbortController();
    const first = detect("a", free);
    const second = detect("b", { ...free, signal: controller.signal });
    expect(sharedPoolCount()).toBe(1);
    controller.abort();
    await expect(second).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    await first;
    expect(sharedPoolCount()).toBe(0);
  });
});

describe("abandoned slots", () => {
  it("frees a slot when its holder is canceled", async () => {
    const limit = createLimiter(1);
    const controller = new AbortController();
    limit(controller.signal, never).catch(() => undefined);
    const next = limit(new AbortController().signal, async () => "ran");
    controller.abort();
    expect(await next).toBe("ran");
  });

  it("frees a slot whose lease ran out", async () => {
    vi.useFakeTimers();
    const limit = createLimiter(1);
    const signal = new AbortController().signal;
    let finish: () => void = () => undefined;
    const stuck = limit(
      signal,
      () =>
        new Promise<void>((resolve) => {
          finish = resolve;
        }),
      100
    );
    const next = limit(signal, async () => "ran", 100);
    await vi.advanceTimersByTimeAsync(1100);
    expect(await next).toBe("ran");
    finish();
    await stuck;
    expect(await limit(signal, async () => "again")).toBe("again");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("recovers from a fetch that ignores cancellation", async () => {
    vi.useFakeTimers();
    let calls = 0;
    const fetcher = vi.fn<typeof fetch>((_url, init) =>
      calls++ === 0
        ? never()
        : Promise.resolve(ok(JSON.parse(String(init?.body))))
    );
    const hosted = createHostedDetector({
      apiKey: API_KEY,
      fetch: fetcher,
      timeoutMs: 100,
    });
    hosted.detect("stuck").catch(() => undefined);
    await vi.advanceTimersByTimeAsync(100);
    expect((await hosted.detect("next")).detected).toBe(false);
  });
});

describe("Cloudflare Workers", () => {
  const onWorkers = () =>
    vi.stubGlobal("navigator", { userAgent: "Cloudflare-Workers" });

  /** The first request never answers; later ones do. */
  function abandoning() {
    let calls = 0;
    return vi.fn<typeof fetch>((_url, init) =>
      calls++ === 0
        ? never()
        : Promise.resolve(ok(JSON.parse(String(init?.body))))
    );
  }

  it("is recognized", () => {
    expect(isolatesRequests()).toBe(false);
    onWorkers();
    expect(isolatesRequests()).toBe(true);
    vi.stubGlobal("navigator", undefined);
    expect(isolatesRequests()).toBe(false);
    vi.stubGlobal("WebSocketPair", () => undefined);
    expect(isolatesRequests()).toBe(true);
  });

  it.each([0, 1000])(
    "does not wait for another call's abandoned work (cacheTtlMs %i)",
    async (cacheTtlMs) => {
      onWorkers();
      const fetcher = abandoning();
      const hosted = createHostedDetector({
        apiKey: API_KEY,
        fetch: fetcher,
        cacheTtlMs,
      });
      detectAsync("text", hosted.options()).catch(() => undefined);
      expect((await detectAsync("text", hosted.options())).detected).toBe(
        false
      );
      expect((await hosted.detect("other")).detected).toBe(false);
      expect(fetcher).toHaveBeenCalledTimes(3);
    }
  );

  it("does not share limits between top-level calls", async () => {
    onWorkers();
    expect(await peakOf({ apiKey: API_KEY }, { apiKey: API_KEY })).toBe(2);
  });

  it("still limits the requests of one call", async () => {
    onWorkers();
    const { fetcher, state } = gauge();
    await createHostedDetector({
      apiKey: API_KEY,
      fetch: fetcher,
      maxBatchSize: 1,
    }).detectBatch(["a", "b", "c"]);
    expect(state.calls).toBe(3);
    expect(state.peak).toBe(1);
  });
});
