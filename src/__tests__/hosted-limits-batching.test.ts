import { afterEach, describe, expect, it, vi } from "vitest";
import { detectAsync } from "../detect";
import { hooksOf } from "../detector-hooks";
import {
  createHostedDetector,
  type HostedDetectOptions,
  MAX_HOSTED_BATCH_SIZE,
  type ShieldModel,
} from "../hosted";
import { batchPlan } from "../hosted-batch";
import { API_KEY, hostedServer, item, sentItems } from "./hosted-server";

const CUSTOM = "https://shield.example.test/v1/moderations";

const detector = (
  fetch: typeof globalThis.fetch,
  extra: HostedDetectOptions = {}
) => createHostedDetector({ apiKey: API_KEY, fetch, ...extra });

const texts = (count: number, length = 10) =>
  Array.from({ length: count }, (_, i) => `${i} `.padEnd(length, "a"));

const ok = (body: any) =>
  Response.json({
    model: body.model,
    results: sentItems(body).map((sent) =>
      item(sent, { score: sent.text.includes("EVIL") ? 0.9 : 0.02 })
    ),
  });

const failure = (status: number, code = "inference_unavailable") =>
  Response.json({ error: { code } }, { status });

const wait = (ms: number, signal?: AbortSignal | null) =>
  new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => {
      clearTimeout(timer);
      reject(new Error("aborted"));
    });
  });

/** A server that answers each request through `answer`. */
function scripted(
  answer: (
    body: any,
    call: { index: number; size: number; signal: AbortSignal }
  ) => Response | Promise<Response>
) {
  const bodies: any[] = [];
  const signals: AbortSignal[] = [];
  const fetcher = vi.fn<typeof fetch>(async (_url, init) => {
    const body = JSON.parse(String(init?.body));
    const signal = init?.signal as AbortSignal;
    const index = bodies.push(body) - 1;
    signals.push(signal);
    return await answer(body, { index, size: sentItems(body).length, signal });
  });
  return {
    fetcher,
    bodies,
    signals,
    sizes: () => bodies.map((body) => sentItems(body).length),
  };
}

async function sizesFor(inputs: string[], extra: HostedDetectOptions = {}) {
  const server = hostedServer();
  await detector(server.fetcher, extra).detectBatch(inputs);
  return server.bodies.map((body) => sentItems(body).length);
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("batch sizing", () => {
  it.each<[ShieldModel, number]>([
    ["shield", 1600],
    ["shield-base", 4600],
    ["shield-large", 7300],
    ["shield-tiered", 8500],
  ])("estimates %s near its measured cost", (model, measured) => {
    const { cost } = batchPlan(model, false, false);
    const estimate = cost("a".repeat(20_000));
    expect(Math.abs(estimate - measured)).toBeLessThan(measured * 0.1);
    expect(cost("a".repeat(100_000))).toBe(cost("a".repeat(25_000)));
    expect(cost("short")).toBeLessThan(400);
  });

  it.each<[ShieldModel, number[]]>([
    ["shield", [5, 1]],
    ["shield-base", [1, 1, 1, 1, 1, 1]],
    ["shield-large", [1, 1, 1, 1, 1, 1]],
    ["shield-tiered", [1, 1, 1, 1, 1, 1]],
  ])("splits long inputs on %s by estimated time", async (model, sizes) => {
    expect(await sizesFor(texts(6, 20_000), { model })).toEqual(sizes);
    expect(
      await sizesFor(texts(6, 20_000), { model, endpoint: CUSTOM })
    ).toEqual(sizes);
  });

  it("sizes batches to fit a short timeout", async () => {
    const inputs = texts(10, 10_000);
    expect(await sizesFor(inputs)).toEqual([10]);
    expect(await sizesFor(inputs, { timeoutMs: 3000 })).toEqual(
      new Array(10).fill(1)
    );
    expect(await sizesFor(texts(40), { timeoutMs: 20_000 })).toEqual([32, 8]);
  });

  it("keeps 32 short inputs per request", async () => {
    expect(MAX_HOSTED_BATCH_SIZE).toBe(32);
    expect(await sizesFor(texts(40), { model: "shield-large" })).toEqual([
      32, 8,
    ]);
  });

  it("charges more when spans are requested", async () => {
    const inputs = texts(8, 10_000);
    expect(await sizesFor(inputs, { model: "shield-base" })).toEqual([3, 3, 2]);
    expect(
      await sizesFor(inputs, { model: "shield-base", includeSpans: true })
    ).toEqual([2, 2, 2, 2]);
  });

  it.each<HostedDetectOptions>([
    { experimentalModel: "shield-preview" },
    { contract: "rescaled-v1" },
  ])("sends small batches under rescaled-v1 (%j)", async (extra) => {
    expect(await sizesFor(texts(20), extra)).toEqual([8, 8, 4]);
    expect(await sizesFor(texts(20), { ...extra, maxBatchSize: 32 })).toEqual([
      8, 8, 4,
    ]);
    expect(await sizesFor(texts(20), { ...extra, maxBatchSize: 5 })).toEqual([
      5, 5, 5, 5,
    ]);
    const long = "a".repeat(12_000);
    expect(await sizesFor(["a", long, `${long}b`, "c", "d"], extra)).toEqual([
      1, 1, 1, 2,
    ]);
  });

  it("caps items per request with maxBatchSize", async () => {
    expect(await sizesFor(texts(7), { maxBatchSize: 3 })).toEqual([3, 3, 1]);
    expect(await sizesFor(texts(2), { maxBatchSize: 1 })).toEqual([1, 1]);
  });

  it.each([0, 33, 1.5, Number.NaN])("rejects maxBatchSize %s", (size) => {
    expect(() => detector(vi.fn(), { maxBatchSize: size })).toThrow(
      "maxBatchSize"
    );
  });

  it("sends an input over the budget alone", async () => {
    expect(
      await sizesFor(["a", "b".repeat(50_000), "c"], {
        model: "shield-large",
        includeSpans: true,
      })
    ).toEqual([1, 1, 1]);
  });

  it("holds back heavy requests unless maxConcurrency is set", async () => {
    const peak = async (extra: HostedDetectOptions) => {
      let active = 0;
      let max = 0;
      const server = scripted(async (body) => {
        active++;
        max = Math.max(max, active);
        await wait(5);
        active--;
        return ok(body);
      });
      await detector(server.fetcher, {
        model: "shield-large",
        ...extra,
      }).detectBatch(texts(6, 20_000));
      return max;
    };
    expect(await peak({})).toBe(2);
    expect(await peak({ maxConcurrency: 4 })).toBe(4);
  });
});

describe("splitting failed batches", () => {
  it("halves a batch after a 504 and keeps order", async () => {
    const server = scripted((body, { size }) =>
      size > 2 ? failure(504, "inference_timeout") : ok(body)
    );
    const results = await detector(server.fetcher).detectBatch([
      "a",
      "EVIL",
      "c",
      "d",
      "e",
      "EVIL too",
      "g",
      "h",
    ]);
    expect(server.sizes()).toEqual([8, 4, 2, 2, 2, 2]);
    expect(results.map((r) => r.detected)).toEqual([
      false,
      true,
      false,
      false,
      false,
      true,
      false,
      false,
    ]);
  });

  it("splits after a slow 503 instead of resending", async () => {
    vi.useFakeTimers();
    const server = scripted(async (body, { size, signal }) => {
      if (size > 1) {
        await wait(24_000, signal);
        return failure(503);
      }
      return ok(body);
    });
    const pending = detector(server.fetcher).detectBatch(["a", "b"]);
    await vi.advanceTimersByTimeAsync(24_000);
    expect(await pending).toHaveLength(2);
    expect(server.sizes()).toEqual([2, 1, 1]);
  });

  it.each([
    ["inference_unavailable", 100],
    ["server_busy", 12_000],
  ])("retries the same batch after 503 %s in %i ms", async (code, ms) => {
    vi.useFakeTimers();
    const server = scripted(async (body, { index, signal }) => {
      if (index === 0) {
        await wait(ms, signal);
        return failure(503, code);
      }
      return ok(body);
    });
    const pending = detector(server.fetcher).detectBatch(["a", "b"]);
    await vi.advanceTimersByTimeAsync(ms + 1000);
    await pending;
    expect(server.sizes()).toEqual([2, 2]);
  });

  it("bounds the splits of one call", async () => {
    const server = scripted(() => failure(504));
    await expect(
      detector(server.fetcher).detectBatch(texts(32))
    ).rejects.toMatchObject({ status: 504 });
    expect(server.sizes()).toEqual([32, 16, 8, 4, 2]);
  });

  it("does not split a single input", async () => {
    const server = scripted(() => failure(504));
    await expect(
      detector(server.fetcher).detectBatch(["a"])
    ).rejects.toMatchObject({ status: 504 });
    expect(server.sizes()).toEqual([1]);
  });

  it("splits once when the client deadline expires", async () => {
    vi.useFakeTimers();
    const server = scripted(async (body, { size, signal }) => {
      if (size > 1) {
        await wait(60_000, signal);
      }
      return ok(body);
    });
    const pending = detector(server.fetcher).detectBatch(["a", "b"], {
      timeoutMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(1000);
    expect(await pending).toHaveLength(2);
    expect(server.sizes()).toEqual([2, 1, 1]);

    const stuck = scripted(async (body, { signal }) => {
      await wait(60_000, signal);
      return ok(body);
    });
    const caught = detector(stuck.fetcher)
      .detectBatch(texts(4), { timeoutMs: 1000 })
      .catch((e) => e);
    await vi.advanceTimersByTimeAsync(2000);
    expect(await caught).toMatchObject({ code: "SHIELD_TIMEOUT" });
    expect(stuck.sizes()).toEqual([4, 2]);
  });
});

describe("per-request deadlines", () => {
  const slow = (ms: number) =>
    scripted(async (body, { signal }) => {
      await wait(ms, signal);
      return ok(body);
    });

  it("lets a call outlast timeoutMs while each request progresses", async () => {
    vi.useFakeTimers();
    const server = slow(800);
    const hosted = detector(server.fetcher, {
      timeoutMs: 1000,
      maxBatchSize: 1,
    });
    const pending = hosted.detectBatch(texts(5));
    await vi.advanceTimersByTimeAsync(4000);
    expect(await pending).toHaveLength(5);
  });

  it("applies to wrapper batches and long inputs", async () => {
    vi.useFakeTimers();
    const server = slow(800);
    const hosted = detector(server.fetcher, {
      timeoutMs: 1000,
      maxBatchSize: 1,
    });
    const hooks = hooksOf(hosted.options().secondaryDetector);
    const many = hooks?.detectMany(
      texts(3).map((input) => ({ input, channel: "user" as const })),
      undefined
    );
    await vi.advanceTimersByTimeAsync(2400);
    expect(await many).toHaveLength(3);
    const long = detectAsync("a".repeat(450_000), hosted.options());
    await vi.advanceTimersByTimeAsync(2400);
    expect((await long).detected).toBe(false);
  });

  it("still times out one slow request, queueing included", async () => {
    vi.useFakeTimers();
    const server = slow(800);
    const hosted = detector(server.fetcher, { timeoutMs: 1000 });
    const first = hosted.detect("a");
    const second = hosted.detect("b").catch((e) => e);
    await vi.advanceTimersByTimeAsync(1000);
    await first;
    expect(await second).toMatchObject({ code: "SHIELD_TIMEOUT" });
  });

  it("times out a later request that stalls", async () => {
    vi.useFakeTimers();
    const server = scripted(async (body, { index, signal }) => {
      await wait(index === 0 ? 500 : 5000, signal);
      return ok(body);
    });
    const caught = detector(server.fetcher, { maxBatchSize: 1 })
      .detectBatch(["a", "b"], { timeoutMs: 1000 })
      .catch((e) => e);
    await vi.advanceTimersByTimeAsync(1500);
    expect(await caught).toMatchObject({ code: "SHIELD_TIMEOUT" });
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("failing fast", () => {
  const failing = () =>
    scripted(async (body, { index, signal }) => {
      if (index === 0) {
        await wait(10, signal);
        return failure(400, "invalid_request");
      }
      await wait(5000, signal);
      return ok(body);
    });
  const options = { maxConcurrency: 2, maxBatchSize: 1 };

  it("aborts sibling requests of detectBatch", async () => {
    const server = failing();
    await expect(
      detector(server.fetcher, options).detectBatch(texts(4))
    ).rejects.toMatchObject({ status: 400 });
    expect(server.signals[1].aborted).toBe(true);
    expect(server.bodies).toHaveLength(2);
  });

  it.each([0, 1000])(
    "aborts sibling requests of a wrapper batch (cacheTtlMs %i)",
    async (cacheTtlMs) => {
      const server = failing();
      const hosted = detector(server.fetcher, { ...options, cacheTtlMs });
      const hooks = hooksOf(hosted.options().secondaryDetector);
      await expect(
        hooks?.detectMany(
          texts(4).map((input) => ({ input, channel: "user" as const })),
          undefined
        )
      ).rejects.toMatchObject({ status: 400 });
      expect(server.signals[1].aborted).toBe(true);
      expect(server.bodies).toHaveLength(2);
    }
  );
});

describe("request IDs", () => {
  const withId = (headers: Record<string, string>) =>
    scripted((body) =>
      Response.json(
        {
          id: "modr-123",
          model: body.model,
          results: sentItems(body).map((sent) => item(sent)),
        },
        { headers }
      )
    ).fetcher;

  it("prefers the X-Request-Id header", async () => {
    const result = await detector(withId({ "x-request-id": "123" })).detect(
      "a"
    );
    expect(result.requestId).toBe("123");
  });

  it.each<Record<string, string>>([{}, { "x-request-id": "not valid!" }])(
    "falls back to the body id (%j)",
    async (headers) => {
      const result = await detector(withId(headers)).detect("a");
      expect(result.requestId).toBe("modr-123");
    }
  );
});
