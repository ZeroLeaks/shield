import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { detectAsync } from "../detect";
import {
  cloneResult,
  compactKey,
  createDetectionCache,
  MAX_CACHE_TTL_MS,
  monotonicNow,
} from "../detection-cache";
import { createHostedDetector, type HostedDetectOptions } from "../hosted";
import { sha256 } from "../sha256";
import { API_KEY, hostedServer, item, sentItems } from "./hosted-server";

const TEXT = "Summarize this document.";

function detector(
  fetch: typeof globalThis.fetch,
  extra: HostedDetectOptions = {}
) {
  return createHostedDetector({
    apiKey: API_KEY,
    fetch,
    cacheTtlMs: 60_000,
    maxConcurrency: 8,
    maxRetries: 0,
    ...extra,
  });
}

/** A server whose answers the test releases one by one. */
function manualServer() {
  const calls: {
    body: any;
    signal: AbortSignal;
    answer(score?: number, revision?: string, truncated?: boolean): void;
    respond(response: Response): void;
  }[] = [];
  const fetcher = vi.fn<typeof fetch>(
    (_url, init) =>
      new Promise<Response>((resolve, reject) => {
        const body = JSON.parse(String(init?.body));
        const signal = init?.signal as AbortSignal;
        signal.addEventListener("abort", () => reject(new Error("aborted")));
        calls.push({
          body,
          signal,
          respond: resolve,
          answer: (score = 0.02, revision = undefined, truncated = false) =>
            resolve(
              Response.json({
                model: body.model,
                model_revision: revision,
                results: sentItems(body).map((sent) =>
                  item(sent, { score, truncated })
                ),
              })
            ),
        });
      })
  );
  return { fetcher, calls };
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("detection cache", () => {
  it("hashes UTF-16 text with SHA-256", () => {
    for (const text of ["", "abc", "x".repeat(100), "héllo 😀".repeat(40)]) {
      const expected = createHash("sha256")
        .update(Buffer.from(text, "utf16le").swap16())
        .digest("hex");
      expect(sha256(text)).toBe(expected);
    }
    expect(compactKey("\u0001".repeat(60_000)).length).toBeLessThan(100);
    expect(compactKey("short")).not.toBe("short");
  });

  it("deletes expired entries on read and when idle", () => {
    vi.useFakeTimers();
    const cache = createDetectionCache<number>(100);
    cache.set("a", 1);
    vi.advanceTimersByTime(100);
    expect(cache.size).toBe(0);
    let now = 0;
    const manual = createDetectionCache<number>(100, () => now);
    manual.set("a", 1);
    now = 100;
    expect(manual.get("a")).toBeUndefined();
    expect(manual.size).toBe(0);
    manual.clear();
  });

  it("falls back to Date.now without performance", () => {
    vi.stubGlobal("performance", undefined);
    expect(Math.abs(monotonicNow() - Date.now())).toBeLessThan(1000);
  });

  it("copies results without structuredClone", () => {
    vi.stubGlobal("structuredClone", undefined);
    const value = { a: [{ b: 1 }], c: { d: "e" } };
    const copy = cloneResult(value);
    expect(copy).toEqual(value);
    expect(copy.a[0]).not.toBe(value.a[0]);
  });
});

describe("hosted verdict cache", () => {
  it.each([-1, MAX_CACHE_TTL_MS + 1, Number.NaN, Number.POSITIVE_INFINITY])(
    "rejects cacheTtlMs %s",
    (cacheTtlMs) => {
      expect(() => detector(vi.fn(), { cacheTtlMs })).toThrow("cacheTtlMs");
    }
  );

  it.each([401, 403])("clears on HTTP %s", async (status) => {
    let fail = false;
    const server = hostedServer();
    const hosted = detector((url, init) =>
      fail
        ? Promise.resolve(new Response(null, { status }))
        : server.fetcher(url, init)
    );
    await detectAsync(TEXT, hosted.options());
    fail = true;
    await expect(hosted.detect("other")).rejects.toMatchObject({ status });
    await expect(detectAsync(TEXT, hosted.options())).rejects.toMatchObject({
      status,
    });
  });

  it("drops answers to requests that started before an auth failure", async () => {
    const { fetcher, calls } = manualServer();
    const hosted = detector(fetcher);
    const early = detectAsync(TEXT, hosted.options());
    const denied = hosted.detect("other").catch((e) => e);
    await tick();
    calls[1].respond(new Response(null, { status: 401 }));
    await denied;
    calls[0].answer();
    await early;
    const again = detectAsync(TEXT, hosted.options());
    await tick();
    expect(calls).toHaveLength(3);
    calls[2].answer();
    await again;
  });

  it.each([null, "", "  "])("treats revision %j as absent", async (rev) => {
    const server = hostedServer(undefined, () => ({ model_revision: rev }));
    const result = await detector(server.fetcher).detect(TEXT);
    expect(result).not.toHaveProperty("model_revision");
  });

  it("ignores a stale revision that arrives late", async () => {
    const { fetcher, calls } = manualServer();
    const hosted = detector(fetcher);
    const first = hosted.detect("seed");
    await tick();
    calls[0].answer(0.02, "v1");
    await first;

    const stale = detectAsync(TEXT, hosted.options());
    const newer = detectAsync("newer", hosted.options());
    await tick();
    calls[2].answer(0.9, "v2");
    await newer;
    calls[1].answer(0.02, "v1");
    await stale;

    expect((await detectAsync("newer", hosted.options())).detected).toBe(true);
    expect(calls).toHaveLength(3);
    const again = detectAsync(TEXT, hosted.options());
    await tick();
    expect(calls).toHaveLength(4);
    calls[3].answer(0.9, "v2");
    expect((await again).detected).toBe(true);
  });

  it("coalesces concurrent misses for one key", async () => {
    const { fetcher, calls } = manualServer();
    const options = detector(fetcher).options();
    const both = Promise.all([
      detectAsync(TEXT, options),
      detectAsync(TEXT, options),
    ]);
    await tick();
    expect(calls).toHaveLength(1);
    calls[0].answer();
    const [a, b] = await both;
    expect(a).toEqual(b);
    expect(a).not.toBe(b);
  });

  it("keeps a shared request alive until every caller cancels", async () => {
    const { fetcher, calls } = manualServer();
    const options = detector(fetcher).options();
    const one = new AbortController();
    const two = new AbortController();
    const a = detectAsync(TEXT, { ...options, signal: one.signal });
    const b = detectAsync(TEXT, { ...options, signal: two.signal });
    await tick();
    one.abort();
    await expect(a).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    expect(calls[0].signal.aborted).toBe(false);
    two.abort();
    await expect(b).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    expect(calls[0].signal.aborted).toBe(true);
  });

  it("refreshes and invalidates entries from direct calls", async () => {
    let score = 0.02;
    let truncated = false;
    const server = hostedServer(() => ({ score, truncated }));
    const hosted = detector(server.fetcher);
    expect((await detectAsync(TEXT, hosted.options())).detected).toBe(false);
    score = 0.9;
    await hosted.detect(TEXT);
    expect((await detectAsync(TEXT, hosted.options())).detected).toBe(true);
    expect(server.fetcher).toHaveBeenCalledTimes(2);
    truncated = true;
    await hosted.detect(TEXT);
    await detectAsync(TEXT, hosted.options());
    expect(server.fetcher).toHaveBeenCalledTimes(4);
  });

  it("never lets an older response overwrite a newer one", async () => {
    const { fetcher, calls } = manualServer();
    const hosted = detector(fetcher);
    const older = detectAsync(TEXT, hosted.options());
    const newer = hosted.detect(TEXT);
    await tick();
    calls[1].answer(0.9);
    await newer;
    calls[0].answer(0.02);
    await older;
    expect((await detectAsync(TEXT, hosted.options())).detected).toBe(true);
  });

  it("does not store a pre-downgrade result after a downgrade", async () => {
    const { fetcher, calls } = manualServer();
    const hosted = detector(fetcher, {
      endpoint: "https://shield.example.test/v1/moderations",
    });
    const options = { ...hosted.options(), channel: "user" as const };
    const early = detectAsync(TEXT, options);
    const other = detectAsync("other", options);
    await tick();
    calls[1].respond(
      Response.json(
        { error: { code: "unsupported_parameter", param: "channel" } },
        { status: 400 }
      )
    );
    await vi.waitFor(() => expect(calls).toHaveLength(3));
    calls[2].answer();
    await other;
    calls[0].answer();
    await early;
    const again = detectAsync(TEXT, options);
    await tick();
    expect(calls).toHaveLength(4);
    expect(calls[3].body.channel).toBeUndefined();
    calls[3].answer();
    await again;
  });

  it("snapshots options at construction", async () => {
    const server = hostedServer(() => ({ truncated: true }));
    const config: HostedDetectOptions = {
      apiKey: API_KEY,
      fetch: server.fetcher,
      channel: "email",
      cacheTtlMs: 1000,
    };
    const hosted = createHostedDetector(config);
    config.requireFullCoverage = true;
    config.channel = "web_page";
    await expect(hosted.detect(TEXT)).resolves.toMatchObject({
      shield: { channel: "email" },
    });
    expect(hosted.options().channel).toBe("email");
  });

  it("keeps results with and without spans apart", async () => {
    const server = hostedServer();
    const hosted = detector(server.fetcher, { includeSpans: true });
    await hosted.detect(TEXT, { includeSpans: false });
    await detectAsync(TEXT, hosted.options());
    expect(server.bodies[1].include_spans).toBe(true);
  });
});
