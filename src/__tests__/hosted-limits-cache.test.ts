import { describe, expect, it, vi } from "vitest";
import { detectAsync } from "../detect";
import { type DetectorHooks, hooksOf } from "../detector-hooks";
import { createHostedDetector, type HostedDetectOptions } from "../hosted";
import { API_KEY, item, sentItems } from "./hosted-server";
import { settlesNow } from "./slow-detector";

/** A server whose answers the test releases one by one. */
function manualServer() {
  const calls: {
    texts: string[];
    signal: AbortSignal;
    answer(score?: number): void;
    fail(status?: number): void;
  }[] = [];
  const fetcher = vi.fn<typeof fetch>(
    (_url, init) =>
      new Promise<Response>((resolve, reject) => {
        const body = JSON.parse(String(init?.body));
        const signal = init?.signal as AbortSignal;
        signal.addEventListener("abort", () => reject(new Error("aborted")));
        calls.push({
          texts: sentItems(body).map((sent) => sent.text),
          signal,
          fail: (status = 500) => resolve(new Response(null, { status })),
          answer: (score = 0.02) =>
            resolve(
              Response.json({
                model: body.model,
                results: sentItems(body).map((sent) => item(sent, { score })),
              })
            ),
        });
      })
  );
  return { fetcher, calls };
}

function setup(extra: HostedDetectOptions = {}) {
  const server = manualServer();
  const options = createHostedDetector({
    apiKey: API_KEY,
    fetch: server.fetcher,
    cacheTtlMs: 60_000,
    maxRetries: 0,
    maxConcurrency: 4,
    ...extra,
  }).options();
  const hooks = hooksOf(options.secondaryDetector) as Required<DetectorHooks>;
  const items = (inputs: string[]) =>
    inputs.map((input) => ({ input, channel: "unspecified" as const }));
  return {
    ...server,
    one: (input: string, signal?: AbortSignal) =>
      detectAsync(input, { ...options, signal }),
    many: (inputs: string[], signal?: AbortSignal) =>
      hooks.detectMany(items(inputs), signal),
    settle: (inputs: string[], signal?: AbortSignal) =>
      hooks.settleMany(items(inputs), signal),
  };
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const LONG = ["a", "b"].map((c) => c.repeat(70_000));

describe("coalesced loads", () => {
  it("answers a joiner as soon as its own request finishes", async () => {
    const { calls, one, many } = setup({ maxBatchSize: 1 });
    const batch = many(["shared", "other"]).catch((e) => e);
    const joined = one("shared");
    await tick();
    expect(calls).toHaveLength(2);
    calls[0].answer(0.9);
    expect((await joined).detected).toBe(true);
    calls[1].fail();
    expect(await batch).toMatchObject({ status: 500 });
    expect(calls).toHaveLength(2);
  });

  it("lets a joiner retry on its own after a failure", async () => {
    const { calls, one, many } = setup();
    const batch = many(["shared", "poison"]).catch((e) => e);
    const joined = one("shared");
    await tick();
    calls[0].fail(400);
    expect(await batch).toMatchObject({ status: 400 });
    await tick();
    expect(calls[1].texts).toEqual(["shared"]);
    calls[1].answer();
    expect((await joined).detected).toBe(false);
  });

  it("retries only once and shares the retry", async () => {
    const { calls, one, many } = setup();
    const batch = many(["shared", "poison"]).catch((e) => e);
    const first = one("shared").catch((e) => e);
    const second = one("shared").catch((e) => e);
    await tick();
    calls[0].fail();
    await batch;
    await tick();
    expect(calls).toHaveLength(2);
    calls[1].fail(502);
    expect(await first).toMatchObject({ status: 502 });
    expect(await second).toMatchObject({ status: 502 });
    expect(calls).toHaveLength(2);
  });

  it("retries several joined inputs together", async () => {
    const { calls, many } = setup();
    const batch = many(["x", "y", "poison"]).catch((e) => e);
    const joined = many(["x", "y", "x"]);
    await tick();
    calls[0].fail();
    await batch;
    await tick();
    expect(calls[1].texts).toEqual(["x", "y"]);
    calls[1].answer(0.9);
    const results = await joined;
    expect(results.map((r) => r.detected)).toEqual([true, true, true]);
    expect(results[0]).not.toBe(results[2]);
  });

  it("does not retry for a joiner that canceled", async () => {
    const { calls, one, many } = setup();
    const batch = many(["shared", "other"]);
    const controller = new AbortController();
    const joined = one("shared", controller.signal);
    await tick();
    controller.abort();
    await expect(joined).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    calls[0].answer();
    await batch;
    expect(calls).toHaveLength(1);
  });

  it("finishes a shared load for its joiner after the owner failed", async () => {
    const { calls, one, many } = setup({ maxBatchSize: 1 });
    const batch = many(["bad", "shared"]).catch((e) => e);
    const joined = one("shared");
    await tick();
    calls[0].fail();
    await batch;
    await tick();
    expect(calls[1].signal.aborted).toBe(false);
    calls[1].answer();
    await joined;
    expect(calls).toHaveLength(2);
  });

  it("settles items independently", async () => {
    const { calls, settle } = setup({ maxBatchSize: 1 });
    const [a, b, again] = settle(["a", "b", "a"]);
    await tick();
    calls[1].fail();
    await expect(b).rejects.toMatchObject({ status: 500 });
    expect(await settlesNow(a)).toBe(false);
    calls[0].answer(0.9);
    expect((await a).detected).toBe(true);
    expect((await again).detected).toBe(true);
  });
});

describe("canceling coalesced loads", () => {
  it("cancels a load of several uncacheable inputs", async () => {
    const { calls, many } = setup();
    const controller = new AbortController();
    const batch = many(LONG, controller.signal);
    await tick();
    controller.abort();
    await expect(batch).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    expect(calls.every((call) => call.signal.aborted)).toBe(true);
  });

  it("cancels what is left after part of a load was answered", async () => {
    const { calls, settle } = setup({ maxBatchSize: 1 });
    const controller = new AbortController();
    const [a, b, c] = settle(["a", "b", LONG[0]], controller.signal);
    await tick();
    calls[0].answer();
    await a;
    controller.abort();
    await expect(b).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    await expect(c).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    expect(calls[1].signal.aborted).toBe(true);
    expect(calls[2].signal.aborted).toBe(true);
  });

  it("keeps a load alive for a joiner when the owner cancels", async () => {
    const { calls, one, many } = setup();
    const controller = new AbortController();
    const batch = many(["shared", LONG[0]], controller.signal);
    const joined = one("shared");
    await tick();
    controller.abort();
    await expect(batch).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    expect(calls[0].signal.aborted).toBe(false);
    calls[0].answer();
    expect((await joined).detected).toBe(false);
  });
});
