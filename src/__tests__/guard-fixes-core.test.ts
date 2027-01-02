import { getEventListeners } from "node:events";
import Groq from "groq-sdk";
import OpenAI from "openai";
import { describe, expect, it, vi } from "vitest";
import type { ShieldChannel } from "../channels";
import type { DetectContext, DetectOptions, DetectResult } from "../detect";
import { attachHooks, type BatchItem } from "../detector-hooks";
import { InjectionDetectedError, ShieldError } from "../errors";
import { createHostedDetector } from "../hosted";
import { shieldGroq } from "../providers/groq";
import type { ShieldHistoryOptions } from "../providers/guard";
import { createInputGuard } from "../providers/input-guard";
import type { ScanUnit } from "../providers/input-scan";
import { shieldMistral } from "../providers/mistral";
import { shieldOpenAI } from "../providers/openai";
import { rejection } from "./helpers";
import { API_KEY, hostedServer } from "./hosted-server";

const CLEAN: DetectResult = {
  detected: false,
  risk: "none",
  matches: [],
  score: 0,
};
const FLAGGED: DetectResult = {
  detected: true,
  risk: "high",
  score: 0.9,
  matches: [{ category: "test", pattern: "test", confidence: 0.9 }],
};
const verdictFor = (text: string): DetectResult =>
  text.includes("EVIL") ? FLAGGED : CLEAN;

const aborted = () => new ShieldError("Aborted.", "SHIELD_ABORTED");
const user = (content: unknown) => ({ role: "user", content });
const unit = (text: string): ScanUnit => ({
  source: "user",
  kind: "message",
  parts: [{ text }],
});
const listeners = (signal: AbortSignal) =>
  getEventListeners(signal, "abort").length;
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

/** A promise that rejects like the hosted client once `signal` aborts. */
function untilAbort(signal: AbortSignal | undefined): Promise<never> {
  return new Promise((_, reject) => {
    if (signal?.aborted) {
      reject(aborted());
    }
    signal?.addEventListener("abort", () => reject(aborted()));
  });
}

type Judge = (
  item: BatchItem,
  signal: AbortSignal | undefined
) => Promise<DetectResult>;

/** A stand-in for a hosted detector whose verdicts settle one by one. */
function fakeHosted(
  judge: Judge = async (item) => verdictFor(item.input),
  channel?: ShieldChannel
) {
  const items: BatchItem[] = [];
  const signals: (AbortSignal | undefined)[] = [];
  const settleMany = (batch: BatchItem[], signal?: AbortSignal) => {
    signals.push(signal);
    items.push(...batch);
    return batch.map((item) => judge(item, signal));
  };
  const detectMany = (batch: BatchItem[], signal?: AbortSignal) =>
    Promise.all(settleMany(batch, signal));
  const detector = attachHooks(
    async (input: string, _r: DetectResult, context?: DetectContext) =>
      (
        await detectMany(
          [{ input, channel: context?.channel ?? "unspecified" }],
          context?.signal
        )
      )[0],
    { channel, detectMany, settleMany }
  );
  const detect: DetectOptions = {
    classifier: false,
    ...(channel ? { channel } : {}),
    secondaryDetector: detector,
    escalate: { minScore: 0, detector },
  };
  return { detect, items, signals };
}

function custom() {
  const seen: DetectContext[] = [];
  const detector = vi.fn(
    (input: string, _r: DetectResult, context?: DetectContext) => {
      seen.push(context as DetectContext);
      return Promise.resolve(verdictFor(input));
    }
  );
  const detect: DetectOptions = {
    classifier: false,
    escalate: { minScore: 0, detector },
  };
  return { detect, seen, detector };
}

function chat(options: ShieldHistoryOptions) {
  const create = vi.fn(async (..._args: unknown[]): Promise<unknown> => ({}));
  const client: any = shieldOpenAI(
    { chat: { completions: { create } }, responses: { create } },
    options
  );
  return {
    create,
    send: (texts: string[], signal?: AbortSignal): Promise<unknown> =>
      client.chat.completions.create(
        { messages: texts.map(user) },
        signal ? { signal } : undefined
      ),
  };
}

/** A hosted detector whose requests hang until aborted. */
function hangingHosted() {
  const started = vi.fn();
  const fetcher = ((_url: unknown, init?: RequestInit) => {
    started();
    return new Promise((_, reject) => {
      init?.signal?.addEventListener("abort", () =>
        reject(init.signal?.reason)
      );
    });
  }) as typeof fetch;
  return {
    started,
    detect: createHostedDetector({ apiKey: API_KEY, fetch: fetcher }).options(),
  };
}

async function abortDuring(
  call: (signal: AbortSignal) => Promise<unknown>,
  started: () => void
): Promise<unknown> {
  const controller = new AbortController();
  const outcome = rejection(call(controller.signal));
  await vi.waitFor(() => expect(started).toHaveBeenCalled());
  controller.abort();
  return outcome;
}

describe("independently settled checks", () => {
  const failing: Judge = (item) =>
    item.input === "fail"
      ? Promise.reject(
          new ShieldError("Incomplete.", "SHIELD_INCOMPLETE_COVERAGE")
        )
      : Promise.resolve(verdictFor(item.input));

  it.each([false, true])(
    "reports an earlier detection over a later failure (parallel=%s)",
    async (parallelDetection) => {
      const onInjectionDetected = vi.fn();
      const { send } = chat({
        detect: fakeHosted(failing).detect,
        onInjectionDetected,
        parallelDetection,
      });
      await expect(send(["EVIL", "fail"])).rejects.toBeInstanceOf(
        InjectionDetectedError
      );
      expect(onInjectionDetected).toHaveBeenCalledOnce();
      await expect(send(["fail", "EVIL"])).rejects.toMatchObject({
        code: "SHIELD_INCOMPLETE_COVERAGE",
      });
    }
  );

  it("reports a deny phrase although the batch fails", async () => {
    const hosted = createHostedDetector({
      apiKey: API_KEY,
      maxRetries: 0,
      fetch: (async () => new Response(null, { status: 500 })) as any,
    });
    const { send } = chat({
      detect: { ...hosted.options(), denyPhrases: ["project falcon"] },
    });
    await expect(send(["project falcon", "one", "two"])).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
  });

  it.each([false, true])(
    "stops outstanding checks after a detection (parallel=%s)",
    async (parallelDetection) => {
      const hosted = fakeHosted((item, signal) =>
        item.input === "EVIL" ? Promise.resolve(FLAGGED) : untilAbort(signal)
      );
      const { signal } = new AbortController();
      const { send } = chat({ detect: hosted.detect, parallelDetection });
      await expect(send(["EVIL", "slow"], signal)).rejects.toBeInstanceOf(
        InjectionDetectedError
      );
      expect(hosted.signals[0]?.aborted).toBe(true);
      expect(signal.aborted).toBe(false);
      await tick();
      expect(listeners(signal)).toBe(0);
    }
  );

  it("stops outstanding checks without a request signal", async () => {
    const hosted = fakeHosted((item, signal) =>
      item.input === "EVIL" ? Promise.resolve(FLAGGED) : untilAbort(signal)
    );
    await expect(
      chat({ detect: hosted.detect }).send(["EVIL", "slow"])
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    expect(hosted.signals[0]?.aborted).toBe(true);
  });

  it("checks again in a scope whose earlier scan failed", async () => {
    const hosted = fakeHosted((item, signal) =>
      signal?.aborted
        ? Promise.reject(aborted())
        : Promise.resolve(verdictFor(item.input))
    );
    const scope = createInputGuard({ detect: hosted.detect }).begin();
    await expect(
      scope.scan([unit("EVIL"), unit("fine")])
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    await scope.scan([unit("fine"), unit("other")]);
  });

  it("leaves custom detectors alone", async () => {
    const c = custom();
    const { signal } = new AbortController();
    await expect(
      chat({ detect: c.detect }).send(["EVIL", "next"], signal)
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    expect(c.seen).toHaveLength(1);
    expect(c.seen[0].signal).toBe(signal);
  });
});

describe("configured and request signals", () => {
  it("honors an aborted detect.signal beside a live request signal", async () => {
    const server = hostedServer();
    const hosted = createHostedDetector({
      apiKey: API_KEY,
      fetch: server.fetcher,
    });
    const { send, create } = chat({
      detect: { ...hosted.options(), signal: AbortSignal.abort() },
    });
    for (const texts of [["one"], ["one", "two"]]) {
      await expect(
        send(texts, new AbortController().signal)
      ).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    }
    expect(create).not.toHaveBeenCalled();
    expect(server.bodies).toHaveLength(0);
  });

  it.each([
    [["one"], false],
    [["one", "two"], false],
    [["one"], true],
    [["one", "two"], true],
  ])(
    "keeps SHIELD_ABORTED when only detect.signal aborts (%j, parallel=%s)",
    async (texts, parallelDetection) => {
      const hosted = hangingHosted();
      const own = new AbortController();
      const { send } = chat({
        detect: { ...hosted.detect, signal: own.signal },
        parallelDetection,
      });
      const outcome = rejection(send(texts, new AbortController().signal));
      await vi.waitFor(() => expect(hosted.started).toHaveBeenCalled());
      own.abort();
      expect(await outcome).toMatchObject({ code: "SHIELD_ABORTED" });
    }
  );

  it.each(["own", "request"])(
    "passes an abort of the %s signal to a custom detector",
    async (which) => {
      const own = new AbortController();
      const request = new AbortController();
      const reason = new Error("stop");
      let seen: AbortSignal | undefined;
      const detector = vi.fn(
        (_i: string, _r: DetectResult, context?: DetectContext) => {
          seen = context?.signal;
          return untilAbort(seen);
        }
      );
      const { send } = chat({
        detect: {
          signal: own.signal,
          escalate: { minScore: 0, detector },
        },
      });
      const outcome = rejection(send(["one"], request.signal));
      await vi.waitFor(() => expect(detector).toHaveBeenCalled());
      (which === "own" ? own : request).abort(reason);
      const error = await outcome;
      expect(seen?.reason).toBe(reason);
      if (which === "own") {
        expect(error).toMatchObject({ code: "SHIELD_ABORTED" });
      } else {
        expect(error).toBe(reason);
      }
    }
  );

  it("combines signals for inspectUnit", async () => {
    const c = custom();
    const guard = createInputGuard({
      detect: { ...c.detect, signal: AbortSignal.abort() },
    });
    const { signal } = new AbortController();
    await guard.inspectUnit(unit("one"), signal);
    const scope = guard.begin(signal);
    const units = [unit("two"), unit("three")];
    scope.prefetch(units);
    await scope.inspectUnit(units[0]);
    await scope.inspectUnit(unit("four"));
    expect(c.seen.map((s) => s.signal?.aborted)).toEqual([true, true, true]);
  });

  it("leaves no listeners on a long-lived signal", async () => {
    const own = new AbortController().signal;
    const server = hostedServer();
    const hosted = createHostedDetector({
      apiKey: API_KEY,
      fetch: server.fetcher,
    }).options();
    for (const base of [hosted, custom().detect, fakeHosted().detect]) {
      const detect = { ...base, signal: own };
      for (const parallelDetection of [false, true]) {
        const { send } = chat({ detect, parallelDetection });
        for (const texts of [["one"], ["one", "two"]]) {
          const { signal } = new AbortController();
          await send(texts, signal);
          await rejection(send(["EVIL", ...texts], signal));
          await tick();
          expect(listeners(own)).toBe(0);
          expect(listeners(signal)).toBe(0);
        }
      }
      const guard = createInputGuard({ detect });
      const { signal } = new AbortController();
      await guard.inspectUnit(unit("one"), signal);
      const scope = guard.begin(signal);
      const units = [unit("two"), unit("three")];
      scope.prefetch(units);
      await scope.inspectUnit(units[0]);
      await tick();
      expect(listeners(own)).toBe(0);
      expect(listeners(signal)).toBe(0);
    }
  });
});

describe("abort errors", () => {
  const providerFetch = () =>
    vi.fn(async () => Response.json({ choices: [], output: [] }));
  const messages = [{ role: "user" as const, content: "hello" }];

  it.each([false, true])(
    "throws the OpenAI SDK's abort error (parallel=%s)",
    async (parallelDetection) => {
      const fetch = providerFetch();
      const hosted = hangingHosted();
      const client = shieldOpenAI(
        new OpenAI({ apiKey: "test", fetch, maxRetries: 0 }),
        { detect: hosted.detect, parallelDetection }
      );
      const error = await abortDuring(
        (signal) =>
          client.chat.completions.create({ model: "m", messages }, { signal }),
        hosted.started
      );
      expect(error).toBeInstanceOf(OpenAI.APIUserAbortError);
      hosted.started.mockClear();
      const second = await abortDuring(
        (signal) =>
          client.responses.create(
            { model: "m", input: [user("one"), user("two")] as any },
            { signal }
          ),
        hosted.started
      );
      expect(second).toBeInstanceOf(OpenAI.APIUserAbortError);
      if (!parallelDetection) {
        expect(fetch).not.toHaveBeenCalled();
      }
    }
  );

  it("throws the Groq SDK's abort error", async () => {
    const fetch = providerFetch();
    const hosted = hangingHosted();
    const client = shieldGroq(
      new Groq({ apiKey: "test", fetch, maxRetries: 0 }),
      { detect: hosted.detect }
    );
    const error = await abortDuring(
      (signal) =>
        client.chat.completions.create({ model: "m", messages }, { signal }),
      hosted.started
    );
    expect(error).toBeInstanceOf(Groq.APIUserAbortError);
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([false, true])(
    "throws the signal's reason for other clients (parallel=%s)",
    async (parallelDetection) => {
      const hosted = hangingHosted();
      const complete = vi.fn(async () => ({ choices: [] }));
      const client: any = shieldMistral(
        { chat: { complete, stream: complete } },
        { detect: hosted.detect, parallelDetection }
      );
      const error = await abortDuring(
        (signal) =>
          client.chat.complete({ messages }, { fetchOptions: { signal } }),
        hosted.started
      );
      expect(error).toMatchObject({ name: "AbortError" });
    }
  );

  it("does not call the provider for an already aborted request", async () => {
    const { send, create } = chat({ detect: hangingHosted().detect });
    await expect(send(["one"], AbortSignal.abort())).rejects.toMatchObject({
      name: "AbortError",
    });
    expect(create).not.toHaveBeenCalled();
  });

  it("keeps other errors", async () => {
    const controller = new AbortController();
    const hosted = fakeHosted(() => {
      controller.abort();
      return Promise.reject(new ShieldError("Down.", "SHIELD_HTTP_ERROR"));
    });
    await expect(
      chat({ detect: hosted.detect }).send(["one"], controller.signal)
    ).rejects.toMatchObject({ code: "SHIELD_HTTP_ERROR" });
  });
});

describe("resolved channels", () => {
  const tool = (content: string) => ({ role: "tool", name: "x", content });

  async function channelsFor(
    options: (detect: DetectOptions) => ShieldHistoryOptions,
    messages: unknown[]
  ) {
    const hosted = fakeHosted(undefined, "web_page");
    const client: any = shieldOpenAI(
      { chat: { completions: { create: async () => ({}) } } },
      options(hosted.detect)
    );
    await client.chat.completions.create({ messages });
    return hosted.items.map((item) =>
      item.exact || item.channel !== "unspecified" ? item.channel : "web_page"
    );
  }

  it("honors an explicit unspecified channel", async () => {
    const tools = [tool("one"), tool("two")];
    const users = [user("one"), user("two")];
    const both = ["unspecified", "unspecified"];
    expect(
      await channelsFor(
        (detect) => ({ detect, toolChannels: { x: "unspecified" } }),
        tools
      )
    ).toEqual(both);
    expect(
      await channelsFor(
        (detect) => ({ detect, resolveChannel: () => "unspecified" }),
        users
      )
    ).toEqual(both);
    expect(
      await channelsFor(
        (detect) => ({ detect: { ...detect, channel: "unspecified" } }),
        users
      )
    ).toEqual(both);
    expect(
      await channelsFor(
        (detect) => ({
          scanToolResults: { ...detect, channel: "unspecified" },
        }),
        tools
      )
    ).toEqual(both);
  });

  it("still applies the detector's channel by default", async () => {
    const messages = [user("one"), tool("two")];
    const both = ["web_page", "web_page"];
    expect(await channelsFor((detect) => ({ detect }), messages)).toEqual(both);
    expect(
      await channelsFor(
        (detect) => ({ detect, scanToolResults: { ...detect } }),
        messages
      )
    ).toEqual(both);
  });

  it("gives custom detectors the same context", async () => {
    const c = custom();
    await chat({ detect: c.detect }).send(["one"]);
    await chat({
      detect: c.detect,
      resolveChannel: () => "unspecified",
    }).send(["two"]);
    expect(c.seen.map((context) => ({ ...context }))).toEqual([
      { channel: "user" },
      { channel: "unspecified" },
    ]);
  });
});

describe("onHistoryRedacted", () => {
  it("leaves out span text", async () => {
    const server = hostedServer(() => ({
      score: 0.9,
      shield: {
        spans: [
          { start: 0, end: 4, text: "EVIL", source: "model", score: 0.9 },
        ],
      },
    }));
    const onHistoryRedacted = vi.fn();
    const onInjectionDetected = vi.fn();
    const client: any = shieldOpenAI(
      { chat: { completions: { create: async () => ({}) } } },
      {
        detect: createHostedDetector({
          apiKey: API_KEY,
          fetch: server.fetcher,
          includeSpans: true,
        }).options(),
        onFlaggedHistory: "redact",
        onHistoryRedacted,
        onInjectionDetected,
      }
    );
    await client.chat.completions.create({
      messages: [{ role: "tool", content: "EVIL" }],
    });
    const [{ result }] = onHistoryRedacted.mock.calls[0];
    expect(result.shield.spans).toEqual([
      { start: 0, end: 4, source: "model", score: 0.9 },
    ]);
    expect(onInjectionDetected.mock.calls[0][0].shield.spans[0].text).toBe(
      "EVIL"
    );
  });
});
