import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import { detect } from "../detect";
import { MODEL_EXCLUDED_CATEGORIES, MODEL_EXCLUDED_PATTERNS } from "../model";
import type { ServingModel } from "../server/classifier";
import { InferenceGate } from "../server/inference-gate";
import {
  ModelRequestError,
  ModelUnavailableError,
} from "../server/model-errors";
import {
  createModelProcess,
  type ModelProcessEvent,
} from "../server/model-process";
import { computeSpans, type SpanReport } from "../server/spans";
import { createSupervisedModel } from "../server/supervisor";

const workers: ServingModel[] = [];
const worker = new URL("./fixtures/model-process.mjs", import.meta.url);

function create(
  gate?: InferenceGate,
  scenario?: string,
  onEvent?: (event: ModelProcessEvent) => void
): ServingModel {
  const model = createModelProcess({
    model: { localPath: "/test/model", allowDownload: false, model: scenario },
    pythonPath: "/test/python",
    worker,
    gate,
    onEvent,
  });
  workers.push(model);
  return model;
}

afterEach(async () => {
  await Promise.all(workers.splice(0).map((model) => model.dispose()));
});

const RULE_OPTIONS = {
  classifier: false as const,
  excludeCategories: [...MODEL_EXCLUDED_CATEGORIES],
  excludePatterns: [...MODEL_EXCLUDED_PATTERNS],
};

/** Segment spans scored by `model`; the fake worker blocks 300 ms per "block" segment. */
function highlight(
  model: ServingModel,
  text: string,
  signal: AbortSignal
): Promise<SpanReport> {
  return computeSpans({
    text,
    method: "segments",
    modelScore: 0.9,
    rules: () => detect(text, RULE_OPTIONS),
    windows: 1,
    ruleOptions: RULE_OPTIONS,
    score: (texts, scoring) => model.scoreMany(texts, scoring),
    signal,
  });
}

describe("isolated native model processes", () => {
  it("preserves probabilities, full token counts, and bounded coverage", async () => {
    const model = create(new InferenceGate());
    await model.load();
    expect(model.ready?.()).toBe(true);
    await expect(model.scoreDetails("hello")).resolves.toEqual({
      score: 0.25,
      inputTokens: 7,
      coverage: { truncated: true, windows: 2, maxWindows: 32 },
    });
    await expect(model.score("hello")).resolves.toBe(0.25);
  });

  it("never becomes ready after a terminal startup failure", async () => {
    const model = create(undefined, "fatal-then-ready");
    await expect(model.load()).rejects.toThrow("unavailable");
    await delay(25);
    expect(model.ready?.()).toBe(false);
    await expect(model.score("hello")).rejects.toThrow("unavailable");
  });

  it("keeps the HTTP loop and foreground model responsive during a blocking native call", async () => {
    const slowGate = new InferenceGate();
    const acquire = vi.spyOn(slowGate, "acquire");
    const background = create(slowGate);
    const foreground = create(new InferenceGate());
    await Promise.all([background.load(), foreground.load()]);
    const slow = background.score("block");
    await vi.waitFor(() => expect(acquire).toHaveBeenCalledOnce());
    const started = performance.now();
    await expect(foreground.score("hello")).resolves.toBe(0.25);
    await delay(10);
    expect(performance.now() - started).toBeLessThan(250);
    await slow;
  });

  it("retains an active slot until native work returns after cancellation", async () => {
    const gate = new InferenceGate();
    const acquire = vi.spyOn(gate, "acquire");
    const model = create(gate);
    const abort = new AbortController();
    const reason = new Error("client cancelled");
    await model.load();
    const pending = model.score("block", abort.signal);
    const cancelled = expect(pending).rejects.toBe(reason);
    await vi.waitFor(() => expect(acquire).toHaveBeenCalledOnce());
    abort.abort(reason);
    let nextGranted = false;
    const next = gate.acquire().then((release) => {
      nextGranted = true;
      release();
    });
    await delay(20);
    expect(nextGranted).toBe(false);
    await cancelled;
    await next;
    expect(model.ready?.()).toBe(true);
    await expect(model.score("hello")).resolves.toBe(0.25);
  });

  it("scores many texts in one request, in order", async () => {
    const model = create(new InferenceGate());
    await model.load();
    await expect(model.scoreMany(["hello", "attack", "x"])).resolves.toEqual([
      0.25, 0.75, 0.25,
    ]);
    await expect(model.scoreMany([])).resolves.toEqual([]);
  });

  it("keeps the verdict path available after a span scoring error", async () => {
    const model = create(new InferenceGate());
    await model.load();
    await expect(model.scoreMany(["fail"])).rejects.toThrow("failed");
    expect(model.ready?.()).toBe(true);
    await expect(model.score("hello")).resolves.toBe(0.25);
  });

  it("fails closed when a worker returns the wrong number of span scores", async () => {
    const model = create(new InferenceGate());
    await model.load();
    await model.scoreMany(["hello", "drop"]).catch(() => undefined);
    await vi.waitFor(() => expect(model.ready?.()).toBe(false));
  });

  it("fails closed on malformed model output and refuses subsequent work", async () => {
    const model = create(new InferenceGate());
    await model.load();
    await expect(model.score("invalid")).rejects.toThrow("unavailable");
    expect(model.ready?.()).toBe(false);
    await expect(model.score("hello")).rejects.toThrow("unavailable");
  });

  it("releases the shared CPU slot when a model process crashes", async () => {
    const gate = new InferenceGate();
    const crashed = create(gate);
    const other = create(gate);
    await Promise.all([crashed.load(), other.load()]);
    await expect(crashed.score("crash")).rejects.toThrow("unavailable");
    expect(crashed.ready?.()).toBe(false);
    await expect(other.score("hello")).resolves.toBe(0.25);
  });

  it("ends span work at its budget during a native batch and reads the worker's late cancel", async () => {
    const gate = new InferenceGate();
    const model = create(gate);
    await model.load();
    const text = [
      "block one: the first native batch of this span request.",
      "block two: the second native batch of this span request.",
      "block three: the third native batch of this span request.",
    ].join("\n");
    const started = performance.now();
    const report = await highlight(model, text, AbortSignal.timeout(100));
    expect(report.span_status).toBe("timeout");
    expect(report.spans).toEqual([]);
    expect(report.span_ms).toBeLessThan(250);
    expect(performance.now() - started).toBeLessThan(250);
    // The worker finishes the batch it is running and is denied the next one.
    const release = await gate.acquire();
    const idle = performance.now() - started;
    release();
    expect(idle).toBeGreaterThanOrEqual(250);
    expect(idle).toBeLessThan(700);
    await expect(model.score("hello")).resolves.toBe(0.25);
    expect(model.ready?.()).toBe(true);
    await expect(model.scoreMany(["hello", "attack"])).resolves.toEqual([
      0.25, 0.75,
    ]);
  });

  it("ends span work at its budget and absorbs scores the worker sends after the cancel", async () => {
    const gate = new InferenceGate();
    const model = create(gate);
    await model.load();
    // One batch: the worker replies with scores before it reads the cancel.
    const report = await highlight(
      model,
      "block: the only native batch of this span request.",
      AbortSignal.timeout(100)
    );
    expect(report.span_status).toBe("timeout");
    expect(report.span_ms).toBeLessThan(250);
    const release = await gate.acquire();
    release();
    await expect(model.score("hello")).resolves.toBe(0.25);
    expect(model.ready?.()).toBe(true);
    const complete = await highlight(
      model,
      "block: the only native batch of this span request.",
      AbortSignal.timeout(5000)
    );
    expect(complete.span_status).toBe("complete");
    expect(complete.spans.map((span) => span.score)).toEqual([0.75]);
  });

  it.skipIf(process.platform !== "linux")(
    "kills worker descendants after an unexpected process exit",
    async () => {
      const model = create(new InferenceGate());
      await model.load();
      const { inputTokens: pid } = await model.scoreDetails("descendant");
      expect(pid).toBeGreaterThan(0);
      await expect(model.score("crash")).rejects.toThrow("unavailable");
      await vi.waitFor(() => {
        try {
          const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
          // A dead orphan can remain a zombie until the container's init reaps it.
          expect(stat.split(") ")[1][0]).toBe("Z");
        } catch (error) {
          if (
            !(
              error instanceof Error &&
              "code" in error &&
              error.code === "ENOENT"
            )
          ) {
            throw error;
          }
        }
      });
    }
  );

  it("fails only the request whose token count stalled", async () => {
    const events: ModelProcessEvent[] = [];
    const model = create(new InferenceGate(), undefined, (event) =>
      events.push(event)
    );
    await model.load();
    await expect(model.score("stall")).rejects.toBeInstanceOf(
      ModelRequestError
    );
    expect(model.ready?.()).toBe(true);
    await expect(model.score("hello")).resolves.toBe(0.25);
    expect(events).toEqual([]);
  });

  it("passes tokenizer replacements on and keeps serving", async () => {
    const events: ModelProcessEvent[] = [];
    const model = create(new InferenceGate(), undefined, (event) =>
      events.push(event)
    );
    await model.load();
    await expect(model.score("respawn-tokenizer")).resolves.toBe(0.25);
    expect(events).toEqual([{ type: "tokenizer", reason: "stall" }]);
    expect(model.ready?.()).toBe(true);
  });

  it.each([
    ["crash", "exit"],
    ["sigkill", "killed"],
    ["fatal-stall", "stall"],
    ["inference-error", "inference"],
    ["invalid", "protocol"],
  ])("reports why a worker stopped after %s", async (input, reason) => {
    const events: ModelProcessEvent[] = [];
    const model = create(new InferenceGate(), undefined, (event) =>
      events.push(event)
    );
    await model.load();
    await expect(model.score(input)).rejects.toThrow();
    await vi.waitFor(() =>
      expect(events).toEqual([{ type: "failed", reason }])
    );
    expect(model.ready?.()).toBe(false);
    await expect(model.score("hello")).rejects.toBeInstanceOf(
      ModelUnavailableError
    );
  });

  it("reports a fatal without a reason as a protocol failure", async () => {
    const events: ModelProcessEvent[] = [];
    const model = create(undefined, "fatal-then-ready", (event) =>
      events.push(event)
    );
    await expect(model.load()).rejects.toThrow("unavailable");
    expect(events).toEqual([{ type: "failed", reason: "protocol" }]);
  });

  it("reports nothing when it is closed", async () => {
    const events: ModelProcessEvent[] = [];
    const model = create(new InferenceGate(), undefined, (event) =>
      events.push(event)
    );
    await model.load();
    await model.dispose();
    expect(events).toEqual([]);
  });

  it("restarts a crashed worker process under its supervisor", async () => {
    const gate = new InferenceGate();
    const model = createSupervisedModel({
      worker: "base:ensemble",
      fixtures: ["fixture"],
      start: (onEvent) =>
        createModelProcess({
          model: { localPath: "/test/model", allowDownload: false },
          pythonPath: "/test/python",
          worker,
          gate,
          onEvent,
        }),
    });
    workers.push(model);
    await model.load();
    await expect(model.score("crash")).rejects.toBeInstanceOf(
      ModelUnavailableError
    );
    expect(model.ready?.()).toBe(true);
    await vi.waitFor(() => expect(model.available()).toBe(true));
    await expect(model.score("hello")).resolves.toBe(0.25);
    expect(model.stats()).toMatchObject({
      state: "ready",
      restarts: 1,
      failures: { exit: 1 },
    });
  });
});
