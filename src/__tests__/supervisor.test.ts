import { afterEach, describe, expect, it, vi } from "vitest";
import type { ModelScoreDetails } from "../model";
import type { ServingModel } from "../server/classifier";
import { ModelUnavailableError } from "../server/model-errors";
import type { ModelProcessEvent } from "../server/model-process";
import type { WorkerFailure } from "../server/model-worker-protocol";
import {
  createSupervisedModel,
  type SupervisedModel,
  type SupervisorEvent,
  type SupervisorOptions,
} from "../server/supervisor";

interface FakeWorker extends ServingModel {
  fail(reason: WorkerFailure): void;
  respawnTokenizer(): void;
  disposed: boolean;
}

interface Plan {
  /** Score each fixture text this worker reports. */
  score?: number;
  /** The worker never becomes ready. */
  broken?: boolean;
  /** Milliseconds `load()` takes. */
  loadMs?: number;
}

function details(score: number): ModelScoreDetails {
  return {
    score,
    inputTokens: 3,
    coverage: { truncated: false, windows: 1, maxWindows: 32 },
  };
}

/** Workers started in order; each takes the next plan, or a healthy default. */
function harness(plans: Plan[] = []) {
  const workers: FakeWorker[] = [];
  const start: SupervisorOptions["start"] = (onEvent) => {
    const plan = plans[workers.length] ?? {};
    let alive = true;
    const worker: FakeWorker = {
      disposed: false,
      async load() {
        await new Promise((resolve) => setTimeout(resolve, plan.loadMs ?? 0));
        if (plan.broken) {
          alive = false;
          onEvent({ type: "failed", reason: "startup" });
          throw new ModelUnavailableError();
        }
      },
      ready: () => alive,
      scoreDetails: () =>
        alive
          ? Promise.resolve(details(plan.score ?? 0.25))
          : Promise.reject(new ModelUnavailableError()),
      score: async () => plan.score ?? 0.25,
      scoreMany: async (inputs) => inputs.map(() => plan.score ?? 0.25),
      dispose() {
        alive = false;
        worker.disposed = true;
        return Promise.resolve();
      },
      fail(reason) {
        alive = false;
        onEvent({ type: "failed", reason } satisfies ModelProcessEvent);
      },
      respawnTokenizer() {
        onEvent({ type: "tokenizer", reason: "stall" });
      },
    };
    workers.push(worker);
    return worker;
  };
  return { workers, start };
}

/** The newest item; ES2020 has no Array.prototype.at. */
function newest<T>(items: T[]): T | undefined {
  // biome-ignore lint/style/useAtIndex: the ES2020 target does not include Array.prototype.at.
  return items[items.length - 1];
}

const supervised: SupervisedModel[] = [];

afterEach(async () => {
  await Promise.all(supervised.splice(0).map((model) => model.dispose()));
});

function supervise(
  options: Pick<SupervisorOptions, "start"> & Partial<SupervisorOptions>
): { model: SupervisedModel; events: SupervisorEvent[] } {
  const events: SupervisorEvent[] = [];
  const model = createSupervisedModel({
    worker: "base:ensemble",
    fixtures: ["benign", "attack"],
    onEvent: (event) => events.push(event),
    ...options,
  });
  supervised.push(model);
  return { model, events };
}

describe("model worker supervisor", () => {
  it("serves through its first worker once it scored the fixtures", async () => {
    const { start, workers } = harness();
    const { model } = supervise({ start });
    expect(model.ready?.()).toBe(false);
    await model.load();
    expect(model.ready?.()).toBe(true);
    expect(model.available()).toBe(true);
    await expect(model.score("x")).resolves.toBe(0.25);
    expect(workers).toHaveLength(1);
  });

  it("replaces a failed worker while the server stays ready", async () => {
    const { start, workers } = harness([{}, { loadMs: 50 }]);
    const { model, events } = supervise({ start });
    await model.load();
    workers[0]?.fail("stall");
    // The lane is down, not the server.
    expect(model.ready?.()).toBe(true);
    expect(model.available()).toBe(false);
    await expect(model.scoreDetails("x")).rejects.toBeInstanceOf(
      ModelUnavailableError
    );
    await vi.waitFor(() => expect(model.available()).toBe(true));
    await expect(model.score("x")).resolves.toBe(0.25);
    expect(workers[0]?.disposed).toBe(true);
    expect(model.stats()).toMatchObject({
      worker: "base:ensemble",
      state: "ready",
      restarts: 1,
      failures: { stall: 1 },
    });
    expect(events.map((event) => event.event)).toEqual([
      "worker_failed",
      "worker_restarting",
      "worker_restarted",
    ]);
  });

  it("keeps a replacement out of service until it matches the fixtures", async () => {
    const { start, workers } = harness([{}, { score: 0.26 }, {}]);
    const { model, events } = supervise({ start });
    await model.load();
    workers[0]?.fail("oom");
    await vi.waitFor(() => expect(model.available()).toBe(true));
    expect(workers).toHaveLength(3);
    expect(workers[1]?.disposed).toBe(true);
    expect(model.stats().failures).toEqual({ oom: 1, parity: 1 });
    expect(events).toContainEqual({
      event: "worker_restart_failed",
      worker: "base:ensemble",
      reason: "parity",
    });
  });

  it("retries a replacement that fails to start", async () => {
    const { start, workers } = harness([{}, { broken: true }, {}]);
    const { model } = supervise({ start });
    await model.load();
    workers[0]?.fail("killed");
    await vi.waitFor(() => expect(model.available()).toBe(true));
    expect(model.stats()).toMatchObject({
      restarts: 2,
      failures: { killed: 1, startup: 1 },
    });
  });

  it("retires the worker, and the server's readiness, once the restart budget is spent", async () => {
    let clock = 0;
    const { start, workers } = harness();
    const { model, events } = supervise({
      start,
      now: () => clock,
      maxRestarts: 3,
      windowMs: 300_000,
    });
    await model.load();
    for (let i = 0; i < 3; i++) {
      clock += 60_000;
      newest(workers)?.fail("stall");
      await vi.waitFor(() => expect(model.available()).toBe(true));
    }
    clock += 60_000;
    newest(workers)?.fail("stall");
    await vi.waitFor(() => expect(model.stats().state).toBe("failed"));
    expect(model.ready?.()).toBe(false);
    expect(model.available()).toBe(false);
    await expect(model.score("x")).rejects.toBeInstanceOf(
      ModelUnavailableError
    );
    expect(newest(events)).toEqual({
      event: "worker_retired",
      worker: "base:ensemble",
      restarts_in_window: 3,
    });
  });

  it("counts only the restarts inside the window", async () => {
    let clock = 0;
    const { start, workers } = harness();
    const { model } = supervise({ start, now: () => clock });
    await model.load();
    for (let i = 0; i < 6; i++) {
      clock += 120_000;
      newest(workers)?.fail("stall");
      await vi.waitFor(() => expect(model.available()).toBe(true));
    }
    expect(model.stats()).toMatchObject({ state: "ready", restarts: 6 });
  });

  it("reports tokenizer replacements without touching the worker", async () => {
    const { start, workers } = harness();
    const { model, events } = supervise({ start });
    await model.load();
    workers[0]?.respawnTokenizer();
    expect(model.available()).toBe(true);
    expect(model.stats().tokenizer_respawns).toBe(1);
    expect(events).toEqual([
      {
        event: "tokenizer_respawned",
        worker: "base:ensemble",
        reason: "stall",
      },
    ]);
  });

  it("ignores failures of workers it already replaced", async () => {
    const { start, workers } = harness();
    const { model } = supervise({ start });
    await model.load();
    workers[0]?.fail("stall");
    await vi.waitFor(() => expect(model.available()).toBe(true));
    workers[0]?.fail("exit");
    expect(model.available()).toBe(true);
    expect(model.stats().restarts).toBe(1);
  });

  it("fails to load when its first worker cannot start", async () => {
    const { start } = harness([{ broken: true }]);
    const { model } = supervise({ start });
    await expect(model.load()).rejects.toBeInstanceOf(ModelUnavailableError);
    expect(model.ready?.()).toBe(false);
  });

  it("stops replacing workers once disposed", async () => {
    const { start, workers } = harness([{}, { loadMs: 50 }]);
    const { model } = supervise({ start });
    await model.load();
    workers[0]?.fail("stall");
    await model.dispose();
    await new Promise((resolve) => setTimeout(resolve, 80));
    expect(model.stats().state).toBe("closed");
    expect(model.ready?.()).toBe(false);
    expect(workers.every((worker) => worker.disposed)).toBe(true);
  });

  it("never lets a reporting error change serving", async () => {
    const { start, workers } = harness();
    const model = createSupervisedModel({
      worker: "large:ensemble",
      fixtures: ["benign"],
      start,
      onEvent: () => {
        throw new Error("log sink down");
      },
    });
    supervised.push(model);
    await model.load();
    workers[0]?.fail("stall");
    await vi.waitFor(() => expect(model.available()).toBe(true));
  });
});
