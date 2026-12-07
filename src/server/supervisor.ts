import type { ModelScoreDetails } from "../model";
import type { ServingModel } from "./classifier";
import { ModelUnavailableError } from "./model-errors";
import type { ModelProcessEvent } from "./model-process";
import type {
  TOKENIZER_RESPAWNS,
  WorkerFailure,
} from "./model-worker-protocol";

/**
 * `restarting`: the worker failed and a replacement is starting; requests
 * that need it fail at once while every other worker keeps serving.
 * `failed`: the restart budget is spent, and the server reports itself
 * unready so that its orchestrator replaces it.
 */
export type WorkerState =
  | "starting"
  | "ready"
  | "restarting"
  | "failed"
  | "closed";

export interface WorkerStats {
  worker: string;
  state: WorkerState;
  /** Replacement workers started, successful or not. */
  restarts: number;
  /** Why workers stopped; `parity` is a replacement whose fixture scores differed. */
  failures: Partial<Record<WorkerFailure | "parity", number>>;
  tokenizer_respawns: number;
}

/** Metadata only: never request text, scores, or anything derived from them. */
export type SupervisorEvent =
  | { event: "worker_failed"; worker: string; reason: WorkerFailure }
  | { event: "worker_restarting"; worker: string; restarts_in_window: number }
  | { event: "worker_restarted"; worker: string; restart_ms: number }
  | {
      event: "worker_restart_failed";
      worker: string;
      reason: "startup" | "parity";
    }
  | { event: "worker_retired"; worker: string; restarts_in_window: number }
  | {
      event: "tokenizer_respawned";
      worker: string;
      reason: (typeof TOKENIZER_RESPAWNS)[number];
    };

export interface SupervisedModel extends ServingModel {
  /** Whether requests can use this worker now. */
  available(): boolean;
  stats(): WorkerStats;
}

export interface SupervisorOptions {
  /** A short name for logs and metrics, such as `base:ensemble`. */
  worker: string;
  /** Starts one worker; it reports its failure through `onEvent`. */
  start(onEvent: (event: ModelProcessEvent) => void): ServingModel;
  /** Texts every replacement must score as the first worker did before it serves. */
  fixtures: readonly string[];
  /** Replacements allowed within `windowMs`. Default 3. */
  maxRestarts?: number;
  /** Default 5 minutes. */
  windowMs?: number;
  /** Largest fixture score difference a replacement may show. Default 1e-5. */
  tolerance?: number;
  onEvent?(event: SupervisorEvent): void;
  now?(): number;
}

function sameScores(
  a: readonly ModelScoreDetails[],
  b: readonly ModelScoreDetails[],
  tolerance: number
): boolean {
  return (
    a.length === b.length &&
    a.every((left, i) => {
      const right = b[i];
      return (
        right !== undefined &&
        Math.abs(left.score - right.score) <= tolerance &&
        left.inputTokens === right.inputTokens &&
        left.coverage.truncated === right.coverage.truncated &&
        left.coverage.windows === right.coverage.windows &&
        left.coverage.maxWindows === right.coverage.maxWindows
      );
    })
  );
}

/**
 * Keeps one model worker serving. When the worker fails, requests that need
 * it fail at once while a replacement starts; the replacement serves only
 * after it scores the fixture texts as the first worker did. At most
 * `maxRestarts` replacements start within `windowMs`; after that the worker
 * is retired, and `ready()` turns false for the whole server.
 */
export function createSupervisedModel(
  options: SupervisorOptions
): SupervisedModel {
  const maxRestarts = options.maxRestarts ?? 3;
  const windowMs = options.windowMs ?? 300_000;
  const tolerance = options.tolerance ?? 1e-5;
  const now = options.now ?? (() => performance.now());
  const emit = (event: SupervisorEvent): void => {
    try {
      options.onEvent?.(event);
    } catch {
      // Reporting never changes serving.
    }
  };
  const worker = options.worker;
  const live = new Set<ServingModel>();
  const recent: number[] = [];
  const failures: WorkerStats["failures"] = {};
  let restarts = 0;
  let tokenizerRespawns = 0;
  let state: WorkerState = "starting";
  let current: ServingModel | undefined;
  let reference: ModelScoreDetails[] | undefined;
  let loading: Promise<void> | undefined;

  // A function, so that a check after an await reads the state anew.
  const closed = (): boolean => state === "closed";
  const count = (reason: WorkerFailure | "parity"): void => {
    failures[reason] = (failures[reason] ?? 0) + 1;
  };

  const retire = async (instance: ServingModel): Promise<void> => {
    live.delete(instance);
    await instance.dispose().catch(() => undefined);
  };

  const fixtureScores = async (
    instance: ServingModel
  ): Promise<ModelScoreDetails[]> => {
    const scores: ModelScoreDetails[] = [];
    for (const text of options.fixtures) {
      scores.push(await instance.scoreDetails(text));
    }
    return scores;
  };

  /** Restarts left in the window, after forgetting restarts older than it. */
  const budgetLeft = (at: number): number => {
    while (recent.length > 0 && at - (recent[0] ?? 0) >= windowMs) {
      recent.shift();
    }
    return maxRestarts - recent.length;
  };

  /** Starts one replacement and puts it in service if it passes fixture parity. */
  const replace = async (): Promise<boolean> => {
    const started = now();
    recent.push(started);
    restarts++;
    emit({
      event: "worker_restarting",
      worker,
      restarts_in_window: recent.length,
    });
    const next = spawn();
    let reason: "startup" | "parity" = "startup";
    try {
      await next.load();
      const scores = await fixtureScores(next);
      if (!(reference && sameScores(scores, reference, tolerance))) {
        reason = "parity";
        count("parity");
        throw new Error("Replacement worker failed fixture parity");
      }
    } catch {
      emit({ event: "worker_restart_failed", worker, reason });
      await retire(next);
      return false;
    }
    if (closed()) {
      await retire(next);
      return true;
    }
    current = next;
    state = "ready";
    emit({
      event: "worker_restarted",
      worker,
      restart_ms: Math.round(now() - started),
    });
    return true;
  };

  const restart = async (failed: ServingModel): Promise<void> => {
    // The failed worker's memory, on the GPU too, is free before a replacement loads.
    await retire(failed);
    while (!closed()) {
      if (budgetLeft(now()) <= 0) {
        state = "failed";
        emit({
          event: "worker_retired",
          worker,
          restarts_in_window: recent.length,
        });
        return;
      }
      if (await replace()) {
        return;
      }
    }
  };

  function spawn(): ServingModel {
    const instance: ServingModel = options.start((event) => {
      if (event.type === "tokenizer") {
        tokenizerRespawns++;
        emit({ event: "tokenizer_respawned", worker, reason: event.reason });
        return;
      }
      count(event.reason);
      emit({ event: "worker_failed", worker, reason: event.reason });
      if (instance === current && state === "ready") {
        current = undefined;
        state = "restarting";
        restart(instance).catch(() => {
          if (!closed()) {
            state = "failed";
          }
        });
      }
    });
    live.add(instance);
    return instance;
  }

  const use = (): ServingModel => {
    if (state !== "ready" || !current) {
      throw new ModelUnavailableError();
    }
    return current;
  };

  return {
    load() {
      loading ??= (async () => {
        const first = spawn();
        try {
          await first.load();
          reference = await fixtureScores(first);
        } catch (error) {
          state = "failed";
          await retire(first);
          throw error;
        }
        if (state === "starting") {
          current = first;
          state = "ready";
        }
      })();
      return loading;
    },
    ready: () => state === "ready" || state === "restarting",
    available: () =>
      state === "ready" && current !== undefined && (current.ready?.() ?? true),
    scoreDetails: async (input, signal) =>
      await use().scoreDetails(input, signal),
    score: async (input, signal) => await use().score(input, signal),
    scoreMany: async (inputs, signal) => await use().scoreMany(inputs, signal),
    stats: () => ({
      worker,
      state,
      restarts,
      failures: { ...failures },
      tokenizer_respawns: tokenizerRespawns,
    }),
    async dispose() {
      state = "closed";
      current = undefined;
      await Promise.allSettled([...live].map((instance) => retire(instance)));
    },
  };
}
