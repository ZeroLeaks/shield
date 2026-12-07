import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { ModelScoreDetails } from "../model";
import type { ServingModel } from "./classifier";
import type { InferenceGate } from "./inference-gate";
import { ModelRequestError, ModelUnavailableError } from "./model-errors";
import {
  isWorkerEvent,
  MAX_SCORE_MANY_INPUTS,
  type TOKENIZER_RESPAWNS,
  type WorkerCommand,
  type WorkerEvent,
  type WorkerFailure,
  type WorkerModelOptions,
} from "./model-worker-protocol";

/** Something a model process reports beyond its replies. */
export type ModelProcessEvent =
  | { type: "failed"; reason: WorkerFailure }
  | { type: "tokenizer"; reason: (typeof TOKENIZER_RESPAWNS)[number] };

const CGROUP_V2_EVENTS = "/sys/fs/cgroup/memory.events";
const CGROUP_V1_OOM = "/sys/fs/cgroup/memory/memory.oom_control";
const OOM_KILL = /^oom_kill (\d+)$/m;

/** Kernel OOM kills in this container so far, where the cgroup reports them. */
function oomKills(): number | undefined {
  for (const path of [CGROUP_V2_EVENTS, CGROUP_V1_OOM]) {
    try {
      const match = OOM_KILL.exec(readFileSync(path, "utf8"));
      if (match) {
        return Number(match[1]);
      }
    } catch {
      // Not this cgroup version, or no cgroup at all.
    }
  }
  return undefined;
}

interface Pending {
  abort: AbortController;
  signal?: AbortSignal;
  /** Texts of a `scoreMany` request; absent for `score`. */
  inputs?: number;
  cleanup(): void;
  resolve(value: ModelScoreDetails | number[]): void;
  reject(error: unknown): void;
}

interface Batch {
  requestId: number;
  release?: () => void;
}

export function createModelProcess(options: {
  model: WorkerModelOptions;
  pythonPath: string;
  worker: URL;
  gate?: InferenceGate;
  executable?: string;
  /** Called once when the worker stops serving for good, and for tokenizer replacements. */
  onEvent?(event: ModelProcessEvent): void;
}): ServingModel {
  const processGroup = process.platform !== "win32";
  const child = spawn(
    options.executable ?? process.execPath,
    [fileURLToPath(options.worker)],
    { stdio: ["ignore", "ignore", "ignore", "ipc"], detached: processGroup }
  );
  const pending = new Map<number, Pending>();
  const batches = new Map<number, Batch>();
  let nextId = 0;
  let available = false;
  let failed = false;
  let closing = false;
  let exited = false;
  let failure: WorkerFailure | undefined;
  const oomBefore = oomKills();
  let resolveReady: () => void;
  let rejectReady: (error: unknown) => void;
  const ready = new Promise<void>((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });
  // Startup failures are also observable through load(), scoreDetails(), and readiness.
  ready.catch(() => undefined);
  let resolveExit: () => void;
  const exit = new Promise<void>((resolve) => {
    resolveExit = resolve;
  });
  const startupTimer = setTimeout(() => fail("startup"), 300_000);

  function killTree(): void {
    if (processGroup && child.pid !== undefined) {
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch (error) {
        if (
          !(error instanceof Error && "code" in error && error.code === "ESRCH")
        ) {
          throw error;
        }
      }
    } else {
      child.kill("SIGKILL");
    }
  }

  /** Records why the worker stopped serving, once, unless it was being closed. */
  function report(reason: WorkerFailure): void {
    if (failure !== undefined || closing) {
      return;
    }
    failure = reason;
    options.onEvent?.({ type: "failed", reason });
  }

  function fail(reason: WorkerFailure): void {
    report(reason);
    failed = true;
    available = false;
    clearTimeout(startupTimer);
    rejectReady(new ModelUnavailableError());
    if (!exited) {
      killTree();
    }
  }

  function send(message: WorkerCommand): void {
    if (!child.connected) {
      fail("protocol");
      return;
    }
    child.send(message, (error) => {
      if (error) {
        fail("protocol");
      }
    });
  }

  /** Why a worker exited that neither announced a failure nor was stopped. */
  function exitReason(signal: NodeJS.Signals | null): WorkerFailure {
    if (signal === "SIGKILL") {
      const after = oomKills();
      return oomBefore !== undefined && after !== undefined && after > oomBefore
        ? "oom"
        : "killed";
    }
    return signal ? "killed" : "exit";
  }

  const finish = (
    _code: number | null,
    signal: NodeJS.Signals | null
  ): void => {
    if (exited) {
      return;
    }
    if (!failed) {
      report(exitReason(signal));
    }
    killTree();
    exited = true;
    available = false;
    clearTimeout(startupTimer);
    rejectReady(new ModelUnavailableError());
    for (const batch of batches.values()) {
      batch.release?.();
    }
    batches.clear();
    for (const request of pending.values()) {
      request.abort.abort();
      request.cleanup();
      request.reject(new ModelUnavailableError());
    }
    pending.clear();
    resolveExit();
  };
  child.once("exit", finish);
  child.once("error", () => {
    fail("startup");
    if (child.pid === undefined) {
      finish(null, null);
    }
  });

  function deny(gateId: number): void {
    batches.delete(gateId);
    if (!exited) {
      send({ type: "deny", gateId });
    }
  }

  const acquire = async (id: number, gateId: number): Promise<void> => {
    const request = pending.get(id);
    if (!request || batches.has(gateId)) {
      fail("protocol");
      return;
    }
    const batch: Batch = { requestId: id };
    batches.set(gateId, batch);
    try {
      const release = await options.gate?.acquire(request.abort.signal);
      if (request.abort.signal.aborted || exited) {
        release?.();
        deny(gateId);
        return;
      }
      batch.release = release ?? (() => undefined);
      send({ type: "grant", gateId });
    } catch (error) {
      batches.delete(gateId);
      if (
        request.abort.signal.aborted &&
        error === request.abort.signal.reason
      ) {
        deny(gateId);
      } else {
        fail("protocol");
      }
    }
  };

  function settle(
    value: Extract<WorkerEvent, { type: "error" | "result" | "scores" }>
  ): void {
    const request = pending.get(value.id);
    if (
      !request ||
      [...batches.values()].some((batch) => batch.requestId === value.id) ||
      (value.type === "result" && request.inputs !== undefined) ||
      (value.type === "scores" && value.scores.length !== request.inputs)
    ) {
      fail("protocol");
      return;
    }
    pending.delete(value.id);
    request.cleanup();
    if (value.type === "error") {
      if (value.cancelled && request.signal?.aborted) {
        request.reject(request.signal.reason);
      } else if (value.scope === "request" || request.inputs !== undefined) {
        // A stalled token count fails only its request, and span scoring
        // never takes the verdict path down; a broken model still fails the
        // next verdict.
        request.reject(new ModelRequestError());
      } else {
        request.reject(new ModelRequestError());
        fail("inference");
      }
    } else if (request.signal?.aborted) {
      request.reject(request.signal.reason);
    } else {
      request.resolve(value.type === "result" ? value.result : value.scores);
    }
  }

  function releaseBatch(gateId: number): void {
    const batch = batches.get(gateId);
    if (!batch?.release) {
      fail("protocol");
      return;
    }
    batch.release();
    batches.delete(gateId);
  }

  child.on("message", (value: unknown) => {
    if (failed) {
      return;
    }
    if (!isWorkerEvent(value)) {
      fail("protocol");
      return;
    }
    switch (value.type) {
      case "ready":
        if (available || closing) {
          fail("protocol");
          return;
        }
        clearTimeout(startupTimer);
        available = true;
        resolveReady();
        break;
      case "fatal":
        fail(value.reason ?? "protocol");
        break;
      case "tokenizer":
        options.onEvent?.({ type: "tokenizer", reason: value.reason });
        break;
      case "acquire":
        acquire(value.id, value.gateId).catch(() => fail("protocol"));
        break;
      case "release":
        releaseBatch(value.gateId);
        break;
      case "result":
      case "scores":
      case "error":
        settle(value);
        break;
      default:
        break;
    }
  });

  send({
    type: "init",
    options: options.model,
    pythonPath: options.pythonPath,
  });

  const request = async <T extends ModelScoreDetails | number[]>(
    command:
      | { type: "score"; input: string }
      | {
          type: "scoreMany";
          inputs: string[];
        },
    signal?: AbortSignal
  ): Promise<T> => {
    signal?.throwIfAborted();
    await ready;
    signal?.throwIfAborted();
    if (!available || closing || failed) {
      throw new ModelUnavailableError();
    }
    const id = ++nextId;
    return new Promise((resolve, reject) => {
      const abort = new AbortController();
      const cancel = (): void => {
        abort.abort(signal?.reason);
        send({ type: "cancel", id });
      };
      pending.set(id, {
        abort,
        signal,
        inputs:
          command.type === "scoreMany" ? command.inputs.length : undefined,
        resolve: resolve as (value: ModelScoreDetails | number[]) => void,
        reject,
        cleanup: () => signal?.removeEventListener("abort", cancel),
      });
      signal?.addEventListener("abort", cancel, { once: true });
      send({ ...command, id });
    });
  };
  const scoreDetails = (
    input: string,
    signal?: AbortSignal
  ): Promise<ModelScoreDetails> => request({ type: "score", input }, signal);

  return {
    load: () => ready,
    ready: () => available && !closing && !failed,
    scoreDetails,
    score: async (input, signal) => (await scoreDetails(input, signal)).score,
    scoreMany: async (inputs, signal) => {
      if (inputs.length === 0) {
        return [];
      }
      if (inputs.length > MAX_SCORE_MANY_INPUTS) {
        throw new Error("Too many texts for one model request");
      }
      return await request({ type: "scoreMany", inputs }, signal);
    },
    async dispose() {
      if (!closing) {
        closing = true;
        available = false;
        for (const [id, request] of pending) {
          request.abort.abort();
          send({ type: "cancel", id });
        }
        if (!exited) {
          send({ type: "close" });
        }
      }
      const killTimer = setTimeout(killTree, 5000);
      try {
        await exit;
      } finally {
        clearTimeout(killTimer);
      }
    },
  };
}
