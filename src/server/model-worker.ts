import { createModelDetector, type DetailedModelDetector } from "../model";
import {
  isWorkerCommand,
  type WorkerEvent,
  type WorkerFailure,
  type WorkerModelOptions,
} from "./model-worker-protocol";
import {
  createTokenCounter,
  type TokenCounter,
  TokenizerStallError,
} from "./tokenizer";

interface Request {
  abort: AbortController;
  done: Promise<void>;
}

interface WaitingBatch {
  grant(): void;
  deny(): void;
}

let detector: DetailedModelDetector | undefined;
let counter: TokenCounter | undefined;
let initialized = false;
let closing = false;
let nextGateId = 0;
const requests = new Map<number, Request>();
const scopes = new WeakMap<AbortSignal, number>();
const batches = new Map<number, WaitingBatch>();

function send(event: WorkerEvent): void {
  if (process.connected) {
    process.send?.(event);
  }
}

function fatal(reason: WorkerFailure): void {
  send({ type: "fatal", reason });
}

async function initialize(
  options: WorkerModelOptions,
  pythonPath: string
): Promise<void> {
  counter = await createTokenCounter(
    pythonPath,
    `${options.localPath}/tokenizer.json`,
    {
      onRespawn: (reason) => send({ type: "tokenizer", reason }),
      onUnavailable: (reason) => {
        if (!closing) {
          fatal(reason);
        }
      },
    }
  );
  detector = createModelDetector({
    ...options,
    countTokens: counter.count,
    scheduler: {
      acquire(signal) {
        const id = signal && scopes.get(signal);
        if (id === undefined) {
          return Promise.reject(new Error("Missing model request"));
        }
        const gateId = ++nextGateId;
        return new Promise((resolve, reject) => {
          batches.set(gateId, {
            grant: () => {
              batches.delete(gateId);
              resolve(() => send({ type: "release", gateId }));
            },
            deny: () => {
              batches.delete(gateId);
              reject(signal?.reason ?? new Error("Model request cancelled"));
            },
          });
          send({ type: "acquire", id, gateId });
        });
      },
    },
  });
  await detector.load();
  if (!closing) {
    send({ type: "ready" });
  }
}

function score(id: number, input: string): void {
  run(id, async (model, signal) => {
    const result = await model.scoreDetails(input, signal);
    send({ type: "result", id, result });
  });
}

function scoreMany(id: number, inputs: string[]): void {
  run(id, async (model, signal) => {
    const scores = await model.scoreMany(inputs, signal);
    send({ type: "scores", id, scores });
  });
}

function run(
  id: number,
  task: (model: DetailedModelDetector, signal: AbortSignal) => Promise<void>
): void {
  const model = detector;
  if (!(model && counter?.ready()) || closing || requests.has(id)) {
    fatal("protocol");
    return;
  }
  const abort = new AbortController();
  scopes.set(abort.signal, id);
  const done = (async () => {
    try {
      await task(model, abort.signal);
    } catch (error) {
      send({
        type: "error",
        id,
        cancelled: abort.signal.aborted && error === abort.signal.reason,
        ...(error instanceof TokenizerStallError
          ? { scope: "request" as const }
          : {}),
      });
    } finally {
      requests.delete(id);
    }
  })();
  requests.set(id, { abort, done });
}

async function close(): Promise<void> {
  if (closing) {
    return;
  }
  closing = true;
  for (const request of requests.values()) {
    request.abort.abort();
  }
  if (!process.connected) {
    for (const batch of batches.values()) {
      batch.deny();
    }
  }
  await Promise.allSettled(
    [...requests.values()].map((request) => request.done)
  );
  counter?.close();
  await detector?.dispose();
  if (process.connected) {
    process.disconnect?.();
  }
}

process.on("message", (value: unknown) => {
  if (!isWorkerCommand(value)) {
    fatal("protocol");
    return;
  }
  switch (value.type) {
    case "init":
      if (initialized || closing) {
        fatal("protocol");
        return;
      }
      initialized = true;
      initialize(value.options, value.pythonPath).catch(() => fatal("startup"));
      break;
    case "score":
      score(value.id, value.input);
      break;
    case "scoreMany":
      scoreMany(value.id, value.inputs);
      break;
    case "cancel":
      requests.get(value.id)?.abort.abort();
      break;
    case "grant":
    case "deny": {
      const batch = batches.get(value.gateId);
      if (!batch) {
        fatal("protocol");
        return;
      }
      if (value.type === "grant") {
        batch.grant();
      } else {
        batch.deny();
      }
      break;
    }
    case "close":
      close().catch(() => fatal("protocol"));
      break;
    default:
      break;
  }
});
process.once("disconnect", () => close().catch(() => fatal("protocol")));
process.once("SIGTERM", () => close().catch(() => fatal("protocol")));
