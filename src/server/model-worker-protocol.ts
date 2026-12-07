import type { ModelDetectorOptions, ModelScoreDetails } from "../model";
import { isRecord as record } from "../type-guards";

/**
 * Why a model worker stopped for good. `stall` and `tokenizer` come from its
 * native tokenizer, `inference` from a failed verdict, `protocol` from a
 * malformed message in either direction, `startup` from a worker that never
 * became ready; `oom`, `killed`, and `exit` describe an exit the worker did
 * not announce.
 */
export const WORKER_FAILURES = [
  "stall",
  "tokenizer",
  "inference",
  "protocol",
  "startup",
  "oom",
  "killed",
  "exit",
] as const;
export type WorkerFailure = (typeof WORKER_FAILURES)[number];
/** Reasons a worker itself announces with `fatal`. */
const ANNOUNCED_FAILURES: readonly unknown[] = [
  "stall",
  "tokenizer",
  "inference",
  "protocol",
  "startup",
];
/** Why a worker replaced its tokenizer process. */
export const TOKENIZER_RESPAWNS = ["stall", "exit", "protocol"] as const;

export type WorkerModelOptions = Omit<
  ModelDetectorOptions,
  "countTokens" | "scheduler"
> & { localPath: string; allowDownload: false };

export type WorkerCommand =
  | { type: "init"; options: WorkerModelOptions; pythonPath: string }
  | { type: "score"; id: number; input: string }
  | { type: "scoreMany"; id: number; inputs: string[] }
  | { type: "cancel"; id: number }
  | { type: "grant"; gateId: number }
  | { type: "deny"; gateId: number }
  | { type: "close" };

export type WorkerEvent =
  | { type: "ready" }
  | { type: "result"; id: number; result: ModelScoreDetails }
  | { type: "scores"; id: number; scores: number[] }
  /**
   * `scope: "request"` marks a failure of this request only (its token count
   * stalled twice); the worker stays usable.
   */
  | { type: "error"; id: number; cancelled: boolean; scope?: "request" }
  | { type: "acquire"; id: number; gateId: number }
  | { type: "release"; gateId: number }
  /** The worker replaced its tokenizer process and carries on. */
  | { type: "tokenizer"; reason: (typeof TOKENIZER_RESPAWNS)[number] }
  | { type: "fatal"; reason?: WorkerFailure };

function identifier(value: unknown): value is number {
  return Number.isSafeInteger(value) && typeof value === "number" && value > 0;
}

/** Texts scored at most by one `scoreMany` command. */
export const MAX_SCORE_MANY_INPUTS = 256;

function probability(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0 &&
    value <= 1
  );
}

function scoreDetails(value: unknown): value is ModelScoreDetails {
  if (!(record(value) && record(value.coverage))) {
    return false;
  }
  return (
    typeof value.score === "number" &&
    Number.isFinite(value.score) &&
    value.score >= 0 &&
    value.score <= 1 &&
    Number.isSafeInteger(value.inputTokens) &&
    typeof value.inputTokens === "number" &&
    value.inputTokens >= 0 &&
    typeof value.coverage.truncated === "boolean" &&
    identifier(value.coverage.windows) &&
    identifier(value.coverage.maxWindows) &&
    value.coverage.windows <= value.coverage.maxWindows
  );
}

export function isWorkerEvent(value: unknown): value is WorkerEvent {
  if (!record(value)) {
    return false;
  }
  switch (value.type) {
    case "ready":
      return true;
    case "fatal":
      return (
        value.reason === undefined || ANNOUNCED_FAILURES.includes(value.reason)
      );
    case "tokenizer":
      return TOKENIZER_RESPAWNS.some(
        (reason: string) => reason === value.reason
      );
    case "result":
      return identifier(value.id) && scoreDetails(value.result);
    case "scores":
      return (
        identifier(value.id) &&
        Array.isArray(value.scores) &&
        value.scores.length <= MAX_SCORE_MANY_INPUTS &&
        value.scores.every(probability)
      );
    case "error":
      return (
        identifier(value.id) &&
        typeof value.cancelled === "boolean" &&
        (value.scope === undefined || value.scope === "request")
      );
    case "acquire":
      return identifier(value.id) && identifier(value.gateId);
    case "release":
      return identifier(value.gateId);
    default:
      return false;
  }
}

export function isWorkerCommand(value: unknown): value is WorkerCommand {
  if (!record(value)) {
    return false;
  }
  switch (value.type) {
    case "init":
      return (
        record(value.options) &&
        typeof value.options.localPath === "string" &&
        value.options.allowDownload === false &&
        typeof value.pythonPath === "string"
      );
    case "score":
      return identifier(value.id) && typeof value.input === "string";
    case "scoreMany":
      return (
        identifier(value.id) &&
        Array.isArray(value.inputs) &&
        value.inputs.length > 0 &&
        value.inputs.length <= MAX_SCORE_MANY_INPUTS &&
        value.inputs.every((input) => typeof input === "string")
      );
    case "cancel":
      return identifier(value.id);
    case "grant":
    case "deny":
      return identifier(value.gateId);
    case "close":
      return true;
    default:
      return false;
  }
}
