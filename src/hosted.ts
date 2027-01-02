import { DEFAULT_SHIELD_CHANNEL, type ShieldChannel } from "./channels";
import type { DetectContext, DetectOptions, DetectResult } from "./detect";
import { MAX_CACHE_TTL_MS } from "./detection-cache";
import { attachHooks, type BatchItem, hintsOf } from "./detector-hooks";
import { BATCH_CEILING, type BatchPlan, batchPlan } from "./hosted-batch";
import {
  cacheKey,
  coalesced,
  coalescedAll,
  createHostedCache,
  type Load,
} from "./hosted-cache";
import {
  createLimiter,
  isolatesRequests,
  type Limiter,
  sharedLimiter,
} from "./hosted-limiter";
import {
  abortedError,
  blankResult,
  checkChannel,
  configurationError,
  incompleteCoverageError,
} from "./hosted-protocol";
import {
  type HostedFields,
  type HostedShieldDetails,
  wasSkipped,
} from "./hosted-result";
import { allOf, type Piece, type Run, run } from "./hosted-run";
import { type Deadline, exchange, type Transport } from "./hosted-transport";
import { isBlank, splitsPair, splitText, wellFormed } from "./text-input";
import { isJsonObject } from "./type-guards";

// biome-ignore lint/performance/noBarrelFile: these names were first exported from this module.
export { ShieldAPIError } from "./hosted-protocol";
export type { HostedCoverage } from "./hosted-result";

export const SHIELD_API_BASE_URL = "https://api.zeroleaks.ai/v1";
export const SHIELD_MODELS = [
  "shield",
  "shield-base",
  "shield-large",
  "shield-tiered",
] as const;
export type ShieldModel = (typeof SHIELD_MODELS)[number];
const TRAILING_SLASHES = /\/+$/;
const WHITESPACE = /\s/;
const RE_EXPERIMENTAL_MODEL = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/** The longest input, in UTF-16 code units, one request item carries. */
export const MAX_HOSTED_INPUT_LENGTH = 200_000;
/** The most items one batched request carries. */
export const MAX_HOSTED_BATCH_SIZE = BATCH_CEILING;
const PIECE_OVERLAP = 512;
const DEFAULT_TIMEOUT_MS = 35_000;
const DEFAULT_RETRIES = 2;
const MAX_RETRIES = 10;
const DEFAULT_CONCURRENCY = 4;
const MAX_CONCURRENCY = 64;

/**
 * `rescaled-v1`: the server rescales scores for each channel, so every
 * verdict is decided at 0.5. Responses must state the applied channel, a
 * threshold of 0.5, and coverage, and a refused channel is never dropped.
 */
export type ShieldContract = "rescaled-v1";

export interface HostedRequestOptions {
  signal?: AbortSignal;
  /**
   * The deadline for each request Shield sends, covering time queued behind
   * other calls, retries, and reading the response. A call that needs
   * several requests, for many inputs or one very long input, gives each
   * its own deadline and may take longer in total. Default 35 seconds.
   */
  timeoutMs?: number;
  /**
   * Where the input reaches the model, such as `user` or `tool_result`.
   * You assert it; Shield does not verify it, and a declared channel may
   * relax or tighten detection. Never declare tool output a `document`.
   * Default `unspecified`, which is never sent, so a bare `detect(text)`
   * sends the same request as before channels existed.
   */
  channel?: ShieldChannel;
  /** Ask the server to locate attack passages in `shield.spans`. Default false. */
  includeSpans?: boolean;
}

export interface HostedDetectOptions extends HostedRequestOptions {
  /** Defaults to ZEROLEAKS_API_KEY in server environments. */
  apiKey?: string;
  /** Default `shield` (free). Other models require paid access. */
  model?: ShieldModel;
  /**
   * The ID of a model outside `SHIELD_MODELS` that your key was given
   * access to. Use instead of `model`. The server decides access. Implies
   * `contract: "rescaled-v1"`.
   */
  experimentalModel?: string;
  /** Enforce a stricter response contract. */
  contract?: ShieldContract;
  /** OpenAI-compatible API base URL, including `/v1`. */
  baseURL?: string;
  /** Full moderation URL. Use either this or `baseURL`. */
  endpoint?: string;
  /**
   * Reject clean results with partial or missing coverage. A flagged result
   * is returned either way. Default false; inspect result.shield.coverage.
   */
  requireFullCoverage?: boolean;
  /**
   * How long, in milliseconds, provider wrappers may reuse a verdict. Up to
   * 300000. Default 0, which disables reuse.
   */
  cacheTtlMs?: number;
  /**
   * Retries after a 429 or 503, within `timeoutMs`. Default 2; 0 disables
   * them. Unless they are off, `account_busy` is retried beyond this for
   * as long as `timeoutMs` allows. A batch that ran out of time is split
   * in half either way.
   */
  maxRetries?: number;
  /**
   * Requests this detector keeps in flight. Default 1 for `shield` and
   * experimental models on the ZeroLeaks API, otherwise 4. Top-level
   * `detect()` and `detectBatch()` calls without a custom `fetch` share
   * one limit per endpoint, key, and class of model. By default one call
   * also keeps fewer requests in flight when they carry long inputs. In
   * Cloudflare Workers the limit applies within each call.
   */
  maxConcurrency?: number;
  /**
   * The most inputs one request carries, from 1 to 32. Shield already
   * sizes requests by the model's estimated inference time, up to 32
   * inputs, or 8 for experimental and `rescaled-v1` models. Set this to
   * send smaller requests.
   */
  maxBatchSize?: number;
  fetch?: typeof globalThis.fetch;
}

/** Options that select an `experimentalModel`. */
export type ExperimentalModelOptions<M extends string> = HostedDetectOptions & {
  experimentalModel: M;
  model?: undefined;
};

export interface HostedDetectResult<M extends string = ShieldModel>
  extends DetectResult {
  model: M;
  /** Present when the moderation endpoint identifies the model revision. */
  model_revision?: string;
  /**
   * The server's ID for the request that produced this verdict: its
   * `X-Request-Id` header, or the response's `id` without one.
   */
  requestId?: string;
  /** Milliseconds the server spent per stage, from its `Server-Timing` header. */
  serverTiming?: Record<string, number>;
  /** Effective binary score; rules may raise it to the classification threshold. */
  score: number;
  flagged: boolean;
  /** One binary category covers prompt injection and jailbreaks. */
  categories: { prompt_injection: boolean };
  category_scores: { prompt_injection: number };
  shield: HostedShieldDetails;
}

/** One input to `detectBatch`: text, or text with its own channel. */
export type HostedBatchInput =
  | string
  | { text: string; channel?: ShieldChannel };

export interface HostedDetector<M extends string = ShieldModel> {
  readonly model: M;
  detect(
    input: string,
    options?: HostedRequestOptions
  ): Promise<HostedDetectResult<M>>;
  /** Runs the hosted detector for every input in existing provider wrappers. */
  options(): DetectOptions;
}

/** The detector `createHostedDetector` returns. */
export interface BatchingHostedDetector<M extends string = ShieldModel>
  extends HostedDetector<M> {
  /**
   * One verdict per input, in the same order. Inputs share requests sized
   * to the model's inference time, up to 32 each. `options.channel`
   * applies to inputs without their own.
   */
  detectBatch(
    inputs: readonly HostedBatchInput[],
    options?: HostedRequestOptions
  ): Promise<HostedDetectResult<M>[]>;
}

function moderationURL(options: HostedDetectOptions): URL {
  if (options.baseURL !== undefined && options.endpoint !== undefined) {
    throw configurationError("Use either baseURL or endpoint, not both.");
  }
  let url: URL;
  try {
    const base = (options.baseURL ?? SHIELD_API_BASE_URL).replace(
      TRAILING_SLASHES,
      ""
    );
    url = new URL(options.endpoint ?? `${base}/moderations`);
  } catch {
    throw configurationError("Shield requires an absolute API URL.");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw configurationError("Shield requires HTTPS, except on localhost.");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw configurationError(
      "Shield API URLs cannot contain credentials, queries, or fragments."
    );
  }
  return url;
}

function environmentKey(): string | undefined {
  return typeof process === "undefined"
    ? undefined
    : process.env?.ZEROLEAKS_API_KEY;
}

function requestKey(
  options: HostedDetectOptions,
  url: URL
): string | undefined {
  // An explicit self-hosted endpoint must not inherit the production key.
  const isDefault = url.origin === new URL(SHIELD_API_BASE_URL).origin;
  const key = options.apiKey ?? (isDefault ? environmentKey() : undefined);
  if (key !== undefined && (!key.trim() || WHITESPACE.test(key))) {
    throw configurationError(
      "Shield requires a nonempty API key without whitespace."
    );
  }
  if (isDefault && !key) {
    throw configurationError(
      "Set apiKey or ZEROLEAKS_API_KEY to a dashboard API key."
    );
  }
  return key;
}

function isProduction(url: URL): boolean {
  return url.origin === new URL(SHIELD_API_BASE_URL).origin;
}

function selectModel(options: HostedDetectOptions): string {
  const { experimentalModel, contract } = options;
  if (contract !== undefined && contract !== "rescaled-v1") {
    throw configurationError('Shield contract must be "rescaled-v1".');
  }
  if (experimentalModel !== undefined) {
    if (options.model !== undefined) {
      throw configurationError(
        "Use either model or experimentalModel, not both."
      );
    }
    if (
      typeof experimentalModel !== "string" ||
      !RE_EXPERIMENTAL_MODEL.test(experimentalModel)
    ) {
      throw configurationError(
        "Shield experimentalModel must be a model ID of letters, digits, dots, colons, hyphens, or underscores."
      );
    }
    return experimentalModel;
  }
  const model = options.model ?? "shield";
  if (!SHIELD_MODELS.includes(model)) {
    throw configurationError(
      "Shield model must be shield, shield-base, shield-large, or shield-tiered."
    );
  }
  return model;
}

function validateChannel(channel: unknown): ShieldChannel {
  return channel === undefined ? DEFAULT_SHIELD_CHANNEL : checkChannel(channel);
}

function validateTimeout(timeoutMs: number = DEFAULT_TIMEOUT_MS): number {
  if (
    !Number.isFinite(timeoutMs) ||
    timeoutMs <= 0 ||
    timeoutMs > 2_147_483_647
  ) {
    throw configurationError(
      "Shield timeoutMs must be a positive duration below 2147483648 ms."
    );
  }
  return timeoutMs;
}

function validateCount(
  name: string,
  value: number,
  min: number,
  max: number
): number {
  if (!(Number.isInteger(value) && value >= min && value <= max)) {
    throw configurationError(
      `Shield ${name} must be an integer from ${min} to ${max}.`
    );
  }
  return value;
}

function validateTtl(ttl: number): number {
  if (!(Number.isFinite(ttl) && ttl >= 0 && ttl <= MAX_CACHE_TTL_MS)) {
    throw configurationError(
      `Shield cacheTtlMs must be between 0 and ${MAX_CACHE_TTL_MS} ms.`
    );
  }
  return ttl;
}

function validateInput(input: unknown): string {
  if (typeof input !== "string") {
    throw configurationError("Shield requires a string input.");
  }
  return input;
}

function batchItem(
  input: HostedBatchInput,
  fallback: ShieldChannel
): BatchItem {
  if (typeof input === "string") {
    return { input, channel: fallback };
  }
  if (!isJsonObject(input)) {
    throw configurationError(
      "Shield batch inputs must be strings or { text, channel } objects."
    );
  }
  return {
    input: validateInput(input.text),
    channel:
      input.channel === undefined ? fallback : checkChannel(input.channel),
  };
}

/** The piece size for `item`, when the caller asked for a smaller one. */
function pieceSizeOf(item: BatchItem): number {
  const size = item.pieceSize;
  return typeof size === "number" && size >= 1 && size < MAX_HOSTED_INPUT_LENGTH
    ? size
    : MAX_HOSTED_INPUT_LENGTH;
}

/** The part of `item` to check, and whether anything was left out. */
function checkedText(item: BatchItem): {
  text: string;
  cut: boolean;
  from: number;
} {
  const { input, limit } = item;
  if (typeof limit !== "number" || !(limit >= 2) || input.length <= limit) {
    return { text: input, cut: false, from: 0 };
  }
  // Leading whitespace must not use up the limit.
  const from = input.length - input.trimStart().length;
  const end = Math.min(input.length, from + Math.floor(limit));
  const stop = splitsPair(input, end) ? end - 1 : end;
  return {
    text: input.slice(from, stop),
    cut: stop < input.trimEnd().length,
    from,
  };
}

function piecesOf(items: readonly BatchItem[]): Piece[] {
  return items.flatMap((item, owner) => {
    const { text, cut, from } = checkedText(item);
    return isBlank(text)
      ? []
      : splitText(wellFormed(text), pieceSizeOf(item), PIECE_OVERLAP)
          .filter((piece) => !isBlank(piece.text))
          .map((piece) => ({
            text: piece.text,
            start: piece.start + from,
            owner,
            channel: item.channel,
            ...(cut ? { cut } : {}),
          }));
  });
}

/** `plan` with each request sized to fit well inside a short deadline. */
function within(plan: BatchPlan, timeoutMs: number): BatchPlan {
  const budget = timeoutMs / 2;
  return budget < plan.budget ? { ...plan, budget } : plan;
}

interface Call {
  timeoutMs: number;
  spans: boolean;
  /** Send the batch shape even for one item. */
  batch: boolean;
}

/** Models that draw on the same allowance of concurrent requests. */
function laneOf(model: string, rescaled: boolean): string {
  if (rescaled) {
    return "rescaled";
  }
  return model === "shield" ? "free" : "paid";
}

const ignore = (): void => undefined;

/**
 * The model type inferred for `experimentalModel`. Options typed `any`
 * match that overload without naming a model, which leaves `M` at its
 * default, `never`; they keep the listed models' type.
 */
export type InferredModel<M extends string> = [M] extends [never]
  ? ShieldModel
  : M;

/** Reuse a hosted detector across requests, including provider wrappers. */
export function createHostedDetector<M extends string = never>(
  options: ExperimentalModelOptions<M>
): BatchingHostedDetector<InferredModel<M>>;
export function createHostedDetector(
  options?: HostedDetectOptions
): BatchingHostedDetector;
export function createHostedDetector(
  options: HostedDetectOptions = {}
): BatchingHostedDetector<string> {
  return buildDetector(options, false);
}

function limiterFor(
  options: HostedDetectOptions,
  shared: boolean,
  url: string,
  key: string | undefined,
  lane: string,
  concurrency: number
): () => Limiter {
  if (isolatesRequests()) {
    // Work abandoned by one request must not hold up the next.
    return () => createLimiter(concurrency);
  }
  const limit =
    shared && options.fetch === undefined
      ? sharedLimiter(url, key, lane, concurrency)
      : createLimiter(concurrency);
  return () => limit;
}

function buildDetector(
  options: HostedDetectOptions,
  shared: boolean
): BatchingHostedDetector<string> {
  const url = moderationURL(options);
  const key = requestKey(options, url);
  const model = selectModel(options);
  const fetcher = options.fetch ?? globalThis.fetch;
  if (typeof fetcher !== "function") {
    throw configurationError("Shield requires a fetch implementation.");
  }
  // Read once: later changes to `options` must not alter this detector.
  const ownChannel =
    options.channel === undefined ? undefined : checkChannel(options.channel);
  const ownSignal = options.signal;
  const ownTimeout = options.timeoutMs;
  const ownSpans = options.includeSpans === true;
  const requireFullCoverage = options.requireFullCoverage ?? false;
  const rescaled =
    options.contract === "rescaled-v1" ||
    options.experimentalModel !== undefined;
  const production = isProduction(url);
  const single = production && (model === "shield" || rescaled);
  const concurrency = validateCount(
    "maxConcurrency",
    options.maxConcurrency ?? (single ? 1 : DEFAULT_CONCURRENCY),
    1,
    MAX_CONCURRENCY
  );
  const paced = options.maxConcurrency === undefined;
  const maxBatchSize =
    options.maxBatchSize === undefined
      ? undefined
      : validateCount("maxBatchSize", options.maxBatchSize, 1, BATCH_CEILING);
  const plans = {
    plain: batchPlan(model, rescaled, false, maxBatchSize),
    spans: batchPlan(model, rescaled, true, maxBatchSize),
  };
  const ttl = validateTtl(options.cacheTtlMs ?? 0);
  const cache =
    ttl > 0 ? createHostedCache(ttl, !isolatesRequests()) : undefined;
  const limiter = limiterFor(
    options,
    shared,
    url.href,
    key,
    laneOf(model, rescaled),
    concurrency
  );
  const transport: Omit<Transport, "limit"> = {
    url: url.href,
    key,
    fetcher,
    maxRetries: validateCount(
      "maxRetries",
      options.maxRetries ?? DEFAULT_RETRIES,
      0,
      MAX_RETRIES
    ),
    allowDowngrade: !(production || rescaled),
    channels: { supported: true },
    batches: { supported: true },
    onDowngrade: () => cache?.reset(),
    onAuthFailure: () => cache?.reset(),
  };

  const callFor = (overrides: HostedRequestOptions, batch: boolean): Call => ({
    timeoutMs: validateTimeout(overrides.timeoutMs ?? ownTimeout),
    spans: (overrides.includeSpans ?? ownSpans) === true,
    batch,
  });

  const post = async (
    via: Transport,
    pieces: Piece[],
    batch: boolean,
    call: Call,
    deadline: Deadline
  ): Promise<HostedFields[]> => {
    const contract = { model, rescaled, spans: call.spans };
    if (!cache) {
      return (await exchange(via, pieces, batch, contract, deadline, true))
        .results;
    }
    const ticket = cache.begin(via.channels.supported);
    let answer: Awaited<ReturnType<typeof exchange>>;
    try {
      answer = await exchange(via, pieces, batch, contract, deadline, true);
    } catch (error) {
      cache.fail();
      throw error;
    }
    cache.settle(
      ticket,
      answer,
      pieces.map((p) => cacheKey(p.text, p.channel, call.spans))
    );
    return answer.results;
  };

  const checked = (result: HostedFields): HostedFields => {
    const { coverage } = result.shield;
    if (
      requireFullCoverage &&
      !result.detected &&
      !wasSkipped(result) &&
      (!coverage || coverage.truncated)
    ) {
      throw incompleteCoverageError();
    }
    return result;
  };

  /** Fresh verdicts for `items`, splitting long ones and batching the pieces. */
  const fresh = (
    items: readonly BatchItem[],
    call: Call,
    signal: AbortSignal | undefined,
    keepGoing?: () => boolean
  ): Run => {
    const via: Transport = { ...transport, limit: limiter() };
    return run(items.length, piecesOf(items), {
      timeoutMs: call.timeoutMs,
      concurrency,
      paced,
      keepGoing,
      plan: within(call.spans ? plans.spans : plans.plain, call.timeoutMs),
      batch: call.batch,
      batches: via.batches,
      signals: [ownSignal, signal],
      post: (pieces, batch, deadline) =>
        post(via, pieces, batch, call, deadline),
      blank: () => blankResult(model),
    });
  };

  const detect = async (
    input: string,
    overrides: HostedRequestOptions = {}
  ): Promise<HostedDetectResult<string>> => {
    const item = {
      input: validateInput(input),
      channel: validateChannel(overrides.channel ?? ownChannel),
    };
    const [result] = await allOf(
      fresh([item], callFor(overrides, false), overrides.signal)
    );
    return checked(result);
  };

  const detectBatch = async (
    inputs: readonly HostedBatchInput[],
    overrides: HostedRequestOptions = {}
  ): Promise<HostedDetectResult<string>[]> => {
    if (!Array.isArray(inputs)) {
      throw configurationError("Shield detectBatch requires an array.");
    }
    const fallback = validateChannel(overrides.channel ?? ownChannel);
    const items = Array.from(inputs, (input) => batchItem(input, fallback));
    const results = await allOf(
      fresh(items, callFor(overrides, true), overrides.signal)
    );
    return results.map(checked);
  };

  // A wrapper that does not know the call site passes `unspecified`, which
  // leaves the detector's own `channel` option in force.
  const effective = ({ channel, exact }: BatchItem): ShieldChannel => {
    if (exact === true && channel) {
      return channel;
    }
    return channel && channel !== DEFAULT_SHIELD_CHANNEL
      ? channel
      : (ownChannel ?? DEFAULT_SHIELD_CHANNEL);
  };

  const resolved = (requested: BatchItem[]): BatchItem[] =>
    requested.map((item) => ({
      input: validateInput(item.input),
      channel: effective(item),
      pieceSize: item.pieceSize,
      limit: item.limit,
    }));

  /** What the cache may answer for `items`, and how to load the rest. */
  const lookup = (items: BatchItem[], call: Call, settle: boolean) => {
    const known = items.map((item) =>
      isBlank(item.input) ? blankResult(model) : undefined
    );
    // A verdict merged from smaller pieces is not the whole text's.
    const keys = items.map((item, i) =>
      known[i] || item.input.length > pieceSizeOf(item) || checkedText(item).cut
        ? undefined
        : cacheKey(wellFormed(item.input), item.channel, call.spans)
    );
    const load: Load = (at, own, shared) =>
      fresh(
        at.map((i) => items[i]),
        call,
        own,
        settle ? () => true : shared
      ).results;
    return { known, keys, load };
  };

  /** Wrapper verdicts: cached ones when caching is on, the rest in one batch. */
  const detectMany = async (
    requested: BatchItem[],
    signal: AbortSignal | undefined
  ): Promise<DetectResult[]> => {
    const items = resolved(requested);
    const call = callFor({}, false);
    if (!cache) {
      return (await allOf(fresh(items, call, signal))).map(checked);
    }
    if (ownSignal?.aborted || signal?.aborted) {
      throw abortedError();
    }
    const { known, keys, load } = lookup(items, call, false);
    const results = await coalescedAll(cache, keys, known, signal, load);
    return results.map(checked);
  };

  const pendingMany = (
    requested: BatchItem[],
    signal: AbortSignal | undefined
  ): Promise<HostedFields>[] => {
    const items = resolved(requested);
    const call = callFor({}, false);
    if (!cache) {
      return fresh(items, call, signal, () => true).results;
    }
    if (ownSignal?.aborted || signal?.aborted) {
      throw abortedError();
    }
    const { known, keys, load } = lookup(items, call, true);
    return coalesced(cache, keys, known, signal, load);
  };

  const settleMany = (
    requested: BatchItem[],
    signal: AbortSignal | undefined
  ): Promise<DetectResult>[] => {
    let pending: Promise<HostedFields>[];
    try {
      pending = pendingMany(requested, signal);
    } catch (error) {
      pending = requested.map(() => Promise.reject(error));
    }
    return pending.map((one) => {
      const verdict = one.then(checked);
      verdict.catch(ignore);
      return verdict;
    });
  };

  const verify = attachHooks(
    async (
      input: string,
      _result: DetectResult,
      context?: DetectContext
    ): Promise<DetectResult> => {
      const { exact, pieceSize, limit } = hintsOf(context);
      const [result] = await detectMany(
        [
          {
            input,
            channel: context?.channel ?? DEFAULT_SHIELD_CHANNEL,
            exact,
            pieceSize,
            limit,
          },
        ],
        context?.signal
      );
      return result;
    },
    {
      channel: ownChannel,
      splitsInput: true,
      limitsInput: true,
      detectMany,
      settleMany,
    }
  );

  return {
    model,
    detect,
    detectBatch,
    options: (): DetectOptions => ({
      classifier: false,
      ...(ownChannel === undefined ? {} : { channel: ownChannel }),
      secondaryDetector: verify,
      escalate: { minScore: 0, detector: verify },
    }),
  };
}

/** Detect prompt injection and jailbreaks with the hosted Shield API. */
export function detect<M extends string = never>(
  input: string,
  options: ExperimentalModelOptions<M>
): Promise<HostedDetectResult<InferredModel<M>>>;
export function detect(
  input: string,
  options?: HostedDetectOptions
): Promise<HostedDetectResult>;
export async function detect(
  input: string,
  options: HostedDetectOptions = {}
): Promise<HostedDetectResult<string>> {
  return await buildDetector(options, true).detect(input);
}

/** Detect several inputs with the hosted Shield API, in order. */
export function detectBatch<M extends string = never>(
  inputs: readonly HostedBatchInput[],
  options: ExperimentalModelOptions<M>
): Promise<HostedDetectResult<InferredModel<M>>[]>;
export function detectBatch(
  inputs: readonly HostedBatchInput[],
  options?: HostedDetectOptions
): Promise<HostedDetectResult[]>;
export async function detectBatch(
  inputs: readonly HostedBatchInput[],
  options: HostedDetectOptions = {}
): Promise<HostedDetectResult<string>[]> {
  return await buildDetector(options, true).detectBatch(inputs);
}
