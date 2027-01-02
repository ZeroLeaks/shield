/** Deadlines, cancellation, and retries for hosted requests. */

import { DEFAULT_SHIELD_CHANNEL } from "./channels";
import { monotonicNow } from "./detection-cache";
import type { Limiter } from "./hosted-limiter";
import {
  abortedError,
  httpError,
  invalidResponse,
  parseResponse,
  parseRetryAfter,
  parseServerTiming,
  type ResponseContract,
  requestIdOf,
  type SentItem,
  ShieldAPIError,
  serverCode,
  timeoutError,
} from "./hosted-protocol";
import type { HostedFields } from "./hosted-result";
import { isJsonObject as record } from "./type-guards";

const RETRY_STATUSES = new Set([429, 503]);
const RETRY_BASE_MS = 250;
const RETRY_CAP_MS = 4000;
/** The longest wait before retrying `account_busy`. */
const BUSY_CAP_MS = 2000;
const BUSY_BASE_MS = 1000;
/** Retries of `account_busy` beyond `maxRetries`. */
const MAX_BUSY_WAITS = 20;
/** Time an extra retry leaves for the request itself, at most. */
const BUSY_RESERVE_MS = 5000;
/**
 * A 503 this late, or past half of a shorter deadline, is taken for a
 * timeout upstream: the API reports its inference deadline, 24 seconds, as
 * `503 inference_unavailable`.
 */
const SLOW_FAILURE_MS = 10_000;
/** Statuses with which a gateway refuses a request shape it doesn't know. */
const REFUSAL_STATUSES = new Set([400, 413, 422]);
const MAX_ERROR_BYTES = 16 * 1024;
/** An error body that stalls must not hold back the error itself. */
const ERROR_BODY_MS = 1000;
const RE_CHANNEL_PARAM = /^(channel|input\.\d+\.channel)$/;

export interface Deadline {
  signal: AbortSignal;
  remaining(): number;
}

/** A signal that aborts with any of `signals`, or when told to. */
export interface Scope {
  signal: AbortSignal;
  abort(): void;
  /** Stops listening to the sources. */
  release(): void;
}

export function createScope(signals: (AbortSignal | undefined)[]): Scope {
  const controller = new AbortController();
  const abort = (): void => controller.abort();
  const sources = signals.filter((s): s is AbortSignal => s !== undefined);
  for (const source of sources) {
    if (source.aborted) {
      abort();
    } else {
      source.addEventListener("abort", abort, { once: true });
    }
  }
  return {
    signal: controller.signal,
    abort,
    release: () => {
      for (const source of sources) {
        source.removeEventListener("abort", abort);
      }
    },
  };
}

/** What a failed request suggests trying instead. */
export type Recovery = "split" | "split-after-timeout" | "singly";

const recoveries = new WeakMap<object, Recovery>();

export function recoveryOf(error: unknown): Recovery | undefined {
  return error instanceof ShieldAPIError ? recoveries.get(error) : undefined;
}

/** When the attempt now in flight was sent, if one is. */
interface Flight {
  since?: number;
  timeoutMs: number;
}

const flights = new WeakMap<Deadline, Flight>();

/**
 * Runs `task` under one deadline that also ends when any of `signals`
 * aborts. Listeners are attached before this returns.
 */
export async function withDeadline<T>(
  timeoutMs: number,
  signals: (AbortSignal | undefined)[],
  task: (deadline: Deadline) => Promise<T>
): Promise<T> {
  const scope = createScope(signals);
  const { signal } = scope;
  let timedOut = false;
  const ends = monotonicNow() + timeoutMs;
  const timeout = setTimeout(() => {
    timedOut = true;
    scope.abort();
  }, timeoutMs);
  const deadline: Deadline = {
    signal,
    remaining: () => ends - monotonicNow(),
  };
  const flight: Flight = { timeoutMs };
  flights.set(deadline, flight);
  try {
    if (signal.aborted) {
      throw abortedError();
    }
    const value = await task(deadline);
    if (signal.aborted) {
      throw abortedError();
    }
    return value;
  } catch (error) {
    if (signal.aborted) {
      throw timedOut ? expired(flight) : abortedError();
    }
    if (error instanceof ShieldAPIError) {
      throw error;
    }
    // Transport exceptions can include request headers or input text.
    throw new ShieldAPIError(
      "Shield could not reach the detection service.",
      "SHIELD_NETWORK_ERROR"
    );
  } finally {
    clearTimeout(timeout);
    scope.release();
  }
}

function expired({ since, timeoutMs }: Flight): ShieldAPIError {
  const error = timeoutError();
  // Only time spent waiting for an answer says the request was too large.
  if (since !== undefined && monotonicNow() - since >= timeoutMs / 2) {
    recoveries.set(error, "split-after-timeout");
  }
  return error;
}

/** `promise`, or an abort error as soon as `signal` aborts. */
export function untilAborted<T>(
  promise: Promise<T>,
  signal: AbortSignal | undefined
): Promise<T> {
  if (!signal) {
    return promise;
  }
  return new Promise<T>((resolve, reject) => {
    const abort = (): void => reject(abortedError());
    if (signal.aborted) {
      abort();
    } else {
      signal.addEventListener("abort", abort, { once: true });
    }
    promise.then(resolve, reject).finally(() => {
      signal.removeEventListener("abort", abort);
    });
  });
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const abort = (): void => {
      clearTimeout(timer);
      reject(abortedError());
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, ms);
    if (signal.aborted) {
      abort();
    } else {
      signal.addEventListener("abort", abort, { once: true });
    }
  });
}

function discard(target: { cancel(): Promise<void> } | null | undefined): void {
  try {
    target?.cancel().catch(() => undefined);
  } catch {
    // Closing an error response cannot replace its sanitized public error.
  }
}

function header(response: Response, name: string): string | null {
  return typeof response.headers?.get === "function"
    ? response.headers.get(name)
    : null;
}

async function readBounded(
  reader: ReadableStreamDefaultReader<Uint8Array>
): Promise<string> {
  const decoder = new TextDecoder();
  let text = "";
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      return text + decoder.decode();
    }
    bytes += value.byteLength;
    if (bytes > MAX_ERROR_BYTES) {
      return "";
    }
    text += decoder.decode(value, { stream: true });
  }
}

interface ServerError {
  code?: string;
  param?: unknown;
}

/** The `error` object of a failed response, read within fixed bounds. */
async function readServerError(
  response: Response,
  deadline: Deadline
): Promise<ServerError> {
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    if (!response.body) {
      return {};
    }
    reader = response.body.getReader();
    const expired = new Promise<string>((resolve) => {
      timer = setTimeout(
        () => resolve(""),
        Math.max(0, Math.min(ERROR_BODY_MS, deadline.remaining()))
      );
    });
    const text = await untilAborted(
      Promise.race([readBounded(reader), expired]),
      deadline.signal
    );
    const body: unknown = text ? JSON.parse(text) : undefined;
    const error = record(body) ? body.error : undefined;
    return record(error)
      ? { code: serverCode(error.code), param: error.param }
      : {};
  } catch {
    return {};
  } finally {
    clearTimeout(timer);
    discard(reader);
  }
}

/**
 * The wait an `account_busy` answer deserves. Some deployments report the
 * rest of another request's lease, up to 35 seconds, although that request
 * usually ends much sooner. A long value is replaced by a short backoff.
 */
function busyDelay(attempt: number, retryAfterMs: number): number {
  if (retryAfterMs <= BUSY_CAP_MS) {
    return retryAfterMs;
  }
  const ceiling = Math.min(BUSY_CAP_MS, BUSY_BASE_MS * 2 ** attempt);
  return ceiling * 0.75 + Math.random() * (ceiling * 0.25);
}

/**
 * How long to wait before retry `attempt`, or `undefined` when that would
 * pass the deadline. A server's `Retry-After` is a floor.
 */
function retryDelay(
  attempt: number,
  { retryAfterMs, serverCode: code }: ShieldAPIError,
  remaining: number
): number | undefined {
  const ceiling = Math.min(RETRY_CAP_MS, RETRY_BASE_MS * 2 ** attempt);
  const jitter = ceiling / 2 + Math.random() * (ceiling / 2);
  let floor = retryAfterMs;
  if (floor !== undefined && code === "account_busy") {
    floor = busyDelay(attempt, floor);
  }
  const delay =
    floor === undefined ? jitter : floor + Math.random() * RETRY_BASE_MS;
  return delay < remaining ? delay : undefined;
}

/**
 * Decides whether and when to retry one request. `account_busy` means
 * another request of the same account is running, often in another process
 * that no in-process queue coordinates. Unless retries are off, it is
 * retried past `maxRetries` for as long as the deadline leaves time.
 */
function retryPolicy(maxRetries: number, timeoutMs: number) {
  let retries = 0;
  let waits = 0;
  const reserve = Math.min(BUSY_RESERVE_MS, timeoutMs / 4);
  return ({ status, failure }: Failure, remaining: number) => {
    if (!RETRY_STATUSES.has(status) || recoveries.has(failure)) {
      return;
    }
    if (retries < maxRetries) {
      return retryDelay(retries++, failure, remaining);
    }
    if (
      maxRetries === 0 ||
      failure.serverCode !== "account_busy" ||
      waits >= MAX_BUSY_WAITS
    ) {
      return;
    }
    waits++;
    const delay = Math.max(
      retryDelay(retries + waits, failure, Number.POSITIVE_INFINITY) ?? 0,
      BUSY_BASE_MS + Math.random() * (BUSY_CAP_MS - BUSY_BASE_MS)
    );
    return delay + reserve < remaining ? delay : undefined;
  };
}

export interface Transport {
  url: string;
  key: string | undefined;
  fetcher: typeof globalThis.fetch;
  maxRetries: number;
  limit: Limiter;
  /** Whether a server that refuses `channel` may be asked again without it. */
  allowDowngrade: boolean;
  /** Becomes false once a legacy server refused channels and answered without them. */
  channels: { supported: boolean };
  /** Becomes false once a legacy server refused a batch and answered single inputs. */
  batches: { supported: boolean };
  onDowngrade(): void;
  onAuthFailure(): void;
}

export interface Exchange {
  results: HostedFields[];
  /** Whether channels were in use when this exchange's answer was produced. */
  supported: boolean;
}

interface Failure {
  status: number;
  error: ServerError;
  failure: ShieldAPIError;
}

function body(
  model: string,
  items: readonly SentItem[],
  batch: boolean,
  withChannels: boolean,
  spans: boolean,
  plain: boolean
): string {
  const declared = (item: SentItem) =>
    withChannels && item.channel !== DEFAULT_SHIELD_CHANNEL
      ? { channel: item.channel }
      : {};
  const extra = spans ? { include_spans: true } : {};
  const [item] = items;
  if (batch) {
    // Gateways built before per-item channels accept only strings.
    if (
      plain &&
      (!withChannels || items.every((i) => i.channel === item.channel))
    ) {
      return JSON.stringify({
        model,
        input: items.map((i) => i.text),
        ...declared(item),
        ...extra,
      });
    }
    return JSON.stringify({
      model,
      input: items.map((i) => ({
        type: "text",
        text: i.text,
        ...declared(i),
      })),
      ...extra,
    });
  }
  return JSON.stringify({
    model,
    input: item.text,
    ...declared(item),
    ...extra,
  });
}

/** Whether a request failed because it held more work than fit its time. */
function overloaded(
  { status, error }: Failure,
  elapsed: number,
  timeoutMs: number
): boolean {
  if (status === 504) {
    return true;
  }
  return (
    status === 503 &&
    error.code !== "server_busy" &&
    elapsed >= Math.min(SLOW_FAILURE_MS, timeoutMs / 2)
  );
}

/** One POST, retried on 429 and 503 within the deadline. */
async function send<T>(
  transport: Transport,
  payload: string,
  deadline: Deadline,
  splittable: boolean,
  read: (response: Response) => Promise<T>
): Promise<{ value: T } | Failure> {
  const { url, key, fetcher, limit } = transport;
  const flight = flights.get(deadline);
  const timeoutMs = flight?.timeoutMs ?? Number.POSITIVE_INFINITY;
  const nextDelay = retryPolicy(transport.maxRetries, timeoutMs);
  for (;;) {
    const outcome = await limit(
      deadline.signal,
      async () => {
        const sent = monotonicNow();
        if (flight) {
          flight.since = sent;
        }
        const response = await fetcher(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(key ? { Authorization: `Bearer ${key}` } : {}),
          },
          body: payload,
          signal: deadline.signal,
          redirect: "manual",
          credentials: "omit",
        });
        if (response.ok) {
          return { value: await read(response) };
        }
        const elapsed = monotonicNow() - sent;
        const { status } = response;
        if (status === 401 || status === 403) {
          transport.onAuthFailure();
        }
        const retryAfterMs = parseRetryAfter(header(response, "retry-after"));
        const error = await readServerError(response, deadline);
        const failure = httpError(status, {
          serverCode: error.code,
          retryAfterMs,
          requestId: requestIdOf(header(response, "x-request-id")),
        });
        const failed = { status, error, failure };
        if (splittable && overloaded(failed, elapsed, timeoutMs)) {
          recoveries.set(failure, "split");
        }
        return failed;
      },
      Math.max(0, deadline.remaining())
    );
    if (flight) {
      flight.since = undefined;
    }
    if ("value" in outcome) {
      return outcome;
    }
    const delay = nextDelay(outcome, deadline.remaining());
    if (delay === undefined) {
      return outcome;
    }
    await sleep(delay, deadline.signal);
  }
}

/**
 * Whether a 400 says the server does not know the `channel` field. Only the
 * dedicated code with `param: "channel"` counts: a generic `invalid_request`
 * cannot tell an unknown field from any other bad input, and
 * `invalid_channel` means the server knows channels and refused the value.
 */
function rejectsChannelField({ status, error }: Failure): boolean {
  return (
    status === 400 &&
    error.code === "unsupported_parameter" &&
    typeof error.param === "string" &&
    RE_CHANNEL_PARAM.test(error.param)
  );
}

function refused(failed: Failure, singly: boolean): ShieldAPIError {
  if (singly && REFUSAL_STATUSES.has(failed.status)) {
    recoveries.set(failed.failure, "singly");
  }
  return failed.failure;
}

/**
 * Posts one moderation request. `unspecified` is the server's default, so
 * it is never sent. With `recoverable`, failures that smaller requests may
 * avoid are marked for `recoveryOf`, and a request of several items that
 * ran out of time is not sent again as it was.
 */
export async function exchange(
  transport: Transport,
  items: readonly SentItem[],
  batch: boolean,
  contract: ResponseContract,
  deadline: Deadline,
  recoverable = false
): Promise<Exchange> {
  const { channels, allowDowngrade } = transport;
  const post = (withChannels: boolean) => {
    const applied = withChannels
      ? items
      : items.map((item) => ({ ...item, channel: DEFAULT_SHIELD_CHANNEL }));
    return send(
      transport,
      body(
        contract.model,
        items,
        batch,
        withChannels,
        contract.spans,
        allowDowngrade
      ),
      deadline,
      recoverable && items.length > 1,
      async (response) => {
        let data: unknown;
        try {
          data = await response.json();
        } catch {
          throw invalidResponse();
        }
        if (deadline.signal.aborted) {
          throw abortedError();
        }
        return parseResponse(data, applied, contract, {
          requestId: requestIdOf(header(response, "x-request-id")),
          serverTiming: parseServerTiming(header(response, "server-timing")),
        });
      }
    );
  };

  const singly = recoverable && batch && allowDowngrade;
  const supported = channels.supported;
  const declared =
    supported && items.some((i) => i.channel !== DEFAULT_SHIELD_CHANNEL);
  const first = await post(declared);
  if ("value" in first) {
    return { results: first.value, supported };
  }
  if (!(declared && allowDowngrade && rejectsChannelField(first))) {
    throw refused(first, singly);
  }
  const second = await post(false);
  if (!("value" in second)) {
    throw refused(second, singly);
  }
  // Stop sending channels only once the request without one succeeded.
  if (channels.supported) {
    channels.supported = false;
    transport.onDowngrade();
  }
  return { results: second.value, supported: false };
}
