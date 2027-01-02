/** Validation of the hosted moderation API's responses and errors. */

import {
  isShieldChannel,
  SHIELD_CHANNELS,
  type ShieldChannel,
} from "./channels";
import { ShieldError } from "./errors";
import {
  flaggedRisk,
  type HostedCoverage,
  type HostedFields,
  type HostedShieldDetails,
  type HostedSpan,
  type HostedSpanCoverage,
  markSkipped,
} from "./hosted-result";
import { isCount, isProbability, isJsonObject as record } from "./type-guards";

export interface ShieldAPIErrorDetails {
  serverCode?: string;
  retryAfterMs?: number;
  requestId?: string;
}

/** Request failures never become a clean detection result. */
export class ShieldAPIError extends ShieldError {
  readonly status?: number;
  /** The server's own `error.code`, such as `account_busy`, when it sent one. */
  readonly serverCode?: string;
  /** How long the server asked clients to wait, from `Retry-After`. */
  readonly retryAfterMs?: number;
  /** The server's request ID, for support requests. */
  readonly requestId?: string;

  constructor(
    message: string,
    code: string,
    status?: number,
    details: ShieldAPIErrorDetails = {}
  ) {
    super(message, code);
    this.name = "ShieldAPIError";
    this.status = status;
    if (details.serverCode !== undefined) {
      this.serverCode = details.serverCode;
    }
    if (details.retryAfterMs !== undefined) {
      this.retryAfterMs = details.retryAfterMs;
    }
    if (details.requestId !== undefined) {
      this.requestId = details.requestId;
    }
  }
}

export function configurationError(message: string): ShieldAPIError {
  return new ShieldAPIError(message, "SHIELD_INVALID_CONFIGURATION");
}

export function invalidResponse(): ShieldAPIError {
  return new ShieldAPIError(
    "Shield returned an invalid detection response.",
    "SHIELD_INVALID_RESPONSE"
  );
}

export function abortedError(): ShieldAPIError {
  return new ShieldAPIError("Shield detection was canceled.", "SHIELD_ABORTED");
}

export function timeoutError(): ShieldAPIError {
  return new ShieldAPIError("Shield detection timed out.", "SHIELD_TIMEOUT");
}

export function incompleteCoverageError(): ShieldAPIError {
  return new ShieldAPIError(
    "Shield did not confirm full input coverage.",
    "SHIELD_INCOMPLETE_COVERAGE"
  );
}

export function checkChannel(channel: unknown): ShieldChannel {
  if (!isShieldChannel(channel)) {
    throw configurationError(
      `Shield channel must be one of: ${SHIELD_CHANNELS.join(", ")}.`
    );
  }
  return channel;
}

const HTTP_ERRORS: Record<number, [string, string]> = {
  401: ["Shield rejected the API key.", "SHIELD_UNAUTHORIZED"],
  403: [
    "Shield access requires the appropriate plan and research consent.",
    "SHIELD_FORBIDDEN",
  ],
  413: ["The input exceeds Shield's request limit.", "SHIELD_INPUT_TOO_LARGE"],
  429: ["Shield's request limit was reached.", "SHIELD_RATE_LIMITED"],
};

export function httpError(
  status: number,
  details: ShieldAPIErrorDetails
): ShieldAPIError {
  const [message, code] = HTTP_ERRORS[status] ?? [
    "Shield could not complete the detection request.",
    "SHIELD_HTTP_ERROR",
  ];
  return new ShieldAPIError(message, code, status, details);
}

// Only identifier-shaped values leave an error response, so a server or
// proxy can't put input text or credentials into an error.
const RE_SERVER_CODE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const RE_REQUEST_ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const RE_TIMING_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
const RE_SECONDS = /^\d+(\.\d+)?$/;
const MAX_TIMINGS = 16;

export function serverCode(value: unknown): string | undefined {
  return typeof value === "string" && RE_SERVER_CODE.test(value)
    ? value
    : undefined;
}

export function requestIdOf(value: unknown): string | undefined {
  return typeof value === "string" && RE_REQUEST_ID.test(value)
    ? value
    : undefined;
}

/** `Retry-After` in milliseconds, from seconds or an HTTP date. */
export function parseRetryAfter(value: string | null): number | undefined {
  const text = value?.trim();
  if (!text) {
    return;
  }
  if (RE_SECONDS.test(text)) {
    return Number(text) * 1000;
  }
  const date = Date.parse(text);
  return Number.isNaN(date) ? undefined : Math.max(0, date - Date.now());
}

/** Durations in milliseconds by stage, from a `Server-Timing` header. */
export function parseServerTiming(
  value: string | null
): Record<string, number> | undefined {
  if (!value) {
    return;
  }
  const timings: Record<string, number> = {};
  let count = 0;
  for (const entry of value.split(",").slice(0, MAX_TIMINGS)) {
    const [name, ...params] = entry.split(";").map((p) => p.trim());
    const duration = params.find((p) => p.toLowerCase().startsWith("dur="));
    const ms = duration?.slice(4).replace(/"/g, "");
    if (RE_TIMING_NAME.test(name) && name !== "__proto__" && ms) {
      const parsed = Number(ms);
      if (Number.isFinite(parsed) && parsed >= 0) {
        timings[name] = parsed;
        count++;
      }
    }
  }
  return count > 0 ? timings : undefined;
}

function parseCoverage(value: unknown): HostedCoverage | undefined {
  if (value === undefined) {
    return;
  }
  if (
    !record(value) ||
    typeof value.truncated !== "boolean" ||
    typeof value.windows !== "number" ||
    !Number.isSafeInteger(value.windows) ||
    value.windows < 1 ||
    typeof value.max_windows !== "number" ||
    !Number.isSafeInteger(value.max_windows) ||
    value.max_windows < 1 ||
    value.windows > value.max_windows
  ) {
    throw invalidResponse();
  }
  return {
    truncated: value.truncated,
    windows: value.windows,
    max_windows: value.max_windows,
  };
}

/** The channel and threshold the server states, checked against what was sent. */
function parseChannel(
  shield: Record<string, unknown>,
  sent: ShieldChannel
): { channel?: ShieldChannel; threshold?: number } {
  const { channel, threshold } = shield;
  if (channel === undefined && threshold === undefined) {
    return {};
  }
  if (
    !(isShieldChannel(channel) && isProbability(threshold)) ||
    channel !== sent
  ) {
    throw invalidResponse();
  }
  return { channel, threshold };
}

/** An opaque revision. Gateways that send `null` or `""` have none. */
function parseRevision(value: unknown): string | undefined {
  if (value === undefined || value === null) {
    return;
  }
  if (typeof value !== "string" || value.length > 256) {
    throw invalidResponse();
  }
  return value.trim() ? value : undefined;
}

const MAX_SPANS = 64;
const MAX_SPAN_SEGMENTS = 64;

function parseSpan(value: unknown, input: string): HostedSpan | undefined {
  if (!record(value)) {
    return;
  }
  const { start, end, text, source, score } = value;
  const inRange = isCount(start) && isCount(end) && start < end;
  if (
    !(inRange && end <= input.length && isProbability(score)) ||
    (source !== "model" && source !== "rule") ||
    typeof text !== "string" ||
    !text ||
    !input.slice(start, end).startsWith(text)
  ) {
    return;
  }
  return { start, end, text, source, score };
}

function parseSpanCoverage(value: unknown): HostedSpanCoverage | undefined {
  if (
    !record(value) ||
    typeof value.truncated !== "boolean" ||
    !isCount(value.segments) ||
    !isCount(value.max_segments) ||
    value.max_segments < 1 ||
    value.segments > value.max_segments
  ) {
    return;
  }
  return {
    truncated: value.truncated,
    segments: value.segments,
    max_segments: value.max_segments,
  };
}

type SpanFields = Pick<
  HostedShieldDetails,
  "spans" | "span_coverage" | "span_error"
>;

/** Spans explain a verdict. Malformed ones are dropped and never change it. */
function parseSpans(
  shield: Record<string, unknown>,
  input: string
): SpanFields {
  const coverage = parseSpanCoverage(shield.span_coverage);
  const unavailable: SpanFields = {
    spans: [],
    span_coverage: coverage ?? {
      truncated: false,
      segments: 0,
      max_segments: MAX_SPAN_SEGMENTS,
    },
    span_error: true,
  };
  if (
    !Array.isArray(shield.spans) ||
    shield.spans.length > MAX_SPANS ||
    shield.span_error === true
  ) {
    return unavailable;
  }
  const spans: HostedSpan[] = [];
  for (const value of shield.spans) {
    const span = parseSpan(value, input);
    if (!span) {
      return unavailable;
    }
    spans.push(span);
  }
  return {
    spans,
    ...(coverage ? { span_coverage: coverage } : {}),
    span_error: false,
  };
}

export interface ResponseContract {
  model: string;
  /** Scores are rescaled so that every channel decides at 0.5. */
  rescaled: boolean;
  spans: boolean;
}

export interface SentItem {
  text: string;
  channel: ShieldChannel;
}

type Envelope = Pick<
  HostedFields,
  "model_revision" | "requestId" | "serverTiming"
>;

function verdict(
  model: string,
  flagged: boolean,
  score: number,
  shield: HostedShieldDetails,
  envelope: Envelope = {}
): HostedFields {
  return {
    model,
    ...envelope,
    detected: flagged,
    flagged,
    score,
    risk: flagged ? flaggedRisk(score) : "none",
    matches: flagged
      ? [{ category: "prompt_injection", pattern: model, confidence: score }]
      : [],
    categories: { prompt_injection: flagged },
    category_scores: { prompt_injection: score },
    shield,
  };
}

/** The verdict for blank input, which the API refuses and which holds no instruction. */
export function blankResult(model: string): HostedFields {
  return markSkipped(
    verdict(model, false, 0, { model_score: 0, rules: false })
  );
}

function parseItem(
  result: unknown,
  item: SentItem,
  contract: ResponseContract,
  envelope: Envelope
): HostedFields {
  if (!record(result)) {
    throw invalidResponse();
  }
  const { flagged, categories, category_scores: scores, shield } = result;
  if (
    typeof flagged !== "boolean" ||
    !record(categories) ||
    categories.prompt_injection !== flagged ||
    !record(scores) ||
    !isProbability(scores.prompt_injection) ||
    !record(shield) ||
    !isProbability(shield.model_score) ||
    typeof shield.rules !== "boolean"
  ) {
    throw invalidResponse();
  }
  const applied = parseChannel(shield, item.channel);
  // Servers without channel support decide every input at 0.5.
  const threshold = applied.threshold ?? 0.5;
  const modelFlagged = shield.rules || shield.model_score >= threshold;
  if (
    flagged !== scores.prompt_injection >= threshold ||
    (!flagged && modelFlagged)
  ) {
    throw invalidResponse();
  }
  const coverage = parseCoverage(shield.coverage);
  if (
    contract.rescaled &&
    (!coverage || applied.threshold !== 0.5 || flagged !== modelFlagged)
  ) {
    throw invalidResponse();
  }
  return verdict(
    contract.model,
    flagged,
    scores.prompt_injection,
    {
      model_score: shield.model_score,
      rules: shield.rules,
      ...(coverage ? { coverage } : {}),
      ...applied,
      ...(contract.spans ? parseSpans(shield, item.text) : {}),
    },
    envelope
  );
}

export function parseResponse(
  value: unknown,
  items: readonly SentItem[],
  contract: ResponseContract,
  headers: { requestId?: string; serverTiming?: Record<string, number> }
): HostedFields[] {
  if (
    !record(value) ||
    value.model !== contract.model ||
    !Array.isArray(value.results) ||
    value.results.length !== items.length
  ) {
    throw invalidResponse();
  }
  const revision = parseRevision(value.model_revision);
  // The header carries the ID that errors and the dashboard use.
  const requestId = headers.requestId ?? requestIdOf(value.id);
  const envelope: Envelope = {
    ...(revision === undefined ? {} : { model_revision: revision }),
    ...(requestId === undefined ? {} : { requestId }),
    ...(headers.serverTiming ? { serverTiming: headers.serverTiming } : {}),
  };
  const results: unknown[] = value.results;
  return items.map((item, i) =>
    parseItem(results[i], item, contract, envelope)
  );
}
