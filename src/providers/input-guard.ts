/** Injection checks on user input and tool results, shared by every wrapper. */

import type { ShieldChannel } from "../channels";
import {
  type DetectOptions,
  type DetectResult,
  detect,
  inputPieces,
  mergeDetectResults,
  type SlowItem,
  slowDetection,
  slowDetectionSettled,
  withExactChannel,
} from "../detect";
import {
  cloneResult,
  compactKey,
  createDetectionCache,
  MAX_CACHED_TEXT,
} from "../detection-cache";
import {
  detectorChannel,
  hostedHooks,
  limitOf,
  markLimit,
} from "../detector-hooks";
import {
  InjectionDetectedError,
  type InjectionSource,
  ShieldError,
} from "../errors";
import { isHostedResult, wasSkipped } from "../hosted-result";
import { isBlank } from "../text-input";
import { isRecord } from "../type-guards";
import type { ShieldHistoryOptions, ShieldProviderOptions } from "./guard";
import {
  abortReason,
  channelRules,
  configError,
  joinParts,
  ruleChannel,
  type ScanPart,
  type ScanUnit,
  type ShieldContentKind,
  type ShieldFileLoader,
} from "./input-scan";

export type IncompleteCoveragePolicy = "allow" | "warn" | "block" | "throw";

const COVERAGE_POLICIES: readonly string[] = [
  "allow",
  "warn",
  "block",
  "throw",
];

export interface InputGuard {
  /** Whether tool results are checked. */
  readonly tool: boolean;
  /** Whether system prompts are checked. */
  readonly system: boolean;
  /** Whether flagged history is redacted. */
  readonly redact: boolean;
  /** Whether referenced files may be loaded. */
  readonly loadsFiles: boolean;
  /** `scan` for wrappers that can't wait. */
  scanSync(units: ScanUnit[]): void;
  /**
   * Returns the verdict for one unit instead of throwing, whatever
   * `onDetection` is. An injection is still reported to
   * `onInjectionDetected`. `undefined` when the unit has no text or
   * detection is off for it.
   */
  inspectUnit(
    unit: ScanUnit,
    signal?: AbortSignal
  ): Promise<{ result: DetectResult; channel: ShieldChannel } | undefined>;
  /** Applies `onIncompleteCoverage` to a result from elsewhere. */
  enforceCoverage(result: DetectResult, source: InjectionSource): DetectResult;
  /**
   * The checks of one request. Never share a scope between requests.
   * `serial` waits for every verdict even with `parallelDetection`. When
   * `signal` aborts during `scan` or `settle`, the error is the one
   * `abortError` builds, or the signal's reason.
   */
  begin(
    signal?: AbortSignal,
    serial?: boolean,
    abortError?: (signal: AbortSignal) => unknown
  ): InputScope;
}

/**
 * The checks of one request. Without `parallelDetection`, `scan` waits for
 * each verdict and `settle` does nothing. With it, `scan` reports what the
 * fast check finds right away and starts `escalate` without waiting for it;
 * `settle` waits for every verdict it started, in order, and reports them
 * the same way.
 */
export interface InputScope {
  /** Whether a verdict `scan` started has not settled cleanly yet. */
  readonly pending: boolean;
  /**
   * Checks every unit of the request in order, redacting flagged history
   * when that is on. Hosted checks share batched requests.
   */
  scan(units: ScanUnit[]): Promise<void>;
  /** Fetches hosted verdicts for `units` together, ahead of `inspectUnit`. */
  prefetch(units: ScanUnit[]): void;
  inspectUnit: (
    unit: ScanUnit
  ) => Promise<{ result: DetectResult; channel: ShieldChannel } | undefined>;
  /**
   * Waits for the verdicts `scan` started and reports them: throws
   * `InjectionDetectedError` unless `onDetection` is "warn", or the error a
   * detector threw. Calling it again returns the same result.
   */
  settle(): Promise<void>;
}

const noop = (): void => undefined;

/** Whether `detectAsync` can give a different result than `detect`. */
function hasAsyncDetector(options: DetectOptions): boolean {
  return Boolean(options.secondaryDetector || options.escalate);
}

/**
 * `detect` over all of `text`, past `maxInputLength`, and the verdict of
 * `secondaryDetector` or `escalate` when one runs (see `slowDetection`).
 */
function detectWhole(
  text: string,
  options: DetectOptions
): { result: DetectResult; slow: Promise<DetectResult> | undefined } {
  const pieces = inputPieces(text, options);
  const results = pieces.map((piece) => detect(piece, options));
  const slows = pieces.map((piece, i) =>
    slowDetection(piece, results[i], options)
  );
  const result = mergeDetectResults(results);
  if (slows.every((slow) => slow === undefined)) {
    return { result, slow: undefined };
  }
  const slow = Promise.all(slows.map((s, i) => s ?? results[i])).then(
    mergeDetectResults
  );
  return { result, slow };
}

interface SourceOptions {
  options: DetectOptions;
  /** The channel the caller configured for this source. */
  configured?: ShieldChannel;
  /** Options for attachments, when they differ. */
  attachment?: DetectOptions;
}

function sourceOptions(
  options: DetectOptions,
  configured: ShieldChannel | undefined,
  fallback: ShieldChannel
): SourceOptions {
  const resolved = { ...options, channel: configured ?? fallback };
  return {
    options: resolved,
    configured,
    attachment: attachmentOptions(resolved),
  };
}

function toolDetectOptions(
  options: ShieldProviderOptions
): SourceOptions | null {
  const { scanToolResults } = options;
  if (scanToolResults === false) {
    return null;
  }
  if (typeof scanToolResults === "object") {
    return sourceOptions(
      scanToolResults,
      scanToolResults.channel,
      "tool_result"
    );
  }
  // The user-message options' channel describes user messages, not tool
  // output. A channel set on a hosted detector covers all it checks.
  const shared = options.detect || {};
  return sourceOptions(shared, detectorChannel(shared), "tool_result");
}

function userDetectOptions(
  options: ShieldProviderOptions
): SourceOptions | null {
  if (options.detect === false) {
    return null;
  }
  const detectOptions = options.detect || {};
  return sourceOptions(detectOptions, detectOptions.channel, "user");
}

function systemDetectOptions(
  options: ShieldProviderOptions
): SourceOptions | null {
  const { scanSystemPrompt, scanToolResults } = options;
  if (scanSystemPrompt === undefined || scanSystemPrompt === false) {
    return null;
  }
  if (scanSystemPrompt !== true) {
    throw configError("scanSystemPrompt must be a boolean.");
  }
  const borrowed =
    options.detect ||
    (typeof scanToolResults === "object" ? scanToolResults : {});
  return sourceOptions(borrowed, "system_prompt", "system_prompt");
}

function validatePolicies(options: ShieldHistoryOptions): {
  redact: boolean;
  coverage: IncompleteCoveragePolicy;
} {
  const { onFlaggedHistory, onIncompleteCoverage, loadFileText } = options;
  if (
    onFlaggedHistory !== undefined &&
    onFlaggedHistory !== "throw" &&
    onFlaggedHistory !== "redact"
  ) {
    throw configError('onFlaggedHistory must be "throw" or "redact".');
  }
  const redact = onFlaggedHistory === "redact";
  if (redact && options.onDetection === "warn") {
    throw configError(
      'onFlaggedHistory: "redact" cannot be combined with onDetection: "warn".'
    );
  }
  if (
    onIncompleteCoverage !== undefined &&
    !COVERAGE_POLICIES.includes(onIncompleteCoverage)
  ) {
    throw configError(
      `onIncompleteCoverage must be one of: ${COVERAGE_POLICIES.join(", ")}.`
    );
  }
  if (loadFileText !== undefined && typeof loadFileText !== "function") {
    throw configError("loadFileText must be a function.");
  }
  return { redact, coverage: onIncompleteCoverage ?? "allow" };
}

/** Refuses redaction in integrations that can't rewrite what they check. */
export function refuseRedaction(options: object, name: string): void {
  const { onFlaggedHistory } = options as ShieldHistoryOptions;
  if (onFlaggedHistory !== undefined && onFlaggedHistory !== "throw") {
    throw configError(
      `${name} cannot rewrite its input, so onFlaggedHistory: ${JSON.stringify(onFlaggedHistory)} is not supported.`
    );
  }
}

export function injectionError(
  result: DetectResult,
  source: InjectionSource,
  channel?: ShieldChannel
): InjectionDetectedError {
  const applied = isHostedResult(result) ? result.shield.channel : undefined;
  return new InjectionDetectedError(
    result.risk,
    result.matches.map((m) => m.category),
    source,
    { channel: applied ?? channel, score: result.score }
  );
}

function isIncomplete(result: DetectResult): boolean {
  return (
    !result.detected &&
    isHostedResult(result) &&
    !wasSkipped(result) &&
    result.shield.coverage?.truncated === true
  );
}

function coveragePolicy(
  coverage: IncompleteCoveragePolicy,
  warn: ShieldProviderOptions["onCoverageWarning"]
): InputGuard["enforceCoverage"] {
  return (result, source) => {
    if (coverage === "allow" || !isIncomplete(result)) {
      return result;
    }
    if (coverage === "throw") {
      throw new ShieldError(
        "Shield did not confirm full input coverage.",
        "SHIELD_INCOMPLETE_COVERAGE"
      );
    }
    if (coverage === "warn") {
      if (warn) {
        warn(cloneResult(result), source);
      } else {
        console.warn(
          `ZeroLeaks Shield checked only part of a ${source} input (incomplete coverage).`
        );
      }
      return result;
    }
    return {
      ...result,
      detected: true,
      risk: "medium",
      matches: [
        {
          category: "incomplete_coverage",
          pattern: "incomplete_coverage",
          confidence: 1,
        },
      ],
    };
  };
}

/** One text to check, with everything resolved. */
interface Job {
  unit: ScanUnit;
  parts: ScanPart[];
  text: string;
  source: InjectionSource;
  channel: ShieldChannel;
  options: DetectOptions;
}

type Prefetched = Map<string, Promise<DetectResult>>;

const jobKey = (job: Job, text = job.text): string => {
  const limit = limitOf(job.options);
  const cut = limit !== undefined && text.length > limit ? ":cut" : "";
  return `${job.unit.kind === "system_prompt" ? "system" : job.source}${cut}\0${job.channel}\0${text}`;
};

async function withFiles(
  units: ScanUnit[],
  loadFile: ShieldFileLoader | undefined,
  enabled: (unit: ScanUnit) => boolean
): Promise<ScanUnit[]> {
  if (!loadFile) {
    return units;
  }
  const loaded: ScanUnit[] = [];
  for (const unit of units) {
    if (!(unit.file && enabled(unit))) {
      loaded.push(unit);
      continue;
    }
    const text = await loadFile(unit.file);
    const [template] = unit.parts;
    loaded.push(
      typeof text === "string" && text
        ? {
            ...unit,
            parts: [
              {
                ...template,
                attachment: false,
                part: unit.file.part,
                text: template?.text ? `${template.text}\n${text}` : text,
              },
            ],
          }
        : unit
    );
  }
  return loaded;
}

/** A signal of its own that aborts with any of its sources. */
interface Follower {
  readonly signal: AbortSignal;
  abort(): void;
  attach(): void;
  detach(): void;
}

/** Follows `sources` without `AbortSignal.any`, which Node 18 lacks. */
function follower(sources: AbortSignal[]): Follower {
  const controller = new AbortController();
  const listeners = sources.map(
    (source) => () => controller.abort((source as { reason?: unknown }).reason)
  );
  const sync = (): void => {
    for (const [i, source] of sources.entries()) {
      if (source.aborted) {
        listeners[i]();
      }
    }
  };
  const detach = (): void => {
    for (const [i, source] of sources.entries()) {
      source.removeEventListener?.("abort", listeners[i]);
    }
  };
  sync();
  return {
    signal: controller.signal,
    abort() {
      detach();
      controller.abort();
    },
    attach() {
      sync();
      if (controller.signal.aborted) {
        return;
      }
      for (const [i, source] of sources.entries()) {
        source.addEventListener("abort", listeners[i], { once: true });
      }
    },
    detach,
  };
}

function isSignal(value: unknown): value is AbortSignal {
  return (
    isRecord(value) &&
    typeof value.addEventListener === "function" &&
    typeof value.removeEventListener === "function"
  );
}

/** The signals of one scope. */
interface Signals {
  /** A signal that aborts with the configured one or the request's. */
  combine(configured: AbortSignal | undefined): AbortSignal | undefined;
  /** A signal for prefetched work, which `cancel` aborts. */
  cancellable(source: AbortSignal | undefined): AbortSignal;
  cancel(): void;
  /**
   * Listens to the sources until the returned function is called. Sources
   * may live as long as the process, so nothing listens in between.
   */
  hold(): () => void;
}

function scopeSignals(request: AbortSignal | undefined): Signals {
  const combined = new Map<AbortSignal, Follower>();
  const pending = new Set<Follower>();
  let holds = 0;
  const all = (): Follower[] => [...combined.values(), ...pending];
  const add = (sources: AbortSignal[]): Follower => {
    const link = follower(sources);
    if (holds > 0) {
      link.attach();
    }
    return link;
  };
  return {
    combine(configured) {
      if (!(request && isSignal(configured)) || configured === request) {
        return request;
      }
      let link = combined.get(configured);
      if (!link) {
        link = add([request, configured]);
        combined.set(configured, link);
      }
      return link.signal;
    },
    cancellable(source) {
      const link = add(isSignal(source) ? [source] : []);
      pending.add(link);
      return link.signal;
    },
    cancel() {
      for (const link of pending) {
        link.abort();
      }
      pending.clear();
    },
    hold() {
      if (holds++ === 0) {
        for (const link of all()) {
          link.attach();
        }
      }
      let held = true;
      return () => {
        if (!held) {
          return;
        }
        held = false;
        if (--holds === 0) {
          for (const link of all()) {
            link.detach();
          }
        }
      };
    },
  };
}

/** Calls `release` once every promise in `work` has settled. */
function releaseAfter(work: Promise<unknown>[], release: () => void): void {
  if (work.length === 0) {
    release();
    return;
  }
  Promise.allSettled(work).then(release, release);
}

function jobOptions(
  options: DetectOptions,
  channel: ShieldChannel,
  signal: AbortSignal | undefined
): DetectOptions {
  let resolved = options;
  if (signal) {
    resolved = { ...options, channel, signal };
  } else if (channel !== options.channel) {
    resolved = { ...options, channel };
  }
  // The guard applied the detector's own channel already, so the channel
  // it resolved is final, `unspecified` included.
  return withExactChannel(resolved);
}

/** `result` without the passages hosted spans quote. */
function withoutSpanText(result: DetectResult): DetectResult {
  const { shield } = result as { shield?: unknown };
  if (!(isRecord(shield) && Array.isArray(shield.spans))) {
    return result;
  }
  const spans = shield.spans.map((span: unknown) => {
    if (!isRecord(span)) {
      return span;
    }
    const { text: _text, ...rest } = span;
    return rest;
  });
  return { ...result, shield: { ...shield, spans } } as DetectResult;
}

/** The checks one scope fetched ahead. */
interface Prefetch {
  results: Prefetched;
  signals: Signals;
}

/** Stops prefetched work nobody will wait for. */
function cancelPrefetch({ results, signals }: Prefetch): void {
  signals.cancel();
  results.clear();
}

/**
 * Starts hosted verdicts for several texts in shared requests. Each verdict
 * settles on its own, so a later failure can't hide an earlier detection.
 */
function prefetch(
  wanted: { job: Job; text: string }[],
  { results, signals }: Prefetch
): void {
  const keys: string[] = [];
  const items: SlowItem[] = [];
  const seen = new Set<string>();
  for (const { job, text } of wanted) {
    const { options: detectOptions } = job;
    if (
      !hostedHooks(detectOptions) ||
      detectOptions.maxInputLength !== undefined ||
      isBlank(text)
    ) {
      continue;
    }
    const key = jobKey(job, text);
    if (seen.has(key) || results.has(key)) {
      continue;
    }
    seen.add(key);
    keys.push(key);
    items.push({
      input: text,
      result: detect(text, detectOptions),
      options: detectOptions,
    });
  }
  if (items.length < 2) {
    return;
  }
  // One signal per source, so items that shared a signal still share one.
  const bySource = new Map<AbortSignal | undefined, AbortSignal>();
  const byOptions = new Map<DetectOptions, DetectOptions>();
  const cancellable = (options: DetectOptions): DetectOptions => {
    let own = byOptions.get(options);
    if (!own) {
      let signal = bySource.get(options.signal);
      if (!signal) {
        signal = signals.cancellable(options.signal);
        bySource.set(options.signal, signal);
      }
      // Marked again in case copying the options drops the mark.
      own = withExactChannel({ ...options, signal });
      byOptions.set(options, own);
    }
    return own;
  };
  const settled = slowDetectionSettled(
    items.map((item) => ({ ...item, options: cancellable(item.options) }))
  );
  for (const [i, key] of keys.entries()) {
    settled[i].catch(noop);
    results.set(key, settled[i]);
  }
  releaseAfter(settled, signals.hold());
}

const whole = (jobs: Job[]) => jobs.map((job) => ({ job, text: job.text }));

/** The most text of one attachment a hosted detector checks: one request. */
const MAX_HOSTED_ATTACHMENT = 200_000;

/**
 * How attachments are checked when that differs from `options`. The
 * built-in classifier flags many ordinary documents and source files, so
 * local checks use pattern rules unless the caller configured detection.
 * Files can be tens of megabytes, so hosted checks read a bounded amount.
 */
function attachmentOptions(options: DetectOptions): DetectOptions | undefined {
  const hooks = hostedHooks(options);
  if (hooks) {
    return hooks.limitsInput === true
      ? markLimit(options, MAX_HOSTED_ATTACHMENT)
      : undefined;
  }
  // "permissive" asks for fewer detections, so it doesn't turn more on.
  const configured =
    hasAsyncDetector(options) ||
    options.classifier !== undefined ||
    options.sensitivity === "strict" ||
    options.sensitivity === "balanced" ||
    options.includeCategories?.includes("classifier") === true;
  return configured ? undefined : { ...options, classifier: false };
}

interface Group {
  channel: ShieldChannel;
  parts: ScanPart[];
  options: DetectOptions;
}

/** The options attachments among `parts` are checked with, when they differ. */
function apartOptions(
  parts: ScanPart[],
  { attachment }: SourceOptions
): DetectOptions | undefined {
  const limit = attachment && limitOf(attachment);
  if (limit === undefined) {
    return attachment;
  }
  // Hosted checks treat attachments apart only when they exceed the limit.
  let total = -1;
  for (const part of parts) {
    total += part.text.length + 1;
  }
  return total > limit ? attachment : undefined;
}

function groupParts(
  parts: ScanPart[],
  from: SourceOptions,
  channelOf: (part: ScanPart) => ShieldChannel
): Group[] {
  const groups = new Map<string, Group>();
  const apart = apartOptions(parts, from);
  for (const part of parts) {
    if (!part.text) {
      continue;
    }
    const channel = channelOf(part);
    const own = part.attachment && apart ? apart : undefined;
    const key = own ? `${channel}:attachment` : channel;
    const group = groups.get(key);
    if (group) {
      group.parts.push(part);
    } else {
      groups.set(key, { channel, parts: [part], options: own ?? from.options });
    }
  }
  return [...groups.values()];
}

/**
 * Detection is deterministic for fixed options, and agent loops resend the
 * whole history every turn, so results for texts up to 64KB are cached.
 * Custom async detectors may be stateful. Hosted detectors reuse verdicts
 * only when their `cacheTtlMs` asks for it.
 */
export function createInputGuard(options: ShieldHistoryOptions): InputGuard {
  const { redact, coverage } = validatePolicies(options);
  const rules = channelRules(options);
  const loadFile = options.loadFileText;
  const byUser = userDetectOptions(options);
  const byTool = toolDetectOptions(options);
  const bySystem = systemDetectOptions(options);
  const blocking = (options.onDetection ?? "block") === "block";
  const cache = createDetectionCache<DetectResult>();

  const optionsFor = (
    source: InjectionSource,
    kind?: ShieldContentKind
  ): SourceOptions | null => {
    if (kind === "system_prompt") {
      return bySystem;
    }
    return source === "user" ? byUser : byTool;
  };

  const baseChannel = (unit: ScanUnit, from: SourceOptions): ShieldChannel =>
    unit.fixedChannel ??
    from.configured ??
    (from.options.channel as ShieldChannel);

  const channelFor = (
    unit: ScanUnit,
    from: SourceOptions,
    part: ScanPart
  ): ShieldChannel => {
    const channel = baseChannel(unit, from);
    if (!rules) {
      return channel;
    }
    return ruleChannel(rules, {
      source: unit.source,
      kind: unit.kind,
      channel,
      text: part.text,
      toolName: unit.toolName,
      partType: part.partType,
      index: unit.index,
      part: part.part,
    });
  };

  /** Units split so that each job's text shares one channel. */
  const plan = (units: ScanUnit[], signals?: Signals): Job[] => {
    const jobs: Job[] = [];
    for (const unit of units) {
      const from = optionsFor(unit.source, unit.kind);
      if (!from || unit.parts.length === 0) {
        continue;
      }
      const groups = groupParts(unit.parts, from, (part) =>
        channelFor(unit, from, part)
      );
      for (const { channel, parts, options: using } of groups) {
        const text = joinParts(parts, unit.separator);
        if (!text || (isBlank(text) && hostedHooks(using))) {
          continue;
        }
        jobs.push({
          unit,
          parts,
          text,
          source: unit.source,
          channel,
          options: jobOptions(using, channel, signals?.combine(using.signal)),
        });
      }
    }
    return jobs;
  };

  const notify = (result: DetectResult, source: InjectionSource): void => {
    // The callback gets a copy, so it can't change the verdict acted on.
    options.onInjectionDetected?.(cloneResult(result), source);
  };

  const enforceCoverage = coveragePolicy(coverage, options.onCoverageWarning);

  const report = (result: DetectResult, job: Job): void => {
    const verdict = enforceCoverage(result, job.source);
    if (!verdict.detected) {
      return;
    }
    const error = blocking
      ? injectionError(verdict, job.source, job.channel)
      : undefined;
    notify(verdict, job.source);
    if (error) {
      throw error;
    }
  };

  const detectSync = (job: Job, text = job.text): DetectResult => {
    const kind = job.unit.kind === "system_prompt" ? "system" : job.source;
    const rulesOnly = job.options.classifier === false ? ":rules" : "";
    const key =
      hasAsyncDetector(job.options) || text.length > MAX_CACHED_TEXT
        ? undefined
        : compactKey(`${kind}${rulesOnly}:${text}`);
    let result = key === undefined ? undefined : cache.get(key);
    if (!result) {
      result = detectWhole(text, job.options).result;
      if (key !== undefined) {
        cache.set(key, result);
      }
    }
    return result;
  };

  const run = async (
    job: Job,
    prefetched?: Prefetched,
    text = job.text
  ): Promise<DetectResult> => {
    if (!hasAsyncDetector(job.options)) {
      return detectSync(job, text);
    }
    const ready = prefetched?.get(jobKey(job, text));
    if (ready) {
      return ready;
    }
    const { result, slow } = detectWhole(text, job.options);
    return slow ? await slow : result;
  };

  /** The parts to replace once their joined text was flagged. */
  const flaggedParts = async (
    job: Job,
    ahead: Prefetch
  ): Promise<ScanPart[]> => {
    const { parts, unit } = job;
    const prefetched = ahead.results;
    if (parts.length === 1) {
      return parts;
    }
    prefetch(
      parts.map((part) => ({ job, text: part.text })),
      ahead
    );
    const flagged: ScanPart[] = [];
    const kept: ScanPart[] = [];
    for (const part of parts) {
      const verdict = enforceCoverage(
        await run(job, prefetched, part.text),
        job.source
      );
      (verdict.detected ? flagged : kept).push(part);
    }
    if (flagged.length === 0) {
      return parts;
    }
    if (kept.length > 1) {
      // An instruction split across the remaining parts must not survive.
      const rest = await run(job, prefetched, joinParts(kept, unit.separator));
      if (enforceCoverage(rest, job.source).detected) {
        return parts;
      }
    }
    return flagged;
  };

  const canRedact = (job: Job): boolean =>
    redact &&
    job.unit.history === true &&
    job.parts.every((part) => part.redact !== undefined);

  const redactJob = async (job: Job, ahead: Prefetch): Promise<void> => {
    const verdict = enforceCoverage(await run(job, ahead.results), job.source);
    if (!verdict.detected) {
      return;
    }
    notify(verdict, job.source);
    for (const part of await flaggedParts(job, ahead)) {
      part.redact?.();
    }
    const { unit, source, channel } = job;
    unit.commit?.();
    options.onHistoryRedacted?.({
      result: withoutSpanText(cloneResult(verdict)),
      source,
      kind: unit.kind,
      channel,
      ...(unit.index === undefined ? {} : { index: unit.index }),
      ...(unit.toolName === undefined ? {} : { toolName: unit.toolName }),
    });
  };

  const loadFiles = (units: ScanUnit[]) =>
    withFiles(
      units,
      loadFile,
      (unit) => optionsFor(unit.source, unit.kind) !== null
    );

  const inspectJob = async (
    job: Job | undefined,
    prefetched?: Prefetched
  ): Promise<{ result: DetectResult; channel: ShieldChannel } | undefined> => {
    if (!job) {
      return;
    }
    const result = enforceCoverage(await run(job, prefetched), job.source);
    if (result.detected) {
      notify(result, job.source);
    }
    return { result, channel: job.channel };
  };

  const tool = byTool !== null;

  const createScope = (
    signal?: AbortSignal,
    serial = false,
    abortError: (signal: AbortSignal) => unknown = abortReason
  ): InputScope => {
    const parallel = options.parallelDetection === true && !serial;
    const prefetched: Prefetched = new Map();
    const signals = scopeSignals(signal);
    const ahead: Prefetch = { results: prefetched, signals };
    const planned = new Map<ScanUnit, Job>();
    const started: Array<{ verdict: Promise<DetectResult>; job: Job }> = [];
    let settling: Promise<void> | undefined;
    let pending = false;

    /** Ends the scope's checks with `error`. */
    const fail = (error: unknown): never => {
      // Callers of a wrapped client expect the client's own abort error.
      const thrown =
        signal?.aborted &&
        (error as { code?: unknown } | null)?.code === "SHIELD_ABORTED"
          ? abortError(signal)
          : error;
      cancelPrefetch(ahead);
      throw thrown;
    };

    const reportAll = async (batch: typeof started): Promise<void> => {
      try {
        for (const { verdict, job } of batch) {
          report(await verdict, job);
        }
      } catch (error) {
        fail(error);
      }
    };

    const start = async (job: Job): Promise<void> => {
      if (!hasAsyncDetector(job.options)) {
        report(detectSync(job), job);
        return;
      }
      const ready = prefetched.get(jobKey(job));
      const { result, slow } = ready
        ? { result: detect(job.text, job.options), slow: ready }
        : detectWhole(job.text, job.options);
      if (!slow) {
        report(result, job);
        return;
      }
      if (result.detected) {
        // Text the fast check flagged waits for the secondaryDetector, so
        // it never reaches the provider unless the verifier clears it.
        report(await slow, job);
        return;
      }
      // Left unawaited if a later check throws first.
      slow.catch(noop);
      started.push({ verdict: slow, job });
      pending = true;
    };

    const checkJob = async (job: Job): Promise<void> => {
      if (canRedact(job)) {
        // Wait even in parallel mode: the request must carry the replacement.
        await redactJob(job, ahead);
      } else if (parallel) {
        await start(job);
      } else {
        report(await run(job, prefetched), job);
      }
    };

    return {
      get pending() {
        return pending;
      },
      async scan(units) {
        const release = signals.hold();
        try {
          const jobs = plan(await loadFiles(units), signals);
          prefetch(whole(jobs), ahead);
          for (const job of jobs) {
            await checkJob(job);
          }
        } catch (error) {
          fail(error);
        } finally {
          releaseAfter(
            started.map(({ verdict }) => verdict),
            release
          );
        }
      },
      prefetch(units) {
        const jobs = plan(units, signals);
        for (const job of jobs) {
          planned.set(job.unit, job);
        }
        prefetch(whole(jobs), ahead);
      },
      async inspectUnit(unit) {
        const release = signals.hold();
        try {
          return await inspectJob(
            planned.get(unit) ?? plan([unit], signals)[0],
            prefetched
          );
        } finally {
          release();
        }
      },
      settle() {
        if (started.length > 0) {
          const batch = started.splice(0);
          const next = (settling ?? Promise.resolve()).then(() =>
            reportAll(batch)
          );
          settling = next;
          next.then(() => {
            if (settling === next && started.length === 0) {
              pending = false;
            }
          }, noop);
        }
        return settling ?? Promise.resolve();
      },
    };
  };

  return {
    tool,
    system: bySystem !== null,
    redact,
    loadsFiles: loadFile !== undefined,
    scanSync(units) {
      for (const job of plan(units)) {
        report(detectSync(job), job);
      }
    },
    async inspectUnit(unit, signal) {
      if (!signal) {
        return inspectJob(plan([unit])[0]);
      }
      const signals = scopeSignals(signal);
      const release = signals.hold();
      try {
        return await inspectJob(plan([unit], signals)[0]);
      } finally {
        release();
      }
    },
    enforceCoverage,
    begin: createScope,
  };
}
