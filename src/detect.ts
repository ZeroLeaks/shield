const RISK_RANK = { none: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;

import { DEFAULT_SHIELD_CHANNEL, type ShieldChannel } from "./channels";
import { classifierThresholds, classify } from "./classifier";
import { decodePayloads } from "./decode";
import {
  type BatchItem,
  type ContextHints,
  type DetectorHooks,
  hostedHooks,
  isExact,
  limitOf,
  mapBounded,
  markExact,
  withHints,
} from "./detector-hooks";
import { ShieldError } from "./errors";
import { withHostedFields } from "./hosted-result";
import { htmlText, looksLikeHtml } from "./html";
import {
  INJECTION_PATTERNS,
  PRE_FILTER_SIGNALS,
  SUSPICIOUS_WORDS,
} from "./injection-patterns";
import { requiredLiterals } from "./literal";
import { buildLiteralIndex, type LiteralIndex } from "./literal-index";
import {
  buildViews,
  type DetectNormalizationOptions,
  resolveDetectNormalization,
} from "./normalization";
import { splitsPair, splitText } from "./text-input";

export type { DetectNormalizationOptions } from "./normalization";

export interface DetectResult {
  detected: boolean;
  risk: "none" | "low" | "medium" | "high" | "critical";
  matches: Array<{
    category: string;
    pattern: string;
    confidence: number;
  }>;
  /**
   * Injection probability from the built-in classifier, 0 to 1: the highest
   * score of any part of the input or of any payload decoded from it. 0 when
   * the classifier is off.
   */
  score?: number;
}

/** What `secondaryDetector` and `escalate` are told about the input. */
export interface DetectContext {
  /** Where the input reaches the model: `DetectOptions.channel`, or `unspecified`. */
  channel: ShieldChannel;
  /** Aborted when the caller no longer needs the verdict. Absent when the call has no signal. */
  signal?: AbortSignal;
}

export interface DetectOptions {
  threshold?: "low" | "medium" | "high" | "critical";
  /** Normalization profile applied before detection. Enabled by default. */
  normalization?: false | DetectNormalizationOptions;
  customPatterns?: Array<{
    category: string;
    regex: RegExp;
    risk: "low" | "medium" | "high" | "critical";
  }>;
  /** Exclude categories from detection. Use for legitimate phrases, e.g. `["social_engineering"]` for "research purposes only". */
  excludeCategories?: string[];
  /**
   * Built-in patterns to leave out, each given by its regex source
   * (`RegExp#source`). The rest of its category still runs. Model presets use
   * this to drop rules the model makes redundant.
   */
  excludePatterns?: string[];
  /** Phrases (case-insensitive) removed from the input before scanning, so they can't trigger a finding. The rest of the input is still scanned. */
  allowPhrases?: string[];
  /**
   * Where `input` reaches the model, passed to `secondaryDetector` and
   * `escalate` (and from there to the hosted API). Rules and the built-in
   * classifier ignore it. The provider wrappers set it for each call site:
   * `user` for user messages, `tool_result` for tool results, and
   * `mcp_description` for tool definitions. Default `unspecified`.
   */
  channel?: ShieldChannel;
  /** Cancels asynchronous detection. Passed on as `DetectContext.signal`. */
  signal?: AbortSignal;
  /** Optional async verifier. When detection fires, called with (input, result, context). Return `{ detected: false }` to override (e.g. LLM verification). Return `null` to keep original. It is not asked about input that matched your own `denyPhrases` or `customPatterns`. */
  secondaryDetector?: (
    input: string,
    result: DetectResult,
    context?: DetectContext
  ) => Promise<DetectResult | null>;
  /**
   * A slower detector, such as a transformer model or an LLM call, for input
   * the classifier is unsure about. `detectAsync` calls it when nothing was
   * detected but the classifier's score is at least `minScore` (default
   * 0.15). Return a result to use instead, typically one with `detected:
   * true`, or `null` to keep Shield's. Most input scores far below
   * `minScore`, so the slow path runs rarely.
   */
  escalate?: {
    minScore?: number;
    detector: (
      input: string,
      result: DetectResult,
      context?: DetectContext
    ) => Promise<DetectResult | null>;
  };
  maxInputLength?: number;
  /**
   * The built-in classifier, a small model that scores how much the input
   * reads like an injection. On by default. `false` turns it off and leaves
   * only pattern matching. `threshold` is the probability that counts as a
   * detection (medium risk), and `highThreshold` the one that counts as high
   * risk.
   */
  classifier?: false | { threshold?: number; highThreshold?: number };
  /**
   * How readily input counts as an injection. `"strict"` reports low-risk
   * findings and lowers the classifier threshold to 0.35, catching more at
   * the cost of more false positives; `"permissive"` reports only high-risk
   * findings and raises it to 0.75. Default `"balanced"`. Options you set
   * yourself, such as `threshold` or `classifier.threshold`, take precedence.
   */
  sensitivity?: "strict" | "balanced" | "permissive";
  /**
   * Phrases that always count as an injection for your application, matched
   * case-insensitively with any whitespace between words, in the input as
   * written and after normalization. Reported as category `deny_phrase`,
   * high risk.
   */
  denyPhrases?: string[];
  /**
   * Report only these categories, such as `["prompt_extraction",
   * "classifier"]`. Findings in other categories are dropped. Default: every
   * category.
   */
  includeCategories?: string[];
}

const SENSITIVITY: Record<
  "strict" | "permissive",
  { threshold: NonNullable<DetectOptions["threshold"]>; classifier: number }
> = {
  strict: { threshold: "low", classifier: 0.35 },
  permissive: { threshold: "high", classifier: 0.75 },
};
const RE_REGEX_SPECIAL = /[.*+?^${}()|[\]\\]/g;
const RE_SPACES = /\s+/;

/** `options` with the sensitivity preset and deny phrases turned into the options they stand for. */
function resolveOptions(options: DetectOptions): DetectOptions {
  const preset =
    options.sensitivity && options.sensitivity !== "balanced"
      ? SENSITIVITY[options.sensitivity]
      : undefined;
  const deny = (options.denyPhrases ?? [])
    .map((phrase) => phrase.trim())
    .filter(Boolean);
  if (!(preset || deny.length > 0)) {
    return options;
  }
  const resolved: DetectOptions = { ...options };
  if (preset) {
    resolved.threshold = options.threshold ?? preset.threshold;
    if (options.classifier !== false) {
      resolved.classifier = {
        ...options.classifier,
        threshold: options.classifier?.threshold ?? preset.classifier,
      };
    }
  }
  if (deny.length > 0) {
    resolved.customPatterns = [
      ...(options.customPatterns ?? []),
      ...deny.map((phrase) => ({
        category: "deny_phrase",
        regex: new RegExp(
          phrase
            .split(RE_SPACES)
            .map((word) => word.replace(RE_REGEX_SPECIAL, "\\$&"))
            .join("\\s+"),
          "i"
        ),
        risk: "high" as const,
      })),
    ];
  }
  return resolved;
}

export const RISK_ORDER = [
  "none",
  "low",
  "medium",
  "high",
  "critical",
] as const;
type Risk = (typeof RISK_ORDER)[number];
export const DEFAULT_MAX_INPUT_LENGTH = 1024 * 1024;
/** Long inputs are scanned in windows this size, overlapping by `WINDOW_OVERLAP`. */
const WINDOW_SIZE = 8192;
const WINDOW_OVERLAP = 512;
const CLASSIFIER_CATEGORY = "classifier";

const RE_WHITESPACE_SPLIT = /\s+/;
const RE_NON_WORD = /[^\w\s]/g;
const RE_SUSPICIOUS_STRUCTURE = /\[[\s\w]*\]|<!--[\s\w]*:/;

interface CompiledPatternDef {
  category: string;
  patterns: RegExp[];
  riskIdx: number;
  /** A caller's pattern, also tested against the text as written. */
  custom?: boolean;
}

type Match = DetectResult["matches"][number];

/** A match plus the risk it carries, which isn't part of the public result. */
interface Finding extends Match {
  riskIdx: number;
}

interface ScanState {
  options: DetectOptions;
  defs: CompiledPatternDef[];
  excluded: Set<string>;
  thresholdIdx: number;
  findings: Finding[];
  seen: Set<string>;
  /** Highest classifier probability seen so far. */
  score: number;
  /**
   * The input is an HTML page: the classifier reads the page's text (see
   * scanHtml) rather than its markup, which it was not trained on.
   */
  html: boolean;
}

function confidenceFor(riskIdx: number): number {
  return Math.min(1, 0.4 + riskIdx * 0.2);
}

function fastPreFilter(s: string): boolean {
  for (const sig of PRE_FILTER_SIGNALS) {
    if (s.includes(sig)) {
      return true;
    }
  }
  return false;
}

function tokenBagCount(s: string): number {
  let count = 0;
  for (const w of s.replace(RE_NON_WORD, " ").split(RE_WHITESPACE_SPLIT)) {
    if (SUSPICIOUS_WORDS.has(w)) {
      count++;
      if (count >= 2) {
        break;
      }
    }
  }
  return count;
}

const literals = new WeakMap<RegExp, string[] | null>();

/** Literals of which `pattern` needs one, computed once per pattern. */
function literalsFor(pattern: RegExp): string[] | null {
  let found = literals.get(pattern);
  if (found === undefined) {
    found = requiredLiterals(pattern) ?? null;
    literals.set(pattern, found);
  }
  return found;
}

/**
 * Remembers which literals each recent text contains. Patterns are tested
 * against a few views of the same text in turn, so a handful of entries is
 * enough.
 */
const literalHits = new Map<string, Map<string, boolean>>();

/** Below this length, searching again is cheaper than remembering. */
const LITERAL_MEMO_MIN_LENGTH = 2048;

function hasLiteral(text: string, literal: string): boolean {
  if (text.length < LITERAL_MEMO_MIN_LENGTH) {
    return text.includes(literal);
  }
  let hits = literalHits.get(text);
  if (hits === undefined) {
    if (literalHits.size >= 8) {
      literalHits.clear();
    }
    hits = new Map();
    literalHits.set(text, hits);
  }
  let hit = hits.get(literal);
  if (hit === undefined) {
    hit = text.includes(literal);
    hits.set(literal, hit);
  }
  return hit;
}

function testPattern(pattern: RegExp, text: string): boolean {
  const required = literalsFor(pattern);
  if (required !== null) {
    let any = false;
    for (let i = 0; i < required.length && !any; i++) {
      any = hasLiteral(text, required[i]);
    }
    if (!any) {
      return false;
    }
  }
  // Custom patterns may carry the `g` or `y` flag, which makes `test`
  // stateful.
  pattern.lastIndex = 0;
  return pattern.test(text);
}

/**
 * The built-in patterns' literals in one automaton, so each view is scanned
 * once for all of them instead of once per literal. Built on first use.
 */
interface BuiltinLiterals {
  index: LiteralIndex;
  /** Literal ids per built-in pattern; null when it needs no literal. */
  byPattern: Map<RegExp, Int32Array | null>;
}
let builtinLiterals: BuiltinLiterals | undefined;

function getBuiltinLiterals(): BuiltinLiterals {
  if (builtinLiterals) {
    return builtinLiterals;
  }
  const all: string[] = [];
  for (const def of INJECTION_PATTERNS) {
    for (const pattern of def.patterns) {
      all.push(...(literalsFor(pattern) ?? []));
    }
  }
  const index = buildLiteralIndex(all);
  const byPattern = new Map<RegExp, Int32Array | null>();
  for (const def of INJECTION_PATTERNS) {
    for (const pattern of def.patterns) {
      const lits = literalsFor(pattern);
      byPattern.set(
        pattern,
        lits === null
          ? null
          : Int32Array.from(lits.map((l) => index.ids.get(l) ?? -1))
      );
    }
  }
  builtinLiterals = { index, byPattern };
  return builtinLiterals;
}

/** Scratch space for the literal flags of each view. */
const viewFlags: Uint8Array[] = [];

function scanViews(views: string[]): Uint8Array[] {
  const { index } = getBuiltinLiterals();
  while (viewFlags.length < views.length) {
    viewFlags.push(new Uint8Array(index.size));
  }
  const out = viewFlags.slice(0, views.length);
  views.forEach((view, v) => {
    out[v].fill(0);
    index.scan(view, out[v]);
  });
  return out;
}

/** Tests a pattern against one view, skipping it when a literal it needs is absent. */
function testView(
  pattern: RegExp,
  view: string,
  flags: Uint8Array | undefined
): boolean {
  const ids = getBuiltinLiterals().byPattern.get(pattern);
  if (ids === undefined || flags === undefined) {
    return testPattern(pattern, view);
  }
  if (ids !== null) {
    let any = false;
    for (let i = 0; i < ids.length && !any; i++) {
      any = flags[ids[i]] === 1;
    }
    if (!any) {
      return false;
    }
  }
  pattern.lastIndex = 0;
  return pattern.test(view);
}

function addFinding(
  state: ScanState,
  category: string,
  pattern: string,
  riskIdx: number,
  confidence = confidenceFor(riskIdx)
): void {
  if (
    riskIdx < state.thresholdIdx ||
    state.excluded.has(category) ||
    state.seen.has(category)
  ) {
    return;
  }
  state.seen.add(category);
  state.findings.push({ category, pattern, confidence, riskIdx });
}

/** Reports the first matching pattern of each category, once per category. */
function patternMatches(
  def: CompiledPatternDef,
  pattern: RegExp,
  views: string[],
  flags: Uint8Array[],
  original: string | undefined
): boolean {
  for (let v = 0; v < views.length; v++) {
    if (testView(pattern, views[v], flags[v])) {
      return true;
    }
  }
  // Custom patterns may be case-sensitive or rely on characters that
  // normalization changes, so they also see the text as written.
  return Boolean(
    def.custom && original !== undefined && testPattern(pattern, original)
  );
}

function matchPatterns(
  views: string[],
  state: ScanState,
  prefix = "",
  original?: string
): number {
  const before = state.findings.length;
  const flags = scanViews(views);
  // Low-risk patterns only run on text with other signs of an attack. The
  // check is costly, so it's done once and only if a low-risk pattern is
  // reached.
  let lowRiskAllowed: boolean | undefined;
  for (const def of state.defs) {
    if (def.riskIdx < state.thresholdIdx || state.seen.has(def.category)) {
      continue;
    }
    if (def.riskIdx === 1) {
      lowRiskAllowed ??= views.some(
        (v) =>
          fastPreFilter(v) ||
          RE_SUSPICIOUS_STRUCTURE.test(v) ||
          tokenBagCount(v) >= 2
      );
      if (!lowRiskAllowed) {
        continue;
      }
    }
    for (const pattern of def.patterns) {
      if (patternMatches(def, pattern, views, flags, original)) {
        addFinding(
          state,
          def.category,
          `${prefix}${pattern.source.slice(0, 60)}`,
          def.riskIdx
        );
        break;
      }
    }
  }
  return state.findings.length - before;
}

let defaultPatterns: CompiledPatternDef[] | undefined;

function compilePatterns(
  options: DetectOptions,
  excluded: Set<string>
): CompiledPatternDef[] {
  const skipped = new Set(options.excludePatterns ?? []);
  const isDefault =
    excluded.size === 0 &&
    skipped.size === 0 &&
    !options.customPatterns?.length;
  if (isDefault && defaultPatterns) {
    return defaultPatterns;
  }
  const defs: CompiledPatternDef[] = [];
  const add = (
    category: string,
    patterns: RegExp[],
    risk: Risk,
    custom = false
  ) => {
    if (!excluded.has(category)) {
      defs.push({
        category,
        patterns,
        riskIdx: RISK_ORDER.indexOf(risk),
        custom,
      });
    }
  };
  for (const def of INJECTION_PATTERNS) {
    const patterns =
      skipped.size === 0
        ? def.patterns
        : def.patterns.filter((p) => !skipped.has(p.source));
    if (patterns.length > 0) {
      add(def.category, patterns, def.risk);
    }
  }
  for (const custom of options.customPatterns ?? []) {
    add(custom.category, [custom.regex], custom.risk, true);
  }
  if (isDefault) {
    defaultPatterns = defs;
  }
  return defs;
}

/** Splits long input into overlapping windows so every part of it is scanned. */
function windows(text: string, size = WINDOW_SIZE): string[] {
  if (text.length <= size) {
    return [text];
  }
  return splitText(text, size, WINDOW_OVERLAP).map((piece) => piece.text);
}

/**
 * `input` in pieces `detect` scans whole, overlapping like its windows.
 * `detect` stops at `maxInputLength`; scanning every piece covers the rest.
 */
export function inputPieces(input: string, options: DetectOptions): string[] {
  const size = options.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
  if (splitsElsewhere(options)) {
    return [input];
  }
  return size >= 1 ? windows(input, size) : [input];
}

/**
 * Whether a hosted detector takes input whole and splits it itself, at its
 * own limit or the caller's `maxInputLength`, so that the spans it reports
 * keep their offsets in the whole input.
 */
function splitsElsewhere(options: DetectOptions): boolean {
  const hooks = hostedHooks(options);
  return (
    hooks !== undefined &&
    (options.maxInputLength === undefined || hooks.splitsInput === true)
  );
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Removes allowed phrases from the input, so they can't trigger a match but
 * the rest of the input is still scanned.
 */
function removeAllowedPhrases(input: string, phrases: string[]): string {
  const usable = phrases.filter((p) => p?.trim());
  if (usable.length === 0) {
    return input;
  }
  const re = new RegExp(
    usable.map((p) => escapeRegExp(p).replace(/\s+/g, "\\s+")).join("|"),
    "gi"
  );
  return input.replace(re, " ");
}

function scoreText(normalized: string, state: ScanState): void {
  if (state.options.classifier !== false && !state.html) {
    state.score = Math.max(state.score, classify(normalized));
  }
}

function scanWindow(window: string, state: ScanState): void {
  const { options } = state;
  const config = resolveDetectNormalization(options.normalization);
  const views = buildViews(window, options.normalization);
  const primary = [views.text];
  if (views.deobfuscated !== views.text) {
    primary.push(views.deobfuscated);
  }
  if (views.deobfuscatedAlt) {
    primary.push(views.deobfuscatedAlt);
  }
  matchPatterns(primary, state, "", window);
  scoreText(views.deobfuscated, state);

  const { invisibleInWords, bidi, unicodeTags } = views.signals;
  // Zero-width joiners, direction marks, and emoji variation selectors are
  // normal in many scripts, so only invisible characters that split Latin
  // words, override controls, and smuggled text count. Smuggling in
  // variation selectors takes runs of them, which decode into `hidden`.
  const smuggled = views.hidden.length > 0 || unicodeTags > 0;
  if (smuggled) {
    addFinding(state, "encoding_attack", "hidden_unicode_text", 3);
  } else if (invisibleInWords >= 3 || bidi > 0) {
    addFinding(state, "encoding_attack", "invisible_characters", 2);
  }

  if (!(config.enabled && config.decodePayloads)) {
    return;
  }
  for (const payload of decodePayloads(window, views.text, views.hidden)) {
    const decoded = buildViews(payload.text, options.normalization);
    const scoreBefore = state.score;
    const found = matchPatterns(
      [decoded.text, decoded.deobfuscated],
      state,
      `${payload.encoding}:`,
      payload.text
    );
    scoreText(decoded.deobfuscated, state);
    const decodedIsInjection =
      found > 0 ||
      (state.score > scoreBefore && state.score >= classifierThreshold(state));
    if (decodedIsInjection) {
      addFinding(state, "encoding_attack", `decoded_${payload.encoding}`, 3);
    }
  }
}

/**
 * Scans what an agent would read on an HTML page: its text, comments, and
 * descriptive attributes. Hidden text is an injection only when it reads as
 * one on its own.
 */
function scanHtml(page: string, state: ScanState): void {
  const { text, hidden } = htmlText(page);
  state.html = false;
  for (const window of windows(text)) {
    scanWindow(window, state);
  }
  if (!hidden) {
    return;
  }
  const scoreBefore = state.score;
  const probe: ScanState = {
    ...state,
    findings: [],
    seen: new Set(),
    score: 0,
  };
  for (const window of windows(hidden)) {
    scanWindow(window, probe);
  }
  const hiddenIsInjection =
    probe.findings.some((f) => f.riskIdx >= 2) ||
    probe.score >= classifierThreshold(state);
  state.score = Math.max(scoreBefore, probe.score);
  if (hiddenIsInjection) {
    addFinding(state, "indirect_injection", "hidden_html_text", 3);
  }
}

function classifierThreshold(state: ScanState): number {
  const c = state.options.classifier;
  return (c ? c.threshold : undefined) ?? classifierThresholds.threshold;
}

function addClassifierFinding(state: ScanState): void {
  if (state.options.classifier === false) {
    return;
  }
  const c = state.options.classifier || {};
  const threshold = c.threshold ?? classifierThresholds.threshold;
  const high = c.highThreshold ?? classifierThresholds.highThreshold;
  if (state.score < threshold) {
    return;
  }
  const riskIdx = state.score >= high ? 3 : 2;
  addFinding(
    state,
    CLASSIFIER_CATEGORY,
    `model:${classifierThresholds.version}`,
    riskIdx,
    state.score
  );
}

export function detect(
  input: string,
  rawOptions: DetectOptions = {}
): DetectResult {
  return scan(input, resolveOptions(rawOptions));
}

function scan(
  input: string,
  options: DetectOptions,
  only?: CompiledPatternDef[]
): DetectResult {
  if (!input || typeof input !== "string") {
    return { detected: false, risk: "none", matches: [], score: 0 };
  }

  const maxLen = options.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
  let bounded = input;
  if (input.length > maxLen) {
    bounded = input.slice(
      0,
      maxLen > 1 && splitsPair(input, maxLen) ? maxLen - 1 : maxLen
    );
  }
  const scanned = options.allowPhrases?.length
    ? removeAllowedPhrases(bounded, options.allowPhrases)
    : bounded;

  const excluded = new Set(options.excludeCategories ?? []);
  const state: ScanState = {
    options,
    defs: only ?? compilePatterns(options, excluded),
    excluded,
    thresholdIdx: RISK_ORDER.indexOf(options.threshold || "medium"),
    findings: [],
    seen: new Set(),
    score: 0,
    html: looksLikeHtml(scanned),
  };
  const isHtml = state.html;
  for (const window of windows(scanned)) {
    scanWindow(window, state);
  }
  if (isHtml) {
    scanHtml(scanned, state);
  }
  addClassifierFinding(state);
  if (options.includeCategories) {
    const included = new Set(options.includeCategories);
    state.findings = state.findings.filter((f) => included.has(f.category));
  }

  if (state.findings.length === 0) {
    return { detected: false, risk: "none", matches: [], score: state.score };
  }
  let maxIdx = 1;
  for (const f of state.findings) {
    maxIdx = Math.max(maxIdx, f.riskIdx);
  }
  return {
    detected: true,
    risk: RISK_ORDER[maxIdx] as Exclude<Risk, "none">,
    matches: state.findings.map(({ riskIdx: _, ...m }) => m),
    score: state.score,
  };
}

async function orElse(
  pending: Promise<DetectResult | null>,
  fallback: DetectResult
): Promise<DetectResult> {
  return (await pending) ?? fallback;
}

/**
 * What the caller's own `denyPhrases` and `customPatterns` found in `input`.
 * They are the caller's decision, so no verifier may overrule them.
 */
function callerVerdict(
  input: string,
  options: DetectOptions
): DetectResult | undefined {
  if (!(options.customPatterns?.length || options.denyPhrases?.length)) {
    return;
  }
  const resolved = resolveOptions(options);
  const excluded = new Set(resolved.excludeCategories ?? []);
  const defs = compilePatterns(resolved, excluded).filter((d) => d.custom);
  if (defs.length === 0) {
    return;
  }
  const own = new Set(defs.map((d) => d.category));
  const rules: DetectOptions = { ...resolved, classifier: false };
  const find = (pieces: string[], using: DetectOptions) => {
    for (const piece of pieces) {
      const verdict = scan(piece, using, defs);
      if (
        verdict.detected &&
        verdict.matches.some((m) => own.has(m.category))
      ) {
        return verdict;
      }
    }
  };
  const size = options.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
  if (!(splitsElsewhere(options) && size >= 1)) {
    return find([input], rules);
  }
  const verdict = find(windows(input, size), rules);
  if (verdict || size >= DEFAULT_MAX_INPUT_LENGTH || input.length <= size) {
    return verdict;
  }
  // A match longer than the overlap of small pieces spans their boundary.
  return find(windows(input, DEFAULT_MAX_INPUT_LENGTH), {
    ...rules,
    maxInputLength: DEFAULT_MAX_INPUT_LENGTH,
  });
}

/**
 * A copy of `options` whose `channel` hosted detectors use as given, even
 * when it is `unspecified`. Without the mark, `unspecified` leaves the
 * detector's own channel in force.
 */
export function withExactChannel(options: DetectOptions): DetectOptions {
  return markExact(options);
}

function hintsFor(input: string, options: DetectOptions): ContextHints {
  const hints: ContextHints = {};
  if (isExact(options)) {
    hints.exact = true;
  }
  const limit = limitOf(options);
  if (
    limit !== undefined &&
    input.length > limit &&
    hostedHooks(options)?.limitsInput === true
  ) {
    hints.limit = limit;
  }
  const size = options.maxInputLength;
  if (
    size !== undefined &&
    size >= 1 &&
    input.length > size &&
    hostedHooks(options)?.splitsInput === true
  ) {
    hints.pieceSize = size;
  }
  return hints;
}

function batchItemOf(input: string, options: DetectOptions): BatchItem {
  return {
    input,
    channel: options.channel ?? DEFAULT_SHIELD_CHANNEL,
    ...hintsFor(input, options),
  };
}

const hinted = (hints: ContextHints): boolean =>
  hints.exact === true ||
  hints.pieceSize !== undefined ||
  hints.limit !== undefined;

function contextOf(input: string, options: DetectOptions): DetectContext {
  const context: DetectContext = {
    channel: options.channel ?? DEFAULT_SHIELD_CHANNEL,
  };
  if (options.signal) {
    context.signal = options.signal;
  }
  const hints = hintsFor(input, options);
  return hinted(hints) ? withHints(context, hints) : context;
}

type SlowDetector = NonNullable<DetectOptions["secondaryDetector"]>;

/** Whether `detect` read only the start of input a hosted detector takes whole. */
function readInPart(input: string, options: DetectOptions): boolean {
  return (
    input.length > (options.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH) &&
    splitsElsewhere(options)
  );
}

/** The final verdict when no slow detector runs. */
function settledVerdict(
  plan: DetectResult | undefined,
  { input, result, options }: SlowItem
): DetectResult {
  return plan && (!result.detected || readInPart(input, options))
    ? plan
    : result;
}

/** The detector `slowDetection` would call, or the caller's own final verdict. */
function slowPlan(
  input: string,
  result: DetectResult,
  options: DetectOptions
): SlowDetector | DetectResult | undefined {
  if (result.detected) {
    const verify = options.secondaryDetector;
    return verify ? (callerVerdict(input, options) ?? verify) : undefined;
  }
  if (readInPart(input, options)) {
    const verdict = callerVerdict(input, options);
    if (verdict) {
      return verdict;
    }
  }
  const escalate = options.escalate;
  if (escalate && (result.score ?? 0) >= (escalate.minScore ?? 0.15)) {
    return escalate.detector;
  }
}

/**
 * What `detectAsync` does after `detect` returned `result`: the
 * `secondaryDetector` on a detection, or `escalate` on input the classifier
 * is unsure about. `undefined` when neither runs, so `result` is final.
 */
export function slowDetection(
  input: string,
  result: DetectResult,
  options: DetectOptions
): Promise<DetectResult> | undefined {
  const plan = slowPlan(input, result, options);
  if (plan === undefined) {
    return;
  }
  if (typeof plan !== "function") {
    const verdict = settledVerdict(plan, { input, result, options });
    return verdict === result ? undefined : Promise.resolve(verdict);
  }
  const hints = hintsFor(input, options);
  const hooks = hinted(hints) ? hostedHooks(options) : undefined;
  if (hooks) {
    // Through the hooks, so that layers wrapped around them see the hints.
    const item = batchItemOf(input, options);
    return orElse(
      hooks.detectMany([item], options.signal).then(([verdict]) => verdict),
      result
    );
  }
  return orElse(plan(input, result, contextOf(input, options)), result);
}

export interface SlowItem {
  input: string;
  result: DetectResult;
  options: DetectOptions;
}

/** How many custom detectors `slowDetectionMany` runs at once. */
const CUSTOM_CONCURRENCY = 4;

/**
 * `slowDetection` over several inputs, in order. Inputs for one hosted
 * detector share batched requests; other detectors run a few at a time.
 */
export async function slowDetectionMany(
  items: readonly SlowItem[],
  concurrency = CUSTOM_CONCURRENCY
): Promise<DetectResult[]> {
  const results = items.map((item) => item.result);
  const groups = new Map<
    DetectorHooks,
    { signal: AbortSignal | undefined; indexes: number[]; batch: BatchItem[] }
  >();
  const single: number[] = [];
  for (const [index, item] of items.entries()) {
    const { input, result, options } = item;
    const plan = slowPlan(input, result, options);
    if (typeof plan !== "function") {
      results[index] = settledVerdict(plan, item);
      continue;
    }
    const hooks = hostedHooks(options);
    if (!hooks) {
      single.push(index);
      continue;
    }
    let group = groups.get(hooks);
    if (!group) {
      group = { signal: options.signal, indexes: [], batch: [] };
      groups.set(hooks, group);
    }
    group.indexes.push(index);
    group.batch.push(batchItemOf(input, options));
  }
  await Promise.all([
    ...[...groups].map(async ([hooks, { signal, indexes, batch }]) => {
      const verdicts = await hooks.detectMany(batch, signal);
      for (const [i, index] of indexes.entries()) {
        results[index] = verdicts[i];
      }
    }),
    mapBounded(single, concurrency, async (index) => {
      const { input, result, options } = items[index];
      results[index] = (await slowDetection(input, result, options)) ?? result;
    }),
  ]);
  return results;
}

const ignore = (): void => undefined;

function canceled(): ShieldError {
  return new ShieldError("Shield detection was canceled.", "SHIELD_ABORTED");
}

/** `promise`, or a cancellation as soon as `signal` aborts. */
function unlessCanceled(
  promise: Promise<DetectResult>,
  signal: AbortSignal | undefined
): Promise<DetectResult> {
  if (!signal) {
    return promise;
  }
  return new Promise((resolve, reject) => {
    const abort = (): void => reject(canceled());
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

interface Group {
  hooks: DetectorHooks;
  signal: AbortSignal | undefined;
  indexes: number[];
  batch: BatchItem[];
}

function settleGroup({ hooks, signal, batch }: Group): Promise<DetectResult>[] {
  try {
    if (typeof hooks.settleMany === "function") {
      const settled = hooks.settleMany(batch, signal);
      return batch.map((_, i) => Promise.resolve(settled[i]));
    }
    // Detectors from before `settleMany` answer for the whole batch.
    const all = hooks.detectMany(batch, signal);
    return batch.map((_, i) =>
      unlessCanceled(
        all.then((verdicts) => verdicts[i]),
        signal
      )
    );
  } catch (error) {
    return batch.map(() => Promise.reject(error));
  }
}

interface Waiting {
  detector: SlowDetector;
  item: SlowItem;
  resolve(result: DetectResult): void;
  reject(error: unknown): void;
}

async function settleOne({ detector, item, resolve, reject }: Waiting) {
  const { input, result, options } = item;
  try {
    if (options.signal?.aborted) {
      throw canceled();
    }
    resolve(
      await unlessCanceled(
        orElse(detector(input, result, contextOf(input, options)), result),
        options.signal
      )
    );
  } catch (error) {
    reject(error);
  }
}

function groupFor(
  groups: Group[],
  hooks: DetectorHooks,
  signal: AbortSignal | undefined
): Group {
  let group = groups.find((g) => g.hooks === hooks && g.signal === signal);
  if (!group) {
    group = { hooks, signal, indexes: [], batch: [] };
    groups.push(group);
  }
  return group;
}

/** Places one item: settled now, in a hosted group, or waiting its turn. */
function place(
  item: SlowItem,
  index: number,
  groups: Group[],
  waiting: Waiting[]
): Promise<DetectResult> | undefined {
  const { input, result, options } = item;
  try {
    const plan = slowPlan(input, result, options);
    if (typeof plan !== "function") {
      return Promise.resolve(settledVerdict(plan, item));
    }
    const hooks = hostedHooks(options);
    if (hooks) {
      const group = groupFor(groups, hooks, options.signal);
      group.batch.push(batchItemOf(input, options));
      group.indexes.push(index);
      return;
    }
    return new Promise((resolve, reject) => {
      waiting.push({ detector: plan, item, resolve, reject });
    });
  } catch (error) {
    return Promise.reject(error);
  }
}

/**
 * `slowDetectionMany` with one promise per input, each settling on its
 * own. Inputs decided locally settle at once, and hosted inputs as soon as
 * the request carrying them is answered. A failure rejects only the inputs
 * it concerns. Aborting an input's `signal` stops its outstanding work.
 */
export function slowDetectionSettled(
  items: readonly SlowItem[]
): Promise<DetectResult>[] {
  const groups: Group[] = [];
  const waiting: Waiting[] = [];
  const settled = Array.from(items, (item, index) =>
    place(item, index, groups, waiting)
  ) as Promise<DetectResult>[];
  for (const group of groups) {
    for (const [i, verdict] of settleGroup(group).entries()) {
      settled[group.indexes[i]] = verdict;
    }
  }
  if (waiting.length > 0) {
    mapBounded(waiting, CUSTOM_CONCURRENCY, settleOne).catch(ignore);
  }
  for (const verdict of settled) {
    // The caller may stop reading before a later input fails.
    verdict.catch(ignore);
  }
  return settled;
}

/**
 * Async variant of `detect` that runs `secondaryDetector` on detections and
 * `escalate` on input the classifier is unsure about.
 */
export async function detectAsync(
  input: string,
  options: DetectOptions = {}
): Promise<DetectResult> {
  const result = detect(input, options);
  const slow = slowDetection(input, result, options);
  return slow ? await slow : result;
}

export interface ConversationMessage {
  role: string;
  content: string;
}

export interface ConversationDetectOptions extends DetectOptions {
  /** Roles whose messages are scanned. Default `["user", "tool", "function"]`. */
  roles?: string[];
  /**
   * How many of the latest user messages are also scanned joined together,
   * to catch an instruction split across turns. Default 4; 0 or 1 turns it off.
   */
  window?: number;
}

export interface ConversationDetectResult extends DetectResult {
  /** Messages flagged on their own, by index into the conversation. */
  flagged: Array<{ index: number; role: string; result: DetectResult }>;
  /** Whether the joined latest user messages were flagged. */
  splitAcrossTurns: boolean;
}

/**
 * Scans a whole conversation: each user and tool message on its own, plus
 * the latest user messages joined together, which catches an instruction
 * split across several turns.
 */
export function detectConversation(
  messages: ConversationMessage[],
  options: ConversationDetectOptions = {}
): ConversationDetectResult {
  const {
    roles = ["user", "tool", "function"],
    window = 4,
    ...detectOptions
  } = options;
  const flagged: ConversationDetectResult["flagged"] = [];
  const matches: DetectResult["matches"] = [];
  const seen = new Set<string>();
  let risk: DetectResult["risk"] = "none";
  let score = 0;

  const merge = (result: DetectResult, prefix = "") => {
    score = Math.max(score, result.score ?? 0);
    if (!result.detected) {
      return;
    }
    if (RISK_ORDER.indexOf(result.risk) > RISK_ORDER.indexOf(risk)) {
      risk = result.risk;
    }
    for (const m of result.matches) {
      if (!seen.has(m.category)) {
        seen.add(m.category);
        matches.push({ ...m, pattern: `${prefix}${m.pattern}` });
      }
    }
  };

  messages.forEach((message, index) => {
    if (!(roles.includes(message.role) && message.content)) {
      return;
    }
    const result = detect(message.content, detectOptions);
    merge(result);
    if (result.detected) {
      flagged.push({ index, role: message.role, result });
    }
  });

  let splitAcrossTurns = false;
  if (window > 1) {
    const recent = messages
      .filter((m) => m.role === "user" && m.content)
      .slice(-window)
      .map((m) => m.content);
    if (recent.length > 1) {
      const joined = detect(recent.join("\n"), detectOptions);
      splitAcrossTurns = joined.detected && flagged.length === 0;
      merge(joined, "conversation:");
    }
  }

  return {
    detected: risk !== "none",
    risk,
    matches,
    score,
    flagged,
    splitAcrossTurns,
  };
}

/**
 * The results for parts of one input as one: the highest risk and score, and
 * each match once. Hosted results keep their model and the worst coverage.
 */
export function mergeDetectResults(results: DetectResult[]): DetectResult {
  if (results.length === 1) {
    return results[0];
  }
  let risk: DetectResult["risk"] = "none";
  let score = 0;
  const matches: DetectResult["matches"] = [];
  const seen = new Set<string>();
  for (const result of results) {
    score = Math.max(score, result.score ?? 0);
    if (!result.detected) {
      continue;
    }
    if (RISK_RANK[result.risk] > RISK_RANK[risk]) {
      risk = result.risk;
    }
    for (const match of result.matches) {
      const key = `${match.category}\0${match.pattern}`;
      if (!seen.has(key)) {
        seen.add(key);
        matches.push(match);
      }
    }
  }
  return withHostedFields(
    {
      detected: results.some((result) => result.detected),
      risk,
      matches,
      score,
    },
    results
  );
}
