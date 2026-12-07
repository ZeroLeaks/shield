import {
  CONTEXT_RULES,
  type ContextRule,
  GATED_RULES,
  type GatedRule,
  PREFIX_RULES,
  type PrefixRule,
  type Refinement,
} from "./secret-rules";
import {
  PRIORITY_CONTEXT,
  PRIORITY_STRUCTURED,
  scanAssignments,
  scanJwts,
  scanPrivateKeys,
  scanUrlCredentials,
  TOKEN_CHAR,
} from "./secret-scanners";
import type { OutputFinding } from "./types";
import {
  ALNUM_CHARS,
  asciiTable,
  charClassCount,
  filterFindings,
  hasDigit,
  looksLikePlaceholder,
  previewSecret,
  type RankedFinding,
  resolveOverlaps,
  shannonEntropy,
  stripPriority,
} from "./util";

export interface SecretsOptions {
  /** Only report these kinds (see `SECRET_KINDS`). */
  kinds?: string[];
  /** Never report these kinds. */
  exclude?: string[];
  /** Drop findings below this confidence (0..1). Default 0. */
  minConfidence?: number;
}

const ASSIGNMENT_KINDS = [
  "password_assignment",
  "generic_secret",
  "bearer_token",
  "basic_auth_credentials",
];
const PRIVATE_KEY_KINDS = ["private_key", "gcp_service_account_key"];
const JWT_KINDS = ["jwt", "supabase_service_role_key", "supabase_anon_key"];
const URL_CREDENTIAL_KINDS = ["database_connection_url", "url_credentials"];

/** Every kind `detectSecrets` can report. */
export const SECRET_KINDS: readonly string[] = Array.from(
  new Set([
    ...PREFIX_RULES.flatMap((r) => r.kinds ?? [r.kind]),
    ...GATED_RULES.flatMap((r) => r.kinds ?? [r.kind]),
    ...CONTEXT_RULES.map((r) => r.kind),
    ...PRIVATE_KEY_KINDS,
    ...JWT_KINDS,
    ...URL_CREDENTIAL_KINDS,
    ...ASSIGNMENT_KINDS,
  ])
);

interface KindFilter {
  kinds: Set<string> | null;
  exclude: Set<string> | null;
}

function wants(filter: KindFilter, kinds: readonly string[]): boolean {
  return kinds.some(
    (k) => (!filter.kinds || filter.kinds.has(k)) && !filter.exclude?.has(k)
  );
}

export interface Scan {
  text: string;
  filter: KindFilter;
  found: RankedFinding[];
  /** [start, end) pairs of value-character runs long enough to hold a context-rule value. */
  runs: number[];
  /** True when no kind filter is set, so every rule runs. */
  unfiltered: boolean;
}

function passesBodyChecks(
  body: string,
  minEntropy: number,
  minClasses: number
): boolean {
  return (
    body.length >= 8 &&
    !looksLikePlaceholder(body) &&
    charClassCount(body) >= minClasses &&
    shannonEntropy(body) >= minEntropy
  );
}

function pushRuleMatch(
  scan: Scan,
  rule: PrefixRule | GatedRule,
  value: string,
  start: number
): void {
  const refinement: Refinement | false = rule.refine
    ? rule.refine(value, scan.text, start)
    : {};
  if (refinement === false) {
    return;
  }
  const prefix = refinement.prefix ?? rule.prefix;
  const body = value.slice(prefix);
  if (!passesBodyChecks(body, rule.minEntropy ?? 3, rule.minClasses ?? 2)) {
    return;
  }
  scan.found.push({
    type: "secret",
    kind: refinement.kind ?? rule.kind,
    start,
    end: start + value.length,
    severity: refinement.severity ?? rule.severity,
    confidence: refinement.confidence ?? rule.confidence,
    preview: previewSecret(value, prefix),
    priority: PRIORITY_STRUCTURED,
  });
}
// ---------------------------------------------------------------------------
// Lexer: one pass over the text. Vendor prefixes are dispatched at token
// starts through a two-character table, and runs of value characters are
// recorded for the context rules. There is no lookbehind anywhere: JSC
// (Bun, Safari) runs such regexes in its slow interpreter.
// ---------------------------------------------------------------------------

const ALNUM = asciiTable(ALNUM_CHARS);
/** Characters of the values context rules look for (hex, base62, base64, UUIDs). */
const VALUE_CHAR = asciiTable(`${ALNUM_CHARS}+/=_-`);
const MIN_CONTEXT_RUN = 24;

interface Bucket {
  /** Allowed third characters (any, when a prefix is only two characters long). */
  third: Uint8Array;
  rules: PrefixRule[];
  prefixes: string[][];
}

/** Prefix rules keyed by the first two characters of each prefix. */
const BUCKETS: Bucket[] = [];
/** Two-character key -> index into BUCKETS plus one (0 = no rule starts that way). */
const DISPATCH = new Int16Array(128 * 128);
for (const rule of PREFIX_RULES) {
  for (const prefix of rule.prefixes) {
    const slot = prefix.charCodeAt(0) * 128 + prefix.charCodeAt(1);
    if (DISPATCH[slot] === 0) {
      BUCKETS.push({ third: new Uint8Array(128), rules: [], prefixes: [] });
      DISPATCH[slot] = BUCKETS.length;
    }
    const bucket = BUCKETS[DISPATCH[slot] - 1];
    if (prefix.length > 2) {
      bucket.third[prefix.charCodeAt(2)] = 1;
    } else {
      bucket.third.fill(1);
    }
    const index = bucket.rules.indexOf(rule);
    if (index === -1) {
      bucket.rules.push(rule);
      bucket.prefixes.push([prefix]);
    } else {
      bucket.prefixes[index].push(prefix);
    }
  }
}

function startsWithAny(
  text: string,
  index: number,
  prefixes: string[]
): boolean {
  for (const prefix of prefixes) {
    if (text.startsWith(prefix, index)) {
      return true;
    }
  }
  return false;
}

function tryPrefixRules(scan: Scan, index: number, bucket: Bucket): void {
  const { text } = scan;
  for (let r = 0; r < bucket.rules.length; r++) {
    const rule = bucket.rules[r];
    const wanted =
      scan.unfiltered || wants(scan.filter, rule.kinds ?? [rule.kind]);
    if (!(wanted && startsWithAny(text, index, bucket.prefixes[r]))) {
      continue;
    }
    rule.pattern.lastIndex = index;
    const match = rule.pattern.exec(text);
    if (match) {
      pushRuleMatch(scan, rule, match[0], index);
    }
  }
}

function dispatchAt(scan: Scan, index: number, code: number): void {
  const text = scan.text;
  const next = text.charCodeAt(index + 1);
  const slot = next < 128 ? DISPATCH[code * 128 + next] : 0;
  if (slot === 0) {
    return;
  }
  const bucket = BUCKETS[slot - 1];
  const third = text.charCodeAt(index + 2);
  if (third < 128 && bucket.third[third] === 1) {
    tryPrefixRules(scan, index, bucket);
  }
}

/** Character classes for the lexer: 0 other, 1 "+/=", 2 "_-", 3 letter or digit. */
const CHAR_CLASS = new Uint8Array(128);
for (let code = 0; code < 128; code++) {
  if (ALNUM[code] === 1) {
    CHAR_CLASS[code] = 3;
  } else if (TOKEN_CHAR[code] === 1) {
    CHAR_CLASS[code] = 2;
  } else if (VALUE_CHAR[code] === 1) {
    CHAR_CLASS[code] = 1;
  }
}

/**
 * One pass over the text: tries vendor prefixes at every token start and
 * records runs of value characters for the context rules.
 */
function lex(scan: Scan): void {
  const { text, runs } = scan;
  const length = text.length;
  let previousClass = 0;
  let runStart = -1;
  for (let i = 0; i < length; i++) {
    const code = text.charCodeAt(i);
    const charClass = code < 128 ? CHAR_CLASS[code] : 0;
    if (charClass === 0) {
      if (runStart !== -1 && i - runStart >= MIN_CONTEXT_RUN) {
        runs.push(runStart, i);
      }
      runStart = -1;
    } else if (runStart === -1) {
      runStart = i;
    }
    if (charClass === 3 && previousClass < 2) {
      dispatchAt(scan, i, code);
    }
    previousClass = charClass;
  }
  if (runStart !== -1 && length - runStart >= MIN_CONTEXT_RUN) {
    runs.push(runStart, length);
  }
}

// ---------------------------------------------------------------------------
// Gated rules
// ---------------------------------------------------------------------------

/** Runs a gated rule in a window around each occurrence of its gate literal. */
function runGatedRule(scan: Scan, rule: GatedRule, gate: string): void {
  const { text } = scan;
  const [back, forward] = rule.window;
  const seen = new Set<number>();
  let at = text.indexOf(gate);
  while (at !== -1) {
    const from = Math.max(0, at - back - 1);
    const window = text.slice(from, at + gate.length + forward);
    for (const match of window.matchAll(rule.pattern)) {
      const value = match[1];
      const start = from + (match.index ?? 0) + match[0].length - value.length;
      // A match at the window's own start is only a boundary at the text start.
      const cut = start === from && from > 0;
      if (!(cut || seen.has(start))) {
        seen.add(start);
        pushRuleMatch(scan, rule, value, start);
      }
    }
    at = text.indexOf(gate, at + gate.length);
  }
}

function runGatedRules(scan: Scan): void {
  for (const rule of GATED_RULES) {
    if (!(scan.unfiltered || wants(scan.filter, rule.kinds ?? [rule.kind]))) {
      continue;
    }
    for (const gate of rule.gates) {
      if (scan.text.includes(gate)) {
        runGatedRule(scan, rule, gate);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Context rules: a generic value counts only near its provider's name
// ---------------------------------------------------------------------------

const CONTEXT_WINDOW = 300;
const CANDIDATE_VALUE = /[A-Za-z0-9+/_-]{24,}/g;
const KEY_WORDS = /key|token|secret|auth|bearer|credential|password/;
const CONTEXT_WORDS = new RegExp(
  Array.from(new Set(CONTEXT_RULES.flatMap((r) => r.words)))
    .sort((a, b) => b.length - a.length)
    .join("|"),
  "g"
);

function contextValueOk(value: string, rule: ContextRule): boolean {
  if (rule.reject?.(value)) {
    return false;
  }
  return passesBodyChecks(value, rule.minEntropy ?? 3, rule.minClasses ?? 2);
}

/** Offset (within `window`) just past the last occurrence of one of `words`, or -1. */
function contextEnd(window: string, words: string[]): number {
  let best = -1;
  for (const word of words) {
    const at = window.lastIndexOf(word);
    if (at !== -1) {
      best = Math.max(best, at + word.length);
    }
  }
  return best;
}

function applyContextRule(
  scan: Scan,
  rule: ContextRule,
  candidate: string,
  candidateStart: number,
  window: string
): void {
  const windowStart = candidateStart - window.length;
  for (const match of candidate.matchAll(rule.pattern)) {
    const value = match[1];
    const offset = (match.index ?? 0) + match[0].length - value.length;
    const start = candidateStart + offset;
    const visible = window + candidate.slice(0, offset).toLowerCase();
    const wordEnd = contextEnd(visible, rule.words);
    if (
      wordEnd === -1 ||
      windowStart + wordEnd < start - (rule.maxDistance ?? 100)
    ) {
      continue;
    }
    const keyWordOk =
      rule.requireKeyWord === false ||
      KEY_WORDS.test(visible.slice(Math.max(0, wordEnd - 24)));
    if (keyWordOk && contextValueOk(value, rule)) {
      scan.found.push({
        type: "secret",
        kind: rule.kind,
        start,
        end: start + value.length,
        severity: rule.severity,
        confidence: rule.confidence,
        preview: previewSecret(value, 0),
        priority: PRIORITY_CONTEXT,
      });
    }
  }
}

/** No context-rule value is longer than this; longer runs are other data. */
const MAX_CONTEXT_VALUE = 128;

function checkCandidate(scan: Scan, candidate: string, start: number): void {
  if (candidate.length > MAX_CONTEXT_VALUE) {
    return;
  }
  if (charClassCount(candidate) < 2 || shannonEntropy(candidate) < 3) {
    return;
  }
  const window = scan.text
    .slice(Math.max(0, start - CONTEXT_WINDOW), start)
    .toLowerCase();
  const words = new Set(window.match(CONTEXT_WORDS));
  const prefix = candidate.slice(0, 24).toLowerCase();
  for (const word of prefix.match(CONTEXT_WORDS) ?? []) {
    words.add(word);
  }
  if (words.size === 0) {
    return;
  }
  for (const rule of CONTEXT_RULES) {
    const relevant = rule.words.some((w) => words.has(w));
    if (relevant && wants(scan.filter, [rule.kind])) {
      applyContextRule(scan, rule, candidate, start, window);
    }
  }
}

function runContextRules(scan: Scan): void {
  const { text, runs } = scan;
  for (let i = 0; i < runs.length; i += 2) {
    const run = text.slice(runs[i], runs[i + 1]);
    // Context values are random hex or base62/base64: they contain digits.
    if (!hasDigit(run)) {
      continue;
    }
    for (const match of run.matchAll(CANDIDATE_VALUE)) {
      checkCandidate(scan, match[0], runs[i] + (match.index ?? 0));
    }
  }
}

// ---------------------------------------------------------------------------

function runStructuredScanners(scan: Scan): void {
  const { text, filter } = scan;
  if (text.includes("PRIVATE KEY") && wants(filter, PRIVATE_KEY_KINDS)) {
    scanPrivateKeys(scan);
  }
  if (text.includes("eyJ") && wants(filter, JWT_KINDS)) {
    scanJwts(scan);
  }
  if (text.includes("://") && wants(filter, URL_CREDENTIAL_KINDS)) {
    scanUrlCredentials(scan);
  }
  if (wants(filter, ASSIGNMENT_KINDS)) {
    scanAssignments(scan);
  }
}

/**
 * Finds credentials in model output: vendor API keys and tokens, private key
 * blocks, JWTs, credentials embedded in connection URLs, and high-entropy
 * values assigned to secret-looking names.
 *
 * Tuned for precision on LLM output, which often quotes *example* keys:
 * placeholder bodies (`sk-...`, `YOUR_API_KEY`, `xxxx`, `abcdef123456`) and
 * low-entropy values are skipped, and test-mode keys are reported as low.
 */
export function detectSecrets(
  text: string,
  options: SecretsOptions = {}
): OutputFinding[] {
  if (typeof text !== "string" || text.length < 8) {
    return [];
  }
  const scan: Scan = {
    text,
    filter: {
      kinds: options.kinds ? new Set(options.kinds) : null,
      exclude: options.exclude ? new Set(options.exclude) : null,
    },
    found: [],
    runs: [],
    unfiltered: !(options.kinds || options.exclude),
  };
  lex(scan);
  runGatedRules(scan);
  runContextRules(scan);
  runStructuredScanners(scan);
  return filterFindings(stripPriority(resolveOverlaps(scan.found)), options);
}
