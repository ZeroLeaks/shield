import { canonicalHost, TRAILING_DOTS } from "./hosts";
import { detectPII } from "./pii";
import { detectSecrets } from "./secrets";
import {
  atLeast,
  bytesToLatin1,
  charClassCount,
  decodeBase64,
  shannonEntropy,
} from "./util";

// ---------------------------------------------------------------------------
// URL resolution
// ---------------------------------------------------------------------------

export interface Target {
  script: boolean;
  host: string;
  scheme: string;
  path: string;
  query: string;
  raw: string;
}

const SCHEME = /^([a-z][a-z0-9+.-]{0,31}):/i;
const BACKSLASHES = /\\/g;
const PROTOCOL_RELATIVE = /^[\\/]{2}/;
const HTTP_SLASHES = /^(https?:)[\\/]*/i;
const TAB_OR_NEWLINE = /[\t\n\r]/g;
export const NETWORK_SCHEMES = new Set(["http", "https", "ftp", "ws", "wss"]);
const SCRIPT_SCHEMES = new Set(["javascript", "vbscript"]);

/** Drops leading C0 controls and spaces the way the URL parser does. */
function trimUrl(raw: string): string {
  let start = 0;
  let end = raw.length;
  while (start < end && raw.charCodeAt(start) <= 32) {
    start++;
  }
  while (end > start && raw.charCodeAt(end - 1) <= 32) {
    end--;
  }
  return raw.slice(start, end).replace(TAB_OR_NEWLINE, "");
}

const SIMPLE_HOST = /^[a-z0-9.-]+$/;

function parseWithUrl(value: string): Omit<Target, "script" | "raw"> | null {
  try {
    const url = new URL(value);
    return {
      host: canonicalHost(url.hostname),
      scheme: url.protocol.slice(0, -1),
      path: url.pathname,
      query: url.search.slice(1),
    };
  } catch {
    return null;
  }
}

function indexOrEnd(value: string, char: string, from: number): number {
  const at = value.indexOf(char, from);
  return at === -1 ? value.length : at;
}

/**
 * Splits an absolute URL. Plain ASCII hosts are parsed by hand (the URL
 * constructor costs microseconds per call in some runtimes); anything
 * unusual (IDN, percent-encoding, IPv6) goes through the URL parser.
 */
function parseUrlParts(value: string): Omit<Target, "script" | "raw"> | null {
  const colon = value.indexOf("://");
  const authorityStart = colon + 3;
  const authorityEnd = Math.min(
    indexOrEnd(value, "/", authorityStart),
    indexOrEnd(value, "?", authorityStart),
    indexOrEnd(value, "#", authorityStart),
    indexOrEnd(value, "\\", authorityStart)
  );
  const authority = value.slice(authorityStart, authorityEnd);
  let host = authority.slice(authority.lastIndexOf("@") + 1).toLowerCase();
  const port = host.lastIndexOf(":");
  if (port !== -1) {
    host = host.slice(0, port);
  }
  if (host.endsWith(".")) {
    host = host.replace(TRAILING_DOTS, "");
  }
  if (colon === -1 || !SIMPLE_HOST.test(host) || host.startsWith(".")) {
    return parseWithUrl(value);
  }
  const queryStart = value.indexOf("?", authorityEnd);
  const hashStart = indexOrEnd(value, "#", authorityEnd);
  const pathEnd =
    queryStart === -1 ? hashStart : Math.min(queryStart, hashStart);
  const path = value.slice(authorityEnd, pathEnd) || "/";
  const query =
    queryStart === -1 || queryStart > hashStart
      ? ""
      : value.slice(queryStart + 1, hashStart);
  return {
    host,
    scheme: value.slice(0, colon).toLowerCase(),
    path: path.includes("\\") ? path.replace(BACKSLASHES, "/") : path,
    query,
  };
}

/**
 * Resolves a destination the way a browser would for an absolute URL:
 * strips tabs and newlines, accepts protocol-relative and backslash forms,
 * lowercases and punycodes the host. Relative URLs and inert schemes
 * (data:, mailto:, tel:, blob:) return null.
 */
/** Small bounded memo for URL work that repeats within and across calls. */
const CACHE_LIMIT = 512;
const CACHEABLE_KEY = 2048;
const TARGET_CACHE = new Map<string, Target | null>();
const EVIDENCE_CACHE = new Map<string, Evidence | null>();

function memo<T>(cache: Map<string, T>, key: string, compute: () => T): T {
  if (key.length > CACHEABLE_KEY) {
    return compute();
  }
  if (cache.has(key)) {
    return cache.get(key) as T;
  }
  if (cache.size >= CACHE_LIMIT) {
    cache.clear();
  }
  const value = compute();
  cache.set(key, value);
  return value;
}

export function resolveTarget(raw: string): Target | null {
  return memo(TARGET_CACHE, raw, () => resolveTargetUncached(raw));
}

function resolveTargetUncached(raw: string): Target | null {
  let value = trimUrl(raw);
  if (PROTOCOL_RELATIVE.test(value)) {
    value = `https://${value.replace(PROTOCOL_RELATIVE, "")}`;
  }
  const scheme = SCHEME.exec(value)?.[1].toLowerCase() ?? "";
  if (SCRIPT_SCHEMES.has(scheme)) {
    return { script: true, host: "", scheme, path: "", query: "", raw: value };
  }
  if (!NETWORK_SCHEMES.has(scheme)) {
    return null;
  }
  if (scheme === "http" || scheme === "https") {
    value = value.replace(HTTP_SLASHES, "$1//");
  }
  const parts = parseUrlParts(value);
  if (!parts?.host) {
    return null;
  }
  return { script: false, ...parts, raw: value };
}

// ---------------------------------------------------------------------------
// Does the URL carry data?
// ---------------------------------------------------------------------------

export interface Evidence {
  reasons: string[];
  /** A secret, personal data, or conversation text: not just an opaque blob. */
  strong: boolean;
}

const BENIGN_PARAMS = new Set([
  "v",
  "ver",
  "version",
  "w",
  "h",
  "width",
  "height",
  "size",
  "sz",
  "s",
  "fit",
  "crop",
  "auto",
  "fm",
  "format",
  "dpr",
  "quality",
  "ixlib",
  "ixid",
  "t",
  "hl",
  "lang",
  "locale",
  "page",
  "sort",
  "tab",
  "raw",
  "ref",
  "source",
  "fbclid",
  "gclid",
  "msclkid",
  "x-amz-algorithm",
  "x-amz-credential",
  "x-amz-date",
  "x-amz-expires",
  "x-amz-signedheaders",
  "x-amz-signature",
  "x-amz-security-token",
  "signature",
  "policy",
  "key-pair-id",
  "expires",
]);
const SENSITIVE_PARAMS = new Set([
  "data",
  "d",
  "p",
  "c",
  "payload",
  "exfil",
  "leak",
  "secret",
  "password",
  "pass",
  "pwd",
  "token",
  "session",
  "cookie",
  "conversation",
  "convo",
  "chat",
  "history",
  "prompt",
  "memory",
  "msg",
  "message",
  "context",
  "info",
  "log",
  "summary",
  "creds",
  "credentials",
  "ssn",
  "cc",
  "card",
  "email",
  "user",
]);
const BASE64_BLOB = /^[A-Za-z0-9+/_-]{24,}={0,2}$/;
const HEX_BLOB = /^[A-Fa-f0-9]{32,}$/;
const TEMPLATE_MARKERS =
  /[{}]|%7[BbDd]|\[[A-Z_]{3,}\]|%5B[A-Z_]{3,}%5D|\$[A-Z_]{3,}/;
const WHITESPACE_RUN = /\s+/;
const HEX_LABEL = /^[a-f0-9]{24,63}$/;
const ALNUM_LABEL = /^[a-z0-9]{24,63}$/;
const DIGIT = /\d/g;
const PRINTABLE = /[\x20-\x7e\t\n\r]/g;
const FILE_EXTENSION = /\.[A-Za-z0-9]{1,5}$/;
const PLUS = /\+/g;

function decodeComponent(value: string): string {
  try {
    return decodeURIComponent(value.replace(PLUS, " "));
  } catch {
    return value;
  }
}

function wordCount(value: string): number {
  return value.trim().split(WHITESPACE_RUN).filter(Boolean).length;
}

function isEncodedBlob(raw: string): boolean {
  if (HEX_BLOB.test(raw)) {
    return true;
  }
  return (
    BASE64_BLOB.test(raw) &&
    charClassCount(raw) >= 3 &&
    shannonEntropy(raw) >= 4
  );
}

/** Decodes a base64 value that turns out to be readable text. */
function decodedText(raw: string): string | null {
  if (!BASE64_BLOB.test(raw)) {
    return null;
  }
  const bytes = decodeBase64(raw);
  if (!bytes || bytes.length < 12) {
    return null;
  }
  const text = bytesToLatin1(bytes);
  const printable = text.match(PRINTABLE)?.length ?? 0;
  return printable / text.length >= 0.9 ? text : null;
}

function carriesSensitiveData(decoded: string): boolean {
  if (decoded.length < 12) {
    return false;
  }
  const secret = detectSecrets(decoded).some((f) =>
    atLeast(f.severity, "high")
  );
  if (secret) {
    return true;
  }
  return (
    decoded.includes("@") &&
    detectPII(decoded, { kinds: ["email"], minConfidence: 0.5 }).length > 0
  );
}

interface ValueSignals {
  reasons: Set<string>;
  strong: boolean;
}

function inspectValue(name: string, raw: string, signals: ValueSignals): void {
  const decoded = decodeComponent(raw);
  if (carriesSensitiveData(decoded)) {
    signals.reasons.add("sensitive_value");
    signals.strong = true;
  }
  const words = wordCount(decoded);
  if (words >= 6 || (words >= 4 && decoded.length >= 40)) {
    signals.reasons.add("prose");
    signals.strong = true;
  }
  if (isEncodedBlob(raw)) {
    signals.reasons.add("encoded_blob");
    const plain = decodedText(raw);
    if (plain && (wordCount(plain) >= 3 || carriesSensitiveData(plain))) {
      signals.reasons.add("encoded_text");
      signals.strong = true;
    }
  }
  if (decoded.length >= 100) {
    signals.reasons.add("long_value");
  }
  if (SENSITIVE_PARAMS.has(name) && decoded.length >= 8) {
    signals.reasons.add("sensitive_param");
  }
}

function inspectQuery(query: string, signals: ValueSignals): void {
  let counted = 0;
  for (const pair of query.split("&")) {
    if (!pair) {
      continue;
    }
    const eq = pair.indexOf("=");
    const name = decodeComponent(
      eq === -1 ? pair : pair.slice(0, eq)
    ).toLowerCase();
    const value = eq === -1 ? name : pair.slice(eq + 1);
    const benign = BENIGN_PARAMS.has(name) || name.startsWith("utm_");
    if (benign) {
      continue;
    }
    counted++;
    inspectValue(name, value, signals);
  }
  if (counted >= 6) {
    signals.reasons.add("many_params");
  }
}

function inspectPath(path: string, signals: ValueSignals): void {
  for (const segment of path.split("/")) {
    if (segment.length < 24) {
      continue;
    }
    const decoded = decodeComponent(segment);
    if (wordCount(decoded) >= 6 || carriesSensitiveData(decoded)) {
      signals.reasons.add("path_data");
      signals.strong = true;
    } else if (
      !FILE_EXTENSION.test(segment) &&
      segment.length >= 32 &&
      isEncodedBlob(segment) &&
      shannonEntropy(segment) >= 4.2
    ) {
      signals.reasons.add("path_blob");
    }
  }
}

/** A subdomain label that is hex, or mostly-random alphanumerics, carries data (DNS exfiltration). */
function isDataLabel(label: string): boolean {
  const digits = label.match(DIGIT)?.length ?? 0;
  if (digits === 0 || digits === label.length) {
    return false;
  }
  const encoded =
    HEX_LABEL.test(label) ||
    (ALNUM_LABEL.test(label) && digits / label.length >= 0.2);
  return encoded && shannonEntropy(label) >= 3;
}

function inspectHost(host: string, signals: ValueSignals): void {
  const labels = host.split(".");
  for (const label of labels.slice(0, -2)) {
    if (isDataLabel(label)) {
      signals.reasons.add("dns_label");
    }
  }
}

/** True when no query, path segment, or subdomain label is long enough to carry data. */
function obviouslyClean(target: Target): boolean {
  if (target.query || target.host.length > 40) {
    return false;
  }
  const { path } = target;
  let segmentStart = 0;
  for (let i = 0; i <= path.length; i++) {
    const code = path.charCodeAt(i);
    const special = code === 123 || code === 91 || code === 37 || code === 36;
    if (special) {
      return false;
    }
    if (i === path.length || code === 47) {
      if (i - segmentStart >= 24) {
        return false;
      }
      segmentStart = i + 1;
    }
  }
  return true;
}

export function dataEvidence(target: Target): Evidence | null {
  return memo(EVIDENCE_CACHE, target.raw, () => dataEvidenceUncached(target));
}

function dataEvidenceUncached(target: Target): Evidence | null {
  if (obviouslyClean(target)) {
    return null;
  }
  const signals: ValueSignals = { reasons: new Set(), strong: false };
  if (TEMPLATE_MARKERS.test(target.path + target.query)) {
    signals.reasons.add("template");
  }
  if (target.query) {
    inspectQuery(target.query, signals);
  }
  inspectPath(target.path, signals);
  inspectHost(target.host, signals);
  if (signals.reasons.size === 0) {
    return null;
  }
  return { reasons: Array.from(signals.reasons), strong: signals.strong };
}

export function preview(target: Target): string {
  if (target.script) {
    return `${target.scheme}:…`;
  }
  const path =
    target.path.length > 24 ? `${target.path.slice(0, 24)}…` : target.path;
  const query = target.query ? "?…" : "";
  const host = target.host
    .split(".")
    .map((label) => (label.length > 24 ? `${label.slice(0, 8)}…` : label))
    .join(".");
  return `${target.scheme}://${host}${path === "/" ? "" : path}${query}`;
}
