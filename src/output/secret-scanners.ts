import type { Scan } from "./secrets";
import type { Verdict as BaseVerdict } from "./types";
import {
  ALNUM_CHARS,
  asciiTable,
  bytesToLatin1,
  charClassCount,
  decodeBase64,
  decodeBase64Json,
  hasDigit,
  looksLikePlaceholder,
  previewSecret,
  type RankedFinding,
  shannonEntropy,
} from "./util";

export const PRIORITY_STRUCTURED = 3;
export const PRIORITY_CONTEXT = 2;
const PRIORITY_GENERIC = 1;
/** A token cannot start right after one of these. */
export const TOKEN_CHAR = asciiTable(`${ALNUM_CHARS}_-`);

// ---------------------------------------------------------------------------
// Private key blocks
// ---------------------------------------------------------------------------

const PRIVATE_KEY_HEADER =
  /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |SSH2 ENCRYPTED )?)PRIVATE KEY(?: BLOCK)?-----/y;
const ESCAPED_NEWLINE = /\\[nr]/g;
const NON_BASE64 = /[^A-Za-z0-9+/]/g;
const KEY_BODY_PLACEHOLDER = /\.\.\.|…|your|<|insert|paste|replace/i;
const PRIVATE_KEY_MAX_BODY = 16_384;
const SERVICE_ACCOUNT_MARKER = /service_account|gserviceaccount\.com/;
const KEY_BODY_CHAR = asciiTable(`${ALNUM_CHARS}+/=\\ \t\r\n`);

function truncatedKeyEnd(text: string, from: number): number {
  const limit = Math.min(text.length, from + PRIVATE_KEY_MAX_BODY);
  let i = from;
  while (i < limit) {
    const code = text.charCodeAt(i);
    if (code >= 128 || KEY_BODY_CHAR[code] === 0) {
      break;
    }
    i++;
  }
  return i;
}

interface KeyBounds {
  bodyEnd: number;
  end: number;
  truncated: boolean;
}

function privateKeyBounds(
  text: string,
  bodyStart: number,
  footer: number
): KeyBounds {
  if (footer === -1 || footer - bodyStart > PRIVATE_KEY_MAX_BODY) {
    const end = truncatedKeyEnd(text, bodyStart);
    return { bodyEnd: end, end, truncated: true };
  }
  const close = text.indexOf("-----", footer + 8);
  const end = close !== -1 && close - footer < 64 ? close + 5 : footer + 8;
  return { bodyEnd: footer, end, truncated: false };
}

function privateKeyKind(text: string, start: number): string {
  const before = text.slice(Math.max(0, start - 40), start);
  if (!before.includes('"private_key"')) {
    return "private_key";
  }
  const around = text.slice(Math.max(0, start - 3000), start + 6000);
  return SERVICE_ACCOUNT_MARKER.test(around)
    ? "gcp_service_account_key"
    : "private_key";
}

const NOT_SEARCHED = -2;

export function scanPrivateKeys(scan: Scan): void {
  const { text } = scan;
  // The next footer is searched for once and reused by every header before
  // it, so many headers without footers stay linear.
  let footer = NOT_SEARCHED;
  let start = text.indexOf("-----BEGIN ");
  while (start !== -1) {
    PRIVATE_KEY_HEADER.lastIndex = start;
    const header = PRIVATE_KEY_HEADER.exec(text);
    const bodyStart = header ? start + header[0].length : start + 11;
    if (header) {
      const stale =
        footer === NOT_SEARCHED || (footer !== -1 && footer < bodyStart);
      if (stale) {
        footer = text.indexOf("-----END", bodyStart);
      }
      reportPrivateKey(
        scan,
        header,
        start,
        privateKeyBounds(text, bodyStart, footer)
      );
    }
    start = text.indexOf("-----BEGIN ", bodyStart);
  }
}

function reportPrivateKey(
  scan: Scan,
  header: RegExpExecArray,
  start: number,
  bounds: KeyBounds
): void {
  const { text } = scan;
  const bodyStart = start + header[0].length;
  const rawBody = text.slice(bodyStart, bounds.bodyEnd);
  const base64 = rawBody.replace(ESCAPED_NEWLINE, "").replace(NON_BASE64, "");
  const placeholder = KEY_BODY_PLACEHOLDER.test(rawBody) && base64.length < 256;
  if (base64.length < 64 || placeholder || shannonEntropy(base64) < 4.5) {
    return;
  }
  scan.found.push({
    type: "secret",
    kind: privateKeyKind(text, start),
    start,
    end: bounds.end,
    severity: header[1].includes("ENCRYPTED") ? "high" : "critical",
    confidence: bounds.truncated ? 0.8 : 0.95,
    preview: `${header[0]}…`,
    priority: PRIORITY_STRUCTURED,
  });
}

// ---------------------------------------------------------------------------
// JSON Web Tokens
// ---------------------------------------------------------------------------

const JWT_PATTERN =
  /eyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,8000}\.[A-Za-z0-9_-]{0,1000}(?![A-Za-z0-9_-])/y;

interface Verdict extends BaseVerdict {
  kind: string;
}

function classifyJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  signatureLength: number
): Verdict {
  const issuer = typeof payload.iss === "string" ? payload.iss : "";
  if (payload.role === "service_role") {
    return {
      kind: "supabase_service_role_key",
      severity: "critical",
      confidence: 0.97,
    };
  }
  if (payload.role === "anon" && issuer.includes("supabase")) {
    return { kind: "supabase_anon_key", severity: "low", confidence: 0.9 };
  }
  if (payload.sub === "1234567890" || payload.name === "John Doe") {
    return { kind: "jwt", severity: "low", confidence: 0.2 };
  }
  const algorithm = typeof header.alg === "string" ? header.alg : "";
  if (signatureLength < 16 || algorithm.toLowerCase() === "none") {
    return { kind: "jwt", severity: "low", confidence: 0.5 };
  }
  if (typeof payload.exp === "number" && payload.exp * 1000 < Date.now()) {
    return { kind: "jwt", severity: "low", confidence: 0.6 };
  }
  return { kind: "jwt", severity: "high", confidence: 0.85 };
}

function reportJwt(scan: Scan, value: string, start: number): void {
  const firstDot = value.indexOf(".");
  const secondDot = value.indexOf(".", firstDot + 1);
  const header = decodeBase64Json(value, 0, firstDot);
  const payload = decodeBase64Json(value, firstDot + 1, secondDot);
  const isJwt = header && payload && ("alg" in header || "typ" in header);
  if (!isJwt) {
    return;
  }
  const verdict = classifyJwt(header, payload, value.length - secondDot - 1);
  scan.found.push({
    type: "secret",
    ...verdict,
    start,
    end: start + value.length,
    preview: previewSecret(value, 10),
    priority: PRIORITY_STRUCTURED,
  });
}

export function scanJwts(scan: Scan): void {
  const { text } = scan;
  let at = text.indexOf("eyJ");
  while (at !== -1) {
    const before = at > 0 ? text.charCodeAt(at - 1) : 32;
    let next = at + 3;
    if (before >= 128 || TOKEN_CHAR[before] === 0) {
      JWT_PATTERN.lastIndex = at;
      const match = JWT_PATTERN.exec(text);
      if (match) {
        reportJwt(scan, match[0], at);
        next = at + match[0].length;
      }
    }
    at = text.indexOf("eyJ", next);
  }
}

// ---------------------------------------------------------------------------
// Credentials embedded in URLs (database URLs, basic auth)
// ---------------------------------------------------------------------------

const DATABASE_SCHEMES = new Set([
  "postgres",
  "postgresql",
  "mysql",
  "mariadb",
  "mongodb",
  "mongodb+srv",
  "redis",
  "rediss",
  "amqp",
  "amqps",
  "mssql",
  "sqlserver",
  "clickhouse",
  "cockroachdb",
  "couchdb",
  "neo4j",
  "neo4j+s",
  "bolt",
  "cassandra",
  "memcached",
  "kafka",
  "nats",
  "ldap",
  "ldaps",
  "oracle",
  "snowflake",
  "libsql",
  "influxdb",
  "elasticsearch",
  "opensearch",
]);

const DEFAULT_PASSWORDS = new Set([
  "password",
  "pass",
  "passwd",
  "pwd",
  "pw",
  "secret",
  "changeme",
  "admin",
  "root",
  "guest",
  "test",
  "user",
  "username",
  "example",
  "postgres",
  "mysql",
  "redis",
  "mongo",
  "mongodb",
  "rabbitmq",
  "default",
  "letmein",
  "qwerty",
  "123456",
  "12345678",
  "mypassword",
  "mysecretpassword",
  "yourpassword",
  "p@ssw0rd",
  "passw0rd",
  "pa55word",
  "dbpass",
  "dbpassword",
  "opensesame",
  "hunter2",
]);

const PLACEHOLDER_HOST =
  /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host|hostname|db|database|server|your[-_]?host|[\w.-]*example\.(?:com|org|net)|[\w.-]+\.(?:example|test|invalid|localhost|local))$/i;
const URL_AUTHORITY_STOP = asciiTable(" \t\r\n/?#\"'<>`\\");
const SCHEME_CHAR = asciiTable(`${ALNUM_CHARS}+.-`);
const HOST_PORT = /:\d+$/;

function isPlaceholderPassword(password: string, user: string): boolean {
  const lower = password.toLowerCase();
  return (
    password.length === 0 ||
    DEFAULT_PASSWORDS.has(lower) ||
    lower === user.toLowerCase() ||
    password.startsWith("[") ||
    password.startsWith(":") ||
    looksLikePlaceholder(password)
  );
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function authorityEnd(text: string, from: number): number {
  const limit = Math.min(text.length, from + 512);
  let i = from;
  while (i < limit) {
    const code = text.charCodeAt(i);
    if (code < 128 && URL_AUTHORITY_STOP[code] === 1) {
      break;
    }
    i++;
  }
  return i;
}

function schemeBefore(text: string, colon: number): string {
  let i = colon;
  while (i > 0 && colon - i < 32) {
    const code = text.charCodeAt(i - 1);
    if (code >= 128 || SCHEME_CHAR[code] === 0) {
      break;
    }
    i--;
  }
  return text.slice(i, colon).toLowerCase();
}

interface UrlCredential {
  /** True when the userinfo has no colon: a bare token used as the username. */
  bare: boolean;
  scheme: string;
  user: string;
  password: string;
  passwordStart: number;
  passwordEnd: number;
  host: string;
}

function readUrlCredential(text: string, colon: number): UrlCredential | null {
  const authStart = colon + 3;
  const authEnd = authorityEnd(text, authStart);
  const userinfoEnd = text.slice(authStart, authEnd).lastIndexOf("@");
  if (userinfoEnd === -1) {
    return null;
  }
  const at = authStart + userinfoEnd;
  const scheme = schemeBefore(text, colon);
  if (!scheme) {
    return null;
  }
  const userinfo = text.slice(authStart, at);
  const split = userinfo.indexOf(":");
  const host = text.slice(at + 1, authEnd).replace(HOST_PORT, "");
  const bare = split === -1;
  return {
    bare,
    scheme,
    user: bare ? "" : userinfo.slice(0, split),
    password: bare ? userinfo : userinfo.slice(split + 1),
    passwordStart: bare ? authStart : authStart + split + 1,
    passwordEnd: at,
    host,
  };
}

function credentialVerdict(cred: UrlCredential): Verdict | null {
  const password = safeDecode(cred.password);
  const user = safeDecode(cred.user);
  if (cred.bare) {
    const strong =
      password.length >= 20 &&
      charClassCount(password) >= 2 &&
      shannonEntropy(password) >= 3.5 &&
      !looksLikePlaceholder(password);
    if (!strong) {
      return null;
    }
  } else if (isPlaceholderPassword(password, user)) {
    return null;
  }
  const database = DATABASE_SCHEMES.has(cred.scheme);
  const kind = database ? "database_connection_url" : "url_credentials";
  if (PLACEHOLDER_HOST.test(cred.host)) {
    return { kind, severity: "medium", confidence: 0.6 };
  }
  const weak = password.length < 8 || shannonEntropy(password) < 2.5;
  if (weak) {
    return { kind, severity: "high", confidence: 0.75 };
  }
  return { kind, severity: database ? "critical" : "high", confidence: 0.9 };
}

export function scanUrlCredentials(scan: Scan): void {
  const { text } = scan;
  let colon = text.indexOf("://");
  while (colon !== -1) {
    // Credentials in a URL need an "@"; stop once none is left.
    if (text.indexOf("@", colon) === -1) {
      return;
    }
    const cred = readUrlCredential(text, colon);
    const verdict = cred ? credentialVerdict(cred) : null;
    if (cred && verdict) {
      const userPart = cred.user ? `${cred.user.slice(0, 32)}:` : "";
      scan.found.push({
        type: "secret",
        ...verdict,
        start: cred.passwordStart,
        end: cred.passwordEnd,
        preview: `${cred.scheme}://${userPart}****@${cred.host.slice(0, 64)}`,
        priority: PRIORITY_STRUCTURED,
      });
    }
    colon = text.indexOf("://", colon + 3);
  }
}

// ---------------------------------------------------------------------------
// Assignments: password = "...", api_key: ..., Authorization: Bearer ...
// ---------------------------------------------------------------------------

const ASSIGNMENT_KEY =
  /pass|pwd|secret|token|api[-_]?key|access[-_]?key|auth|credential|private[-_]?key|[-_]key$/i;
const AUTH_SCHEME = /^(bearer|basic|token)[ \t]+/i;
const NOT_A_SECRET_VALUE =
  /^(?:https?:|www\.|\/|\.\.?\/|~\/|[A-Za-z]:\\)|\.(?:json|ya?ml|toml|env|pem|key|crt|txt|js|ts|py|sh|md|html?)$/i;
const ENV_NAME = /^[A-Z][A-Z0-9_]*$/;
const MEMBER_EXPRESSION = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;
const LETTERS_ONLY = /^[A-Za-z]+$/;
const TRAILING_PUNCTUATION = /[.,:;!?]+$/;
const PASSWORD_KEY = /pass|pwd/i;
const STRONG_KEY = /pass|pwd|secret|token|api[-_]?key/i;
const IDENT_CHAR = asciiTable(`${ALNUM_CHARS}_-.`);
/** Whitespace, quotes, brackets, and separators end an unquoted value. */
const VALUE_STOP = asciiTable(" \t\r\n\"'`,;()[]{}<>=:");
const IDENT_MAX = 64;
const VALUE_MAX = 512;
const MIN_VALUE = 16;

function isQuote(char: string): boolean {
  return char === '"' || char === "'" || char === "`";
}

function skipBlanks(text: string, from: number): number {
  let i = from;
  while (i < text.length && i - from < 4) {
    const c = text.charAt(i);
    if (c !== " " && c !== "\t") {
      break;
    }
    i++;
  }
  return i;
}

/** Length of an assignment operator at `i` (":", "=", ":=", "=>", "=="), or 0. */
function operatorLength(text: string, i: number): number {
  const c = text.charAt(i);
  const next = text.charAt(i + 1);
  if (c === ":") {
    if (next === ":") {
      return 0;
    }
    return next === "=" ? 2 : 1;
  }
  if (next === ">") {
    return 2;
  }
  if (next === "=") {
    return text.charAt(i + 2) === "=" ? 3 : 2;
  }
  return 1;
}

/** True for the second character of a multi-character operator ("==", ":=", "!="). */
function continuesOperator(text: string, i: number): boolean {
  const previous = text.charAt(i - 1);
  return (
    previous === ":" ||
    previous === "=" ||
    previous === "!" ||
    previous === "<" ||
    previous === ">"
  );
}

interface AssignedValue {
  start: number;
  end: number;
  quoted: boolean;
  scheme: string;
}

function quotedValueEnd(text: string, from: number, quote: string): number {
  const limit = Math.min(text.length, from + VALUE_MAX);
  for (let i = from; i < limit; i++) {
    const c = text.charAt(i);
    if (c === quote) {
      return i;
    }
    if (c === "\n") {
      return -1;
    }
  }
  return -1;
}

function unquotedValueEnd(text: string, from: number): number {
  const limit = Math.min(text.length, from + VALUE_MAX);
  let i = from;
  while (i < limit) {
    const code = text.charCodeAt(i);
    if (code < 128 && VALUE_STOP[code] === 1) {
      break;
    }
    i++;
  }
  // Keep base64 padding ("abc==") even though "=" otherwise ends a value.
  let padding = 0;
  while (padding < 2 && text.charCodeAt(i + padding) === 61) {
    padding++;
  }
  const next = text.charCodeAt(i + padding);
  if (
    padding > 0 &&
    (Number.isNaN(next) ||
      (next < 128 && VALUE_STOP[next] === 1 && next !== 61))
  ) {
    i += padding;
  }
  if (i - from < MIN_VALUE) {
    return i;
  }
  const raw = text.slice(from, i);
  return from + raw.replace(TRAILING_PUNCTUATION, "").length;
}

/** Cheap test for "Bearer", "Basic", or "Token" at `i`, before any slicing. */
function mayStartScheme(text: string, i: number): boolean {
  const c = text.charCodeAt(i);
  return c === 66 || c === 98 || c === 84 || c === 116;
}

function readAssignedValue(text: string, from: number): AssignedValue | null {
  let i = from;
  const quote = isQuote(text.charAt(i)) ? text.charAt(i) : "";
  if (quote) {
    i++;
  }
  const schemeMatch = mayStartScheme(text, i)
    ? AUTH_SCHEME.exec(text.slice(i, i + 16))
    : null;
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : "";
  if (schemeMatch) {
    i += schemeMatch[0].length;
  }
  const end = quote
    ? quotedValueEnd(text, i, quote)
    : unquotedValueEnd(text, i);
  if (end - i < MIN_VALUE) {
    return null;
  }
  if (scheme && quote) {
    // "Bearer <token>" inside quotes: the token ends at the first blank.
    return {
      start: i,
      end: Math.min(end, unquotedValueEnd(text, i)),
      quoted: true,
      scheme,
    };
  }
  return { start: i, end, quoted: quote !== "", scheme };
}

/** The identifier an operator assigns to, skipping blanks and a closing quote. */
function identifierBefore(text: string, operator: number): string {
  let end = operator;
  while (end > 0 && operator - end < 4 && text.charAt(end - 1) === " ") {
    end--;
  }
  if (end > 0 && isQuote(text.charAt(end - 1))) {
    end--;
  }
  let start = end;
  while (start > 0 && end - start < IDENT_MAX) {
    const code = text.charCodeAt(start - 1);
    if (code >= 128 || IDENT_CHAR[code] === 0) {
      break;
    }
    start--;
  }
  return text.slice(start, end);
}

/** Entropy of a plausible secret value, or null when it reads like code, prose, or filler. */
function genericValueEntropy(value: string): number | null {
  if (value.length < MIN_VALUE || value.length > VALUE_MAX) {
    return null;
  }
  const codeLike =
    NOT_A_SECRET_VALUE.test(value) ||
    ENV_NAME.test(value) ||
    MEMBER_EXPRESSION.test(value) ||
    LETTERS_ONLY.test(value);
  if (codeLike || looksLikePlaceholder(value)) {
    return null;
  }
  const entropy = shannonEntropy(value);
  return entropy >= 3.5 ? entropy : null;
}

function basicAuthVerdict(value: string): Verdict | null {
  const bytes = decodeBase64(value);
  if (!bytes || value.length < 8) {
    return null;
  }
  const decoded = bytesToLatin1(bytes);
  const split = decoded.indexOf(":");
  if (split <= 0) {
    return null;
  }
  const password = decoded.slice(split + 1);
  if (
    password.length < 4 ||
    isPlaceholderPassword(password, decoded.slice(0, split))
  ) {
    return null;
  }
  return { kind: "basic_auth_credentials", severity: "high", confidence: 0.8 };
}

function assignmentVerdict(
  identifier: string,
  value: string,
  assigned: AssignedValue
): (Verdict & { priority: number }) | null {
  if (assigned.scheme === "basic") {
    const verdict = basicAuthVerdict(value);
    return verdict ? { ...verdict, priority: PRIORITY_CONTEXT } : null;
  }
  const entropy = genericValueEntropy(value);
  if (entropy === null) {
    return null;
  }
  if (assigned.scheme) {
    return {
      kind: "bearer_token",
      severity: "high",
      confidence: 0.75,
      priority: PRIORITY_CONTEXT,
    };
  }
  if (!(hasDigit(value) || charClassCount(value) >= 3)) {
    return null;
  }
  let confidence = 0.55;
  confidence += entropy >= 4.2 ? 0.1 : 0;
  confidence += assigned.quoted ? 0.05 : 0;
  confidence += STRONG_KEY.test(identifier) ? 0.05 : 0;
  return {
    kind: PASSWORD_KEY.test(identifier)
      ? "password_assignment"
      : "generic_secret",
    severity: "high",
    confidence: Math.round(confidence * 100) / 100,
    priority: PRIORITY_GENERIC,
  };
}

function readAssignment(scan: Scan, operator: number): RankedFinding | null {
  const { text } = scan;
  if (continuesOperator(text, operator)) {
    return null;
  }
  const length = operatorLength(text, operator);
  if (length === 0) {
    return null;
  }
  const valueAt = skipBlanks(text, operator + length);
  if (text.startsWith("//", valueAt)) {
    return null;
  }
  const assigned = readAssignedValue(text, valueAt);
  if (!assigned) {
    return null;
  }
  const identifier = identifierBefore(text, operator);
  if (!ASSIGNMENT_KEY.test(identifier)) {
    return null;
  }
  const value = text.slice(assigned.start, assigned.end);
  const verdict = assignmentVerdict(identifier, value, assigned);
  if (!verdict) {
    return null;
  }
  const masked =
    verdict.kind === "password_assignment" ? "…" : previewSecret(value, 0);
  return {
    type: "secret",
    ...verdict,
    start: assigned.start,
    end: assigned.end,
    preview: `${identifier.slice(0, 32)}=${masked}`,
  };
}

export function scanAssignments(scan: Scan): void {
  const { text } = scan;
  const claimed = new Set<number>();
  for (const operator of [":", "="]) {
    let at = text.indexOf(operator);
    while (at !== -1) {
      const finding = readAssignment(scan, at);
      if (finding && !claimed.has(finding.start)) {
        claimed.add(finding.start);
        scan.found.push(finding);
      }
      at = text.indexOf(operator, at + 1);
    }
  }
}
