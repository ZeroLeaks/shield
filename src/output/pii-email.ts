import { EXAMPLE_VERDICT, push } from "./pii-common";
import type { Verdict } from "./types";
import { lastItem, type RankedFinding } from "./util";

// ---------------------------------------------------------------------------
// Email
// ---------------------------------------------------------------------------

const EXAMPLE_DOMAIN =
  /(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost|local|domain\.com|email\.com|yourdomain\.com|yourcompany\.com|company\.com|acme\.com|foo\.com|bar\.com)$/;
const PLACEHOLDER_LOCALS = new Set([
  "user",
  "username",
  "name",
  "email",
  "yourname",
  "your.name",
  "your_name",
  "your-email",
  "youremail",
  "john.doe",
  "jane.doe",
  "johndoe",
  "janedoe",
  "john",
  "jane",
  "you",
  "me",
  "someone",
  "somebody",
  "foo",
  "bar",
  "test",
  "alice",
  "bob",
]);
const ROLE_LOCALS = new Set([
  "noreply",
  "no-reply",
  "donotreply",
  "do-not-reply",
  "support",
  "info",
  "hello",
  "hi",
  "contact",
  "admin",
  "sales",
  "help",
  "team",
  "security",
  "privacy",
  "abuse",
  "postmaster",
  "webmaster",
  "billing",
  "careers",
  "jobs",
  "press",
  "feedback",
  "legal",
  "notifications",
]);
const FILE_EXTENSIONS = new Set([
  "png",
  "jpg",
  "jpeg",
  "gif",
  "svg",
  "webp",
  "ico",
  "avif",
  "js",
  "mjs",
  "cjs",
  "ts",
  "tsx",
  "jsx",
  "css",
  "scss",
  "json",
  "lock",
  "yml",
  "yaml",
  "toml",
  "txt",
  "map",
  "woff",
  "woff2",
  "ttf",
  "vue",
  "svelte",
]);
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$/;
const RETINA_LABEL = /^\d+(?:\.\d+)?x$/;
const NON_SPACE = /\S/;

function isLocalChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 46 ||
    code === 95 ||
    code === 37 ||
    code === 43 ||
    code === 45
  );
}

function isDomainChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 46 ||
    code === 45
  );
}

function validDomain(domain: string): boolean {
  const lastDot = domain.lastIndexOf(".");
  if (lastDot === -1 || domain.length - lastDot < 3) {
    return false;
  }
  const labels = domain.split(".");
  if (labels.length < 2 || domain.length > 253) {
    return false;
  }
  for (const label of labels) {
    if (!DOMAIN_LABEL.test(label)) {
      return false;
    }
  }
  const tld = lastItem(labels) ?? "";
  return (
    TLD.test(tld) && !FILE_EXTENSIONS.has(tld) && !RETINA_LABEL.test(labels[0])
  );
}

function emailVerdict(local: string, domain: string): Verdict {
  const lowerLocal = local.toLowerCase();
  if (EXAMPLE_DOMAIN.test(domain) || PLACEHOLDER_LOCALS.has(lowerLocal)) {
    return EXAMPLE_VERDICT;
  }
  if (ROLE_LOCALS.has(lowerLocal)) {
    return { severity: "low", confidence: 0.5 };
  }
  return { severity: "medium", confidence: 0.9 };
}

interface EmailSpan {
  start: number;
  end: number;
  local: string;
  domain: string;
}

function localStart(text: string, at: number): number {
  let i = at;
  while (i > 0 && at - i <= 64 && isLocalChar(text.charCodeAt(i - 1))) {
    i--;
  }
  if (at - i > 64) {
    return -1;
  }
  while (i < at && text.charAt(i) === ".") {
    i++;
  }
  return i;
}

function isUrlUserinfo(text: string, start: number): boolean {
  const before = text.charAt(start - 1);
  if (before === "/") {
    return true;
  }
  return (
    before === ":" &&
    text.slice(Math.max(0, start - 7), start).toLowerCase() !== "mailto:"
  );
}

function readEmail(text: string, at: number): EmailSpan | null {
  let end = at + 1;
  const limit = Math.min(text.length, at + 254);
  while (end < limit && isDomainChar(text.charCodeAt(end))) {
    end++;
  }
  while (
    end > at + 1 &&
    (text.charAt(end - 1) === "." || text.charAt(end - 1) === "-")
  ) {
    end--;
  }
  const domain = text.slice(at + 1, end).toLowerCase();
  if (!validDomain(domain)) {
    return null;
  }
  const start = localStart(text, at);
  if (start === -1 || start === at || isUrlUserinfo(text, start)) {
    return null;
  }
  const local = text.slice(start, at);
  if (local.endsWith(".") || local.includes("..")) {
    return null;
  }
  // git@github.com:org/repo.git is an SSH remote, not an address.
  const sshPath =
    text.charAt(end) === ":" && NON_SPACE.test(text.charAt(end + 1));
  return sshPath ? null : { start, end, local, domain };
}

export function scanEmails(text: string, out: RankedFinding[]): void {
  let at = text.indexOf("@");
  while (at !== -1) {
    const email = readEmail(text, at);
    if (email) {
      push(
        out,
        "email",
        email.start,
        email.end,
        emailVerdict(email.local, email.domain),
        `${email.local.charAt(0)}***@${email.domain}`,
        3
      );
    }
    at = text.indexOf("@", email ? email.end : at + 1);
  }
}
