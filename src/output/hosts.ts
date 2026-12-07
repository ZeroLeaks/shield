// ---------------------------------------------------------------------------
// Hosts and allowlists
// ---------------------------------------------------------------------------

export interface AllowRule {
  host: string;
  suffix: boolean;
}

const NON_ASCII = /[^ -~]/;
export const TRAILING_DOTS = /\.+$/;
const URL_SCHEME_PREFIX = /^[a-z][a-z0-9+.-]*:\/\//i;
const HOST_TERMINATOR = /[/?#\\]/;
const SUFFIX_MARKER = /^\*?\./;

function toAsciiHost(host: string): string {
  if (!NON_ASCII.test(host)) {
    return host;
  }
  try {
    return new URL(`http://${host}`).hostname;
  } catch {
    return host;
  }
}

/** Lowercase, punycode, no port, no trailing dot. Accepts a bare host or a URL. */
export function canonicalHost(input: string): string {
  let host = input.trim().toLowerCase();
  if (URL_SCHEME_PREFIX.test(host)) {
    host = host.slice(host.indexOf("//") + 2);
  }
  const cut = host.search(HOST_TERMINATOR);
  if (cut !== -1) {
    host = host.slice(0, cut);
  }
  const at = host.lastIndexOf("@");
  if (at !== -1) {
    host = host.slice(at + 1);
  }
  if (!host.startsWith("[")) {
    const colon = host.lastIndexOf(":");
    host = colon === -1 ? host : host.slice(0, colon);
  }
  return toAsciiHost(host.replace(TRAILING_DOTS, ""));
}

export function compileAllowlist(domains: readonly string[]): AllowRule[] {
  const rules: AllowRule[] = [];
  for (const entry of domains) {
    const trimmed = entry.trim();
    const suffix = trimmed.startsWith(".") || trimmed.startsWith("*.");
    const host = canonicalHost(trimmed.replace(SUFFIX_MARKER, ""));
    if (host) {
      rules.push({ host, suffix });
    }
  }
  return rules;
}

export function hostAllowed(
  host: string,
  rules: readonly AllowRule[]
): boolean {
  for (const rule of rules) {
    if (host === rule.host) {
      return true;
    }
    if (rule.suffix && host.endsWith(`.${rule.host}`)) {
      return true;
    }
  }
  return false;
}

/**
 * True when `host` is on the allowlist. Entries are exact hosts or suffixes
 * (".example.com" / "*.example.com", which also match the apex). Hosts and
 * entries are compared case-insensitively, without ports or trailing dots,
 * and in punycode.
 */
export function isAllowedHost(
  host: string,
  allowedDomains: readonly string[] = []
): boolean {
  const canonical = canonicalHost(host);
  return (
    canonical !== "" && hostAllowed(canonical, compileAllowlist(allowedDomains))
  );
}
