/**
 * Command line of `zeroleaks-shield mcp-proxy`. Parsed by hand: the proxy
 * ships in the SDK, which has no runtime dependencies.
 */

import { CONNECTION_ID } from "./receipt";

export type OnDetection = "block" | "warn";
export type OnFlaggedTools = "drop" | "throw" | "warn";

export interface ProxyArgs {
  /** The server command, the first word after `--`. */
  command: string;
  /** The server command's own arguments, passed through untouched. */
  commandArgs: string[];
  policyFile?: string;
  pinsFile?: string;
  logFile?: string;
  reportKey?: string;
  reportId?: string;
  onDetection: OnDetection;
  onFlaggedTools: OnFlaggedTools;
}

export type ParsedArgs =
  | { kind: "help" }
  | { kind: "version" }
  | { kind: "error"; message: string }
  | { kind: "proxy"; args: ProxyArgs };

export const USAGE = `Usage: zeroleaks-shield mcp-proxy [options] -- <server command> [args...]

Runs a stdio MCP server behind Shield. Point your MCP host at this command
instead of the server: tool lists, tool calls, tool results, resources, and
prompts are checked locally. Reporting is off by default.

Options:
  --policy <file>             JSON tool policy: allow and deny lists, per-tool
                              labels, call limits, and destinations
  --pins <file>               Keep tool pins in this file across runs, so a
                              tool whose definition changes is flagged
  --log <file>                Append one JSON line per decision. Names and
                              reasons only, never arguments or results
  --report-key <file>         Private key from mcp-link. Requires --report-id
  --report-id <id>            Send signed tool decision counts to Platform.
                              Requires --report-key and --policy
  --on-detection <mode>       block (default) or warn: what happens to a tool
                              result, resource, or prompt with an injection
  --on-flagged-tools <mode>   drop (default), throw, or warn: what happens to
                              a poisoned or changed tool in tools/list
  -h, --help                  Show this help
  -v, --version               Show the version

Example:
  zeroleaks-shield mcp-proxy --policy policy.json -- npx -y your-mcp-server
`;

const ON_DETECTION: readonly OnDetection[] = ["block", "warn"];
const ON_FLAGGED_TOOLS: readonly OnFlaggedTools[] = ["drop", "throw", "warn"];

/** Options that take a value, by flag. */
const VALUE_FLAGS = new Set([
  "--policy",
  "--pins",
  "--log",
  "--report-key",
  "--report-id",
  "--on-detection",
  "--on-flagged-tools",
]);

function fail(message: string): ParsedArgs {
  return { kind: "error", message };
}

function isOneOf<T extends string>(
  allowed: readonly T[],
  value: string
): value is T {
  return allowed.some((item) => item === value);
}

function wrongChoice(
  flag: string,
  value: string,
  allowed: readonly string[]
): string {
  return `${flag} must be ${allowed.join(" or ")}, not ${JSON.stringify(value)}`;
}

/** Sets one option, or returns what is wrong with its value. */
function assign(args: ProxyArgs, flag: string, value: string): string | null {
  if (value === "") {
    return `${flag} needs a value`;
  }
  switch (flag) {
    case "--report-key":
      args.reportKey = value;
      return null;
    case "--report-id":
      args.reportId = value;
      return null;
    case "--policy":
      args.policyFile = value;
      return null;
    case "--pins":
      args.pinsFile = value;
      return null;
    case "--log":
      args.logFile = value;
      return null;
    case "--on-detection":
      if (!isOneOf(ON_DETECTION, value)) {
        return wrongChoice(flag, value, ON_DETECTION);
      }
      args.onDetection = value;
      return null;
    default:
      if (!isOneOf(ON_FLAGGED_TOOLS, value)) {
        return wrongChoice(flag, value, ON_FLAGGED_TOOLS);
      }
      args.onFlaggedTools = value;
      return null;
  }
}

/**
 * Reads the option at `own[index]` into `args`. Returns the index of the
 * option's last word, or what is wrong with it.
 */
function readOption(
  own: readonly string[],
  index: number,
  args: ProxyArgs,
  seen: Set<string>
): number | string {
  const token = own[index] ?? "";
  const equals = token.indexOf("=");
  const flag = equals === -1 ? token : token.slice(0, equals);
  if (!VALUE_FLAGS.has(flag)) {
    return token.startsWith("-")
      ? `unknown option ${JSON.stringify(flag)}`
      : `unexpected argument ${JSON.stringify(token)}: put the server command after "--"`;
  }
  if (seen.has(flag)) {
    return `${flag} was given more than once`;
  }
  seen.add(flag);
  const value = equals === -1 ? own[index + 1] : token.slice(equals + 1);
  if (value === undefined) {
    return `${flag} needs a value`;
  }
  return assign(args, flag, value) ?? (equals === -1 ? index + 1 : index);
}

/**
 * Parses what follows `mcp-proxy`. Everything after the first `--` is the
 * server command and is never read as an option, so a server's own flags
 * (`npx -y`, `--port`) can't be taken for the proxy's. The `--` is required
 * for the same reason.
 */
export function parseProxyArgs(argv: readonly string[]): ParsedArgs {
  const separator = argv.indexOf("--");
  const own = separator === -1 ? argv : argv.slice(0, separator);
  const args: ProxyArgs = {
    command: "",
    commandArgs: [],
    onDetection: "block",
    onFlaggedTools: "drop",
  };
  const seen = new Set<string>();
  for (let i = 0; i < own.length; i++) {
    const token = own[i];
    if (token === "-h" || token === "--help") {
      return { kind: "help" };
    }
    if (token === "-v" || token === "--version") {
      return { kind: "version" };
    }
    const last = readOption(own, i, args, seen);
    if (typeof last === "string") {
      return fail(last);
    }
    i = last;
  }
  if (separator === -1) {
    return fail('missing "--" before the server command');
  }
  const [command, ...commandArgs] = argv.slice(separator + 1);
  if (!command) {
    return fail('missing the server command after "--"');
  }
  if (args.reportKey || args.reportId) {
    if (
      !(
        args.reportKey &&
        args.reportId &&
        CONNECTION_ID.test(args.reportId) &&
        args.policyFile
      )
    ) {
      return fail(
        "Reporting needs --policy, --report-key and a valid --report-id."
      );
    }
    if (args.onDetection !== "block" || args.onFlaggedTools === "warn") {
      return fail(
        "Reporting requires blocking mode for detections and flagged tools."
      );
    }
  }
  args.command = command;
  args.commandArgs = commandArgs;
  return { kind: "proxy", args };
}
