#!/usr/bin/env node
/**
 * The `zeroleaks-shield` command. It has one subcommand, `mcp-proxy`, and
 * loads nothing but this package: no MCP SDK, no network.
 */

import { USAGE as PROXY_USAGE, parseProxyArgs } from "./mcp-proxy/args";
import { EXIT_USAGE, runProxy } from "./mcp-proxy/run";

/** Set by the build. Absent when the source runs unbuilt. */
declare const __SHIELD_VERSION__: string | undefined;

const VERSION =
  typeof __SHIELD_VERSION__ === "string" ? __SHIELD_VERSION__ : "0.0.0-dev";

const USAGE = `Usage: zeroleaks-shield <command> [options]

Commands:
  mcp-proxy    Run a stdio MCP server behind Shield

Options:
  -h, --help       Show this help
  -v, --version    Show the version

Run "zeroleaks-shield mcp-proxy --help" for the proxy's options.
`;

function usageError(message: string, hint: string): number {
  process.stderr.write(`zeroleaks-shield: ${message}\n${hint}\n`);
  return EXIT_USAGE;
}

/** Runs the command line and resolves with the exit code. */
async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command === undefined || command === "-h" || command === "--help") {
    process.stdout.write(USAGE);
    return command === undefined ? EXIT_USAGE : 0;
  }
  if (command === "-v" || command === "--version") {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (command !== "mcp-proxy") {
    return usageError(
      `unknown command ${JSON.stringify(command)}`,
      'Run "zeroleaks-shield --help" for usage.'
    );
  }
  const parsed = parseProxyArgs(rest);
  switch (parsed.kind) {
    case "help":
      process.stdout.write(PROXY_USAGE);
      return 0;
    case "version":
      process.stdout.write(`${VERSION}\n`);
      return 0;
    case "error":
      return usageError(
        parsed.message,
        'Run "zeroleaks-shield mcp-proxy --help" for usage.'
      );
    default:
      return await runProxy(parsed.args);
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    // Exit once what was written to the host has left the process.
    process.stdout.write("", () => process.exit(code));
  },
  (error: unknown) => {
    const detail = error instanceof Error ? error.message : String(error);
    process.stderr.write(`zeroleaks-shield: ${detail}\n`);
    process.exit(1);
  }
);
