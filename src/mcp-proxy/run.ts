/**
 * Runs the MCP proxy as a process: starts the wrapped server, connects the
 * host on stdin and stdout to it through the proxy, and ends both together.
 * stdout carries protocol messages only; everything else goes to stderr.
 */

import { type ChildProcess, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { constants } from "node:os";
import type { DetectOptions } from "../detect";
import { createHostedDetector } from "../hosted";
import { createToolPolicy, type ToolPolicy } from "../policy";
import type { ToolPins } from "../tools";
import type { ProxyArgs } from "./args";
import { fullCoverageOptions } from "./coverage";
import { type DecisionLog, openDecisionLog } from "./decision-log";
import { createLineReader } from "./jsonrpc";
import { createPinsSaver, loadPins, type PinsSaver } from "./pins-file";
import { PolicyFileError, parsePolicyFile } from "./policy-file";
import { createMcpProxy } from "./proxy";
import { createReporter, type ProxyReporter } from "./reporting";

/** Bad arguments or a bad policy, pins, or log file. */
export const EXIT_USAGE = 2;
/** The server command could not be started, as a shell reports it. */
const EXIT_NOT_FOUND = 127;
const EXIT_NOT_EXECUTABLE = 126;
const EXIT_FAILURE = 1;
const SIGNAL_EXIT_BASE = 128;
/** The longest single message either side may send. */
const MAX_MESSAGE_BYTES = 64 * 1024 * 1024;
/** How long requests in flight may take to finish once the host is gone. */
const DRAIN_MS = 5000;
/** How long the server gets to exit before the next, harder, signal. */
const GRACE_MS = 2000;
const STOP_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;

function say(message: string): void {
  process.stderr.write(`zeroleaks-shield: ${message}\n`);
}

function detailOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function signalExitCode(signal: NodeJS.Signals): number {
  return SIGNAL_EXIT_BASE + (constants.signals[signal] ?? 0);
}

/** Resolves after `ms`, or as soon as `settled` does. Never keeps the process alive. */
function within(ms: number, settled: Promise<unknown>): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref();
    const done = (): void => {
      clearTimeout(timer);
      resolve();
    };
    settled.then(done, done);
  });
}

interface Setup {
  policy?: ToolPolicy;
  pins?: ToolPins;
  pinsSaver?: PinsSaver;
  log?: DecisionLog;
  reporter?: ProxyReporter;
  detect?: DetectOptions;
}

/** Reads the policy and pins files and opens the log. Reports what is wrong and returns `null` when one can't be used. */
function setUp(args: ProxyArgs): Setup | null {
  const setup: Setup = {};
  let policyText = "";
  if (args.hosted) {
    try {
      setup.detect = fullCoverageOptions(
        createHostedDetector({ model: args.model }),
        (args.onIncompleteCoverage ?? "block") === "block"
      );
    } catch (error) {
      say(`cannot use --hosted: ${detailOf(error)}`);
      return null;
    }
  }
  if (args.policyFile !== undefined) {
    try {
      policyText = readFileSync(args.policyFile, "utf8");
      setup.policy = createToolPolicy(parsePolicyFile(policyText));
    } catch (error) {
      const problems =
        error instanceof PolicyFileError ? error.problems : [detailOf(error)];
      say(
        `invalid policy file ${args.policyFile}:\n${problems.map((problem) => `  - ${problem}`).join("\n")}`
      );
      return null;
    }
  }
  if (args.pinsFile !== undefined) {
    const file = args.pinsFile;
    try {
      setup.pins = loadPins(file);
    } catch (error) {
      say(`cannot use pins file ${file}: ${detailOf(error)}`);
      return null;
    }
    setup.pinsSaver = createPinsSaver(file, setup.pins, (error) => {
      say(`cannot save pins to ${file}: ${detailOf(error)}`);
    });
  }
  if (args.logFile !== undefined) {
    const file = args.logFile;
    try {
      setup.log = openDecisionLog(file, (error) => {
        say(`cannot write to log ${file}: ${detailOf(error)}`);
      });
    } catch (error) {
      say(`cannot open log ${file}: ${detailOf(error)}`);
      return null;
    }
  }
  if (args.reportKey && args.reportId) {
    try {
      setup.reporter = createReporter(
        args.reportKey,
        args.reportId,
        policyText,
        say
      );
    } catch {
      setup.log?.close();
      say(
        "Cannot open the signing key. Check ownership, permissions and the report link."
      );
      return null;
    }
  }
  return setup;
}

function spawnFailure(command: string, error: unknown): number {
  const code = (error as NodeJS.ErrnoException).code;
  const hint =
    process.platform === "win32" && (code === "ENOENT" || code === "EINVAL")
      ? ' (on Windows, start .cmd launchers such as npx through "cmd /c": -- cmd /c npx ...)'
      : "";
  say(`cannot start ${JSON.stringify(command)}: ${detailOf(error)}${hint}`);
  if (code === "ENOENT") {
    return EXIT_NOT_FOUND;
  }
  return code === "EACCES" ? EXIT_NOT_EXECUTABLE : EXIT_FAILURE;
}

/** What `npx -p <package>` and `npm exec -c` leave in the environment of the command they run. */
const NPM_EXEC_VARIABLES = new Set(["npm_config_package", "npm_config_call"]);

/**
 * The proxy's own environment, for the server. One thing is taken out: when
 * the proxy itself was started with `npx -p <package>`, npm leaves that
 * package in the environment, and a server started with `npx` would read it
 * as its own `-p` and fail to find its command. With `--hosted`, the
 * Shield key stays with the proxy too.
 */
function serverEnvironment(hosted: boolean): NodeJS.ProcessEnv {
  const fromNpm = process.env.npm_command === "exec";
  if (!(fromNpm || hosted)) {
    return process.env;
  }
  // Built as a plain record: an app that augments `ProcessEnv` with required
  // keys (Next.js does) would reject an object that starts out empty.
  const env: Record<string, string | undefined> = {};
  for (const [name, value] of Object.entries(process.env)) {
    const withheld =
      (fromNpm && NPM_EXEC_VARIABLES.has(name.toLowerCase())) ||
      (hosted && name.toUpperCase() === "ZEROLEAKS_API_KEY");
    if (!withheld) {
      env[name] = value;
    }
  }
  return env as NodeJS.ProcessEnv;
}

/** Starts the server with the proxy's environment and working directory, its stderr on the proxy's. */
function start(args: ProxyArgs): Promise<ChildProcess> {
  return new Promise((resolve, reject) => {
    const child = spawn(args.command, args.commandArgs, {
      env: serverEnvironment(args.hosted === true),
      stdio: ["pipe", "pipe", "inherit"],
      windowsHide: true,
    });
    child.once("error", reject);
    child.once("spawn", () => {
      child.off("error", reject);
      resolve(child);
    });
  });
}

/**
 * Runs the proxy until the server exits, the host closes stdin, or a signal
 * arrives, and resolves with the exit code: the server's own when it exited
 * by itself, 0 when the host closed the connection, and 128 plus the signal
 * number for a signal. The server has exited or been killed when this
 * resolves.
 */
export async function runProxy(args: ProxyArgs): Promise<number> {
  const setup = setUp(args);
  if (!setup) {
    return EXIT_USAGE;
  }
  let child: ChildProcess;
  try {
    child = await start(args);
  } catch (error) {
    setup.log?.close();
    await setup.reporter?.close();
    return spawnFailure(args.command, error);
  }
  const { stdin: toChild, stdout: fromChild } = child;
  if (!(toChild && fromChild)) {
    child.kill("SIGKILL");
    setup.log?.close();
    await setup.reporter?.close();
    say("cannot reach the server's stdin and stdout");
    return EXIT_FAILURE;
  }

  const running = (): boolean =>
    child.exitCode === null && child.signalCode === null;
  /** The last resort against an orphan: runs however the proxy exits. */
  const killOnExit = (): void => {
    if (running()) {
      child.kill("SIGKILL");
    }
  };
  process.once("exit", killOnExit);

  let hostDraining = false;
  let childDraining = false;
  const proxy = createMcpProxy({
    io: {
      toHost(line) {
        if (!(process.stdout.write(`${line}\n`) || hostDraining)) {
          // The host reads slower than the server writes: stop reading the server until it catches up.
          hostDraining = true;
          fromChild.pause();
          process.stdout.once("drain", () => {
            hostDraining = false;
            fromChild.resume();
          });
        }
      },
      toServer(line) {
        if (!toChild.writable) {
          return;
        }
        if (!(toChild.write(`${line}\n`) || childDraining)) {
          childDraining = true;
          process.stdin.pause();
          toChild.once("drain", () => {
            childDraining = false;
            process.stdin.resume();
          });
        }
      },
      diagnostic: say,
    },
    detect: setup.detect,
    onDetection: args.onDetection,
    onFlaggedTools: args.onFlaggedTools,
    onIncompleteCoverage: args.onIncompleteCoverage,
    policy: setup.policy,
    pins: setup.pins,
    log: {
      write(decision) {
        setup.log?.write(decision);
        setup.reporter?.observe(decision);
      },
    },
    onToolsListed: () => {
      setup.pinsSaver?.save();
    },
  });

  return await new Promise<number>((resolve) => {
    const closed = new Promise<void>((done) => {
      child.once("close", () => done());
    });
    /** The exit code, once something has decided the proxy is ending. */
    let ending: number | undefined;
    const signalHandlers = new Map<NodeJS.Signals, () => void>();

    const finish = async (code: number): Promise<void> => {
      process.stdin.pause();
      process.stdin.unref?.();
      for (const [signal, handler] of signalHandlers) {
        process.off(signal, handler);
      }
      process.off("exit", killOnExit);
      await setup.pinsSaver?.save();
      setup.log?.close();
      await setup.reporter?.close();
      resolve(code);
    };

    /**
     * Ends the server: closes its stdin and runs `first`, then SIGTERM and
     * SIGKILL if it stays. The last wait is bounded too: a process the server
     * started can hold its stdout open after the server itself is gone.
     */
    const stopChild = async (first?: () => void): Promise<void> => {
      toChild.end();
      const steps = [first, () => child.kill("SIGTERM")];
      for (const step of steps) {
        if (!running()) {
          break;
        }
        step?.();
        await within(GRACE_MS, closed);
      }
      killOnExit();
      await within(GRACE_MS, closed);
    };

    const end = (code: number, stop: () => Promise<void>): void => {
      if (ending !== undefined) {
        return;
      }
      ending = code;
      stop()
        .catch((error: unknown) => {
          say(`error while stopping: ${detailOf(error)}`);
          killOnExit();
        })
        .then(() => finish(code));
    };

    for (const signal of STOP_SIGNALS) {
      const handler = (): void => {
        end(signalExitCode(signal), () =>
          stopChild(() => {
            child.kill(signal);
          })
        );
      };
      signalHandlers.set(signal, handler);
      process.on(signal, handler);
    }

    /** The host closed its end: let requests in flight finish, then close the server's stdin. */
    const hostGone = (): void => {
      end(0, async () => {
        await within(DRAIN_MS, proxy.idle());
        await stopChild();
      });
    };

    const fatal = (message: string): void => {
      say(message);
      end(EXIT_FAILURE, () =>
        stopChild(() => {
          child.kill("SIGTERM");
        })
      );
    };

    child.once("close", (code, signal) => {
      proxy.serverClosed();
      const own = signal ? signalExitCode(signal) : (code ?? EXIT_FAILURE);
      // Answers already on their way to the host still go out before the proxy exits.
      end(own, () => proxy.idle());
    });
    child.on("error", (error) => {
      say(`server process error: ${detailOf(error)}`);
    });
    // A write to a server that just exited fails; its "close" ends the proxy.
    toChild.on("error", () => undefined);

    const hostReader = createLineReader(
      MAX_MESSAGE_BYTES,
      (line) => proxy.fromHost(line),
      () => fatal("the host sent a message over 64 MB; stopping")
    );
    const serverReader = createLineReader(
      MAX_MESSAGE_BYTES,
      (line) => proxy.fromServer(line),
      () => fatal("the server sent a message over 64 MB; stopping")
    );
    fromChild.on("data", (chunk: Buffer) => serverReader.push(chunk));
    fromChild.on("error", () => undefined);
    process.stdin.on("data", (chunk: Buffer) => hostReader.push(chunk));
    process.stdin.once("end", hostGone);
    process.stdin.on("error", hostGone);
    // The host stopped reading: nothing more can be answered.
    process.stdout.on("error", hostGone);
  });
}
