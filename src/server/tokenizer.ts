import { type ChildProcess, spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import { createInterface, type Interface } from "node:readline";

// Native tokenizers avoids transformers.js's quadratic full-text token counting.
// Request text exists only in the process pipe and memory; nothing is written to disk.
// Counts follow model/special-tokens.ts: a special token's id in caller text
// counts as the ids of its literal read as plain text (the unknown token
// excepted), so the count matches the ids the model reads.
export const TOKEN_COUNT_SCRIPT = `
import json, sys
from tokenizers import Tokenizer
tokenizer = Tokenizer.from_file(sys.argv[1])
tokenizer.no_padding()
tokenizer.no_truncation()
with open(sys.argv[1], encoding="utf-8") as file:
    model = json.load(file).get("model") or {}
if model.get("type") == "Unigram":
    unknown = model.get("unk_id")
else:
    unknown = tokenizer.token_to_id(model["unk_token"]) if model.get("unk_token") else None
special = {i: t.content for i, t in tokenizer.get_added_tokens_decoder().items() if t.special and i != unknown and t.content}
def encode(text):
    return tokenizer.encode(text, add_special_tokens=False).ids
def plain(text):
    ids = encode(text)
    if not any(i in special for i in ids):
        return ids
    if len(text) < 2:
        raise SystemExit("tokenizer encodes a single character as a special token")
    return plain(text[0]) + plain(text[1:])
escaped = {i: len(plain(content)) for i, content in special.items()}
print("ready", flush=True)
for line in sys.stdin:
    text = json.loads(line)
    print(sum(escaped.get(i, 1) for i in encode(text)), flush=True)
`;

/**
 * How long one count may take before its tokenizer is replaced. The slowest
 * real count measured, 200,000 CJK characters on the Large tokenizer, takes
 * about 0.2 s. A stall therefore holds a request, and the CPU lane slot it
 * occupies, for about this long plus a restart and a retry: well inside the
 * server's 5 s queue timeout, so requests queued behind it still run.
 */
export const COUNT_TIMEOUT_MS = 2000;
/** How long a replacement tokenizer may take to start (loading takes about 0.5 s). */
export const START_TIMEOUT_MS = 10_000;

/** Why a tokenizer process was replaced. */
export type TokenizerRespawnReason = "stall" | "exit" | "protocol";
/** Why the tokenizer gave up: it cannot start again, or every count keeps failing. */
export type TokenizerFailure = "stall" | "tokenizer";

/**
 * A count that failed twice, on the tokenizer it started on and on a fresh
 * one. Only the request that asked for it fails; the counter stays usable.
 */
export class TokenizerStallError extends Error {
  readonly scope = "request" as const;

  constructor() {
    super("Native tokenizer stalled");
  }
}

export interface TokenCounter {
  count(text: string): Promise<number>;
  ready(): boolean;
  close(): void;
}

export interface TokenCounterOptions {
  /** A tokenizer process was replaced after a stall, an exit, or bad output. */
  onRespawn?(reason: TokenizerRespawnReason): void;
  /** The counter gave up for good; the model process that owns it should go. */
  onUnavailable?(reason: TokenizerFailure): void;
  /** How long one count may take. Default `COUNT_TIMEOUT_MS`. */
  timeoutMs?: number;
  /** How long a tokenizer process may take to start. Default `START_TIMEOUT_MS`. */
  startTimeoutMs?: number;
  /** Requests whose count failed in a row before the counter gives up. Default 3. */
  maxConsecutiveFailures?: number;
}

class CountFailure extends Error {
  readonly reason: TokenizerRespawnReason;

  constructor(reason: TokenizerRespawnReason) {
    super("Native tokenizer count failed");
    this.reason = reason;
  }
}

interface Native {
  child: ChildProcess;
  lines: Interface;
  /** Settles the line being waited for; undefined when idle. */
  awaiting?: {
    resolve(line: string): void;
    reject(reason: CountFailure): void;
  };
  dead: boolean;
}

function launch(python: string, tokenizerPath: string): Native {
  const child = spawn(python, ["-u", "-c", TOKEN_COUNT_SCRIPT, tokenizerPath], {
    stdio: ["pipe", "pipe", "ignore"],
    env: { ...process.env, TOKENIZERS_PARALLELISM: "false" },
  });
  const native: Native = {
    child,
    lines: createInterface({ input: child.stdout as NodeJS.ReadableStream }),
    dead: false,
  };
  const exited = (): void => kill(native, "exit");
  child.once("error", exited);
  child.once("exit", exited);
  child.stdin?.on("error", exited);
  native.lines.on("line", (line: string) => {
    const waiting = native.awaiting;
    native.awaiting = undefined;
    if (waiting) {
      waiting.resolve(line);
    } else {
      kill(native, "protocol");
    }
  });
  return native;
}

/**
 * Stops a tokenizer for good. SIGKILL, because a stopped or swapped-out
 * process may not act on SIGTERM until it runs again.
 */
function kill(native: Native, reason: TokenizerRespawnReason): void {
  if (native.dead) {
    return;
  }
  native.dead = true;
  const waiting = native.awaiting;
  native.awaiting = undefined;
  waiting?.reject(new CountFailure(reason));
  native.lines.close();
  native.child.kill("SIGKILL");
}

/** The next line from `native`, or a failure after `timeoutMs`. */
function receive(
  native: Native,
  timeoutMs: number,
  request?: string
): Promise<string> {
  return new Promise((resolve, reject) => {
    if (native.dead || native.awaiting) {
      reject(new CountFailure(native.dead ? "exit" : "protocol"));
      return;
    }
    const timer = setTimeout(() => kill(native, "stall"), timeoutMs);
    native.awaiting = {
      resolve: (line) => {
        clearTimeout(timer);
        resolve(line);
      },
      reject: (reason) => {
        clearTimeout(timer);
        reject(reason);
      },
    };
    if (request !== undefined) {
      native.child.stdin?.write(request);
    }
  });
}

async function start(
  python: string,
  tokenizerPath: string,
  timeoutMs: number
): Promise<Native> {
  const native = launch(python, tokenizerPath);
  const line = await receive(native, timeoutMs).catch(() => undefined);
  if (line !== "ready") {
    kill(native, "protocol");
    throw new Error("Native tokenizer failed to initialize");
  }
  return native;
}

/** The native tokenizer behind a `TokenCounter`, replaced when it stalls or dies. */
class NativeTokenCounter implements TokenCounter {
  private native: Native | undefined;
  private closed = false;
  /** Counts in a row that failed even after a retry. */
  private failures = 0;
  private previous: Promise<unknown> = Promise.resolve();
  private readonly python: string;
  private readonly tokenizerPath: string;
  private readonly options: TokenCounterOptions;

  constructor(
    python: string,
    tokenizerPath: string,
    native: Native,
    options: TokenCounterOptions
  ) {
    this.python = python;
    this.tokenizerPath = tokenizerPath;
    this.native = native;
    this.options = options;
  }

  // Arrow properties: callers pass `count` on as a bare function
  // (`countTokens: counter.count`), so it must not depend on `this` binding.
  readonly ready = (): boolean => !this.closed;

  readonly close = (): void => {
    this.closed = true;
    if (this.native) {
      kill(this.native, "exit");
    }
  };

  readonly count = (text: string): Promise<number> => {
    const result = this.previous.then(() => this.countNow(text));
    this.previous = result.catch(() => undefined);
    return result;
  };

  private giveUp(reason: TokenizerFailure): never {
    this.close();
    this.options.onUnavailable?.(reason);
    throw new Error("Native tokenizer unavailable");
  }

  private async countOnce(text: string): Promise<number> {
    const native = this.native;
    if (!native || native.dead) {
      throw new CountFailure("exit");
    }
    const line = await receive(
      native,
      this.options.timeoutMs ?? COUNT_TIMEOUT_MS,
      `${JSON.stringify(text)}\n`
    );
    const value = Number(line);
    if (!Number.isSafeInteger(value) || value < 0) {
      kill(native, "protocol");
      throw new CountFailure("protocol");
    }
    return value;
  }

  private async respawn(reason: TokenizerRespawnReason): Promise<void> {
    if (this.native) {
      kill(this.native, reason);
    }
    this.native = undefined;
    let native: Native;
    try {
      native = await start(
        this.python,
        this.tokenizerPath,
        this.options.startTimeoutMs ?? START_TIMEOUT_MS
      );
    } catch {
      this.giveUp("tokenizer");
    }
    if (this.closed) {
      kill(native, "exit");
      throw new Error("Native tokenizer unavailable");
    }
    this.native = native;
    this.options.onRespawn?.(reason);
  }

  private async countNow(text: string): Promise<number> {
    for (let attempt = 0; ; attempt++) {
      if (this.closed) {
        throw new Error("Native tokenizer unavailable");
      }
      try {
        const value = await this.countOnce(text);
        this.failures = 0;
        return value;
      } catch (error) {
        await this.recover(error, attempt >= 1);
      }
    }
  }

  /**
   * After a failed count: rethrow anything but a tokenizer failure, give up
   * after too many failed counts in a row, else replace the tokenizer, and
   * fail the count if it was already a retry.
   */
  private async recover(error: unknown, retried: boolean): Promise<void> {
    if (this.closed) {
      throw new Error("Native tokenizer unavailable");
    }
    if (!(error instanceof CountFailure)) {
      throw error;
    }
    const limit = this.options.maxConsecutiveFailures ?? 3;
    if (retried && ++this.failures >= limit) {
      this.giveUp("stall");
    }
    // The next count, or the retry, gets a fresh tokenizer.
    await this.respawn(error.reason);
    if (retried) {
      throw new TokenizerStallError();
    }
  }
}

/**
 * Counts tokens with a native tokenizer in its own process, one text at a
 * time. A count that stalls past `timeoutMs`, a tokenizer that exits, or a
 * reply that is not a count replaces the tokenizer process and retries the
 * count once; if that fails too, only that count fails, with
 * `TokenizerStallError`. The counter gives up, and calls `onUnavailable`,
 * when a replacement cannot start or `maxConsecutiveFailures` counts in a
 * row have failed.
 */
export async function createTokenCounter(
  python: string,
  tokenizerPath: string,
  options: TokenCounterOptions = {}
): Promise<TokenCounter> {
  if (!(isAbsolute(python) && isAbsolute(tokenizerPath))) {
    throw new Error(
      "Native tokenizer requires absolute local executable and artifact paths"
    );
  }
  const native = await start(
    python,
    tokenizerPath,
    options.startTimeoutMs ?? START_TIMEOUT_MS
  );
  return new NativeTokenCounter(python, tokenizerPath, native, options);
}
