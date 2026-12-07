import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  COUNT_TIMEOUT_MS,
  createTokenCounter,
  type TokenCounter,
  type TokenCounterOptions,
  TokenizerStallError,
} from "../server/tokenizer";

const FAKE = fileURLToPath(
  new URL("./fixtures/fake-tokenizer.mjs", import.meta.url)
);
const dirs: string[] = [];
const counters: TokenCounter[] = [];

afterEach(() => {
  for (const counter of counters.splice(0)) {
    counter.close();
  }
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** A tokenizer whose processes behave as `scenario` in fake-tokenizer.mjs. */
async function counter(
  scenario: string,
  options: TokenCounterOptions = {}
): Promise<TokenCounter> {
  const dir = mkdtempSync(join(tmpdir(), "shield-tokenizer-"));
  dirs.push(dir);
  const python = join(dir, "python");
  writeFileSync(
    python,
    `#!/bin/sh\nexec "${process.execPath}" "${FAKE}" "$@"\n`
  );
  chmodSync(python, 0o755);
  const created = await createTokenCounter(
    python,
    join(dir, `${scenario}.json`),
    { timeoutMs: 150, startTimeoutMs: 10_000, ...options }
  );
  counters.push(created);
  return created;
}

describe.skipIf(process.platform === "win32")("native token counter", () => {
  it("counts texts one at a time", async () => {
    const tokens = await counter("ok");
    await expect(
      Promise.all([tokens.count("hello"), tokens.count("hi")])
    ).resolves.toEqual([5, 2]);
    expect(tokens.ready()).toBe(true);
  });

  it("works when its methods are passed on as bare functions", async () => {
    // The model detector receives `countTokens: counter.count`.
    const { count, ready, close } = await counter("ok");
    await expect(count("hello")).resolves.toBe(5);
    expect(ready()).toBe(true);
    close();
    expect(ready()).toBe(false);
  });

  it("fails a stalled count over inside the CPU lane's 5 s queue timeout by default", async () => {
    // A stalled count holds its request's CPU lane slot until it fails over;
    // requests queued behind it time out after 5 s (http.ts). Chaos run on
    // 2026-11-08: a 10 s timer let a stalled shield-base count 503 a queued
    // shield request.
    expect(COUNT_TIMEOUT_MS).toBeLessThanOrEqual(2500);
    const tokens = await counter("stall-first", {
      timeoutMs: undefined,
      startTimeoutMs: undefined,
    });
    const started = performance.now();
    await expect(tokens.count("hello")).resolves.toBe(5);
    const elapsed = performance.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(COUNT_TIMEOUT_MS - 50);
    expect(elapsed).toBeLessThan(4000);
  });

  it("replaces a stalled tokenizer and retries the count once", async () => {
    const onRespawn = vi.fn();
    const onUnavailable = vi.fn();
    const tokens = await counter("stall-first", { onRespawn, onUnavailable });
    await expect(tokens.count("hello")).resolves.toBe(5);
    expect(onRespawn).toHaveBeenCalledExactlyOnceWith("stall");
    expect(onUnavailable).not.toHaveBeenCalled();
    expect(tokens.ready()).toBe(true);
    const started = performance.now();
    await expect(tokens.count("again")).resolves.toBe(5);
    expect(performance.now() - started).toBeLessThan(100);
  });

  it("fails only the count that stalls twice and keeps counting", async () => {
    const onUnavailable = vi.fn();
    const tokens = await counter("stall-twice", { onUnavailable });
    await expect(tokens.count("hello")).rejects.toBeInstanceOf(
      TokenizerStallError
    );
    expect(tokens.ready()).toBe(true);
    await expect(tokens.count("hello")).resolves.toBe(5);
    expect(onUnavailable).not.toHaveBeenCalled();
  });

  it("does not hold a stalled text against the next one", async () => {
    const onUnavailable = vi.fn();
    const tokens = await counter("ok", {
      onUnavailable,
      maxConsecutiveFailures: 2,
    });
    await expect(tokens.count("stall")).rejects.toBeInstanceOf(
      TokenizerStallError
    );
    await expect(tokens.count("fine")).resolves.toBe(4);
    await expect(tokens.count("stall")).rejects.toBeInstanceOf(
      TokenizerStallError
    );
    await expect(tokens.count("fine")).resolves.toBe(4);
    expect(onUnavailable).not.toHaveBeenCalled();
    expect(tokens.ready()).toBe(true);
  });

  it("gives up after counts keep failing in a row", async () => {
    const onRespawn = vi.fn();
    const onUnavailable = vi.fn();
    const tokens = await counter("stall-always", { onRespawn, onUnavailable });
    for (let i = 0; i < 2; i++) {
      await expect(tokens.count("hello")).rejects.toBeInstanceOf(
        TokenizerStallError
      );
      expect(tokens.ready()).toBe(true);
    }
    await expect(tokens.count("hello")).rejects.toThrow("unavailable");
    expect(onUnavailable).toHaveBeenCalledExactlyOnceWith("stall");
    expect(onRespawn).toHaveBeenCalledTimes(5);
    expect(tokens.ready()).toBe(false);
    await expect(tokens.count("hello")).rejects.toThrow("unavailable");
  });

  it.each([
    ["exit-first", "exit"],
    ["garbage-first", "protocol"],
  ])("replaces a tokenizer after %s", async (scenario, reason) => {
    const onRespawn = vi.fn();
    const tokens = await counter(scenario, { onRespawn });
    await expect(tokens.count("hello")).resolves.toBe(5);
    expect(onRespawn).toHaveBeenCalledExactlyOnceWith(reason);
    expect(tokens.ready()).toBe(true);
  });

  it("gives up when a replacement tokenizer cannot start", async () => {
    const onUnavailable = vi.fn();
    const tokens = await counter("no-restart", { onUnavailable });
    await expect(tokens.count("hello")).rejects.toThrow("unavailable");
    expect(onUnavailable).toHaveBeenCalledExactlyOnceWith("tokenizer");
    expect(tokens.ready()).toBe(false);
  });

  it("refuses to start a tokenizer that never becomes ready", async () => {
    await expect(counter("never")).rejects.toThrow("initialize");
  });

  it("stops counting when closed, without reporting a failure", async () => {
    const onUnavailable = vi.fn();
    const tokens = await counter("ok", { onUnavailable });
    tokens.close();
    expect(tokens.ready()).toBe(false);
    await expect(tokens.count("hello")).rejects.toThrow("unavailable");
    expect(onUnavailable).not.toHaveBeenCalled();
  });

  it("requires absolute paths", async () => {
    await expect(createTokenCounter("python3", "/x.json")).rejects.toThrow(
      "absolute"
    );
  });
});
