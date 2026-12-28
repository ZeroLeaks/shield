import { createPublicKey, verify } from "node:crypto";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { parseProxyArgs } from "../mcp-proxy/args";
import { receiptMessage } from "../mcp-proxy/receipt";
import { createReporter, createReportLink } from "../mcp-proxy/reporting";

const PRIVATE_DATA = /private_tool|other-tool|private-path|PRIVATE KEY/;
const id = "a".repeat(32);
const dirs: string[] = [];
function setup() {
  const dir = mkdtempSync(join(tmpdir(), "proxy-report-"));
  dirs.push(dir);
  const file = join(dir, "policy.json");
  const key = join(dir, "key");
  const policy = JSON.stringify({ deny: ["private_tool"] });
  writeFileSync(file, policy);
  const args = ["scan", file, key, "private_tool"];
  const descriptor = createReportLink(args);
  return { args, descriptor, key, policy };
}

afterEach(() => {
  vi.useRealTimers();
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("keeps proxy reporting opt-in and requires an enforcing policy", () => {
  const args = [
    "--policy",
    "policy.json",
    "--report-id",
    id,
    "--report-key",
    "key",
  ];
  const command = ["--", "test-server"];
  expect(parseProxyArgs([...args, ...command])).toMatchObject({
    kind: "proxy",
    args: { reportId: id, reportKey: "key" },
  });
  for (const invalid of [
    args.slice(2),
    args.slice(0, 4),
    [...args, "--on-detection", "warn"],
    [...args, "--on-flagged-tools", "warn"],
  ]) {
    expect(parseProxyArgs([...invalid, ...command]).kind).toBe("error");
  }
});

it("signs only selected counters, never the private key, argument paths or tool names", async () => {
  const { args, descriptor, key, policy } = setup();
  expect(descriptor).not.toContain("private_tool");
  expect(descriptor).not.toContain("PRIVATE KEY");
  expect(() => createReportLink(args)).toThrow();
  if (process.platform !== "win32") {
    expect(statSync(key).mode.toString(8).slice(-2)).toBe("00");
  }
  const send = vi.fn(
    async (_url: string | URL | Request, _options?: RequestInit) =>
      new Response(null, { status: 204 })
  );
  const reporter = createReporter(key, id, policy, vi.fn(), send);
  const base = { tool: "private_tool", kind: "tool_call" as const };
  reporter.observe({
    ...base,
    action: "blocked",
    reason: "denied_tool",
    ids: ["private-path"],
  });
  reporter.observe({ ...base, action: "allowed", reason: "allowed" });
  reporter.observe({ ...base, action: "blocked", reason: "arguments" });
  reporter.observe({
    ...base,
    action: "blocked",
    reason: "injection",
    kind: "tool_result",
  });
  reporter.observe({
    ...base,
    action: "allowed",
    reason: "allowed",
    tool: "other-tool",
  });
  expect(send).not.toHaveBeenCalled();
  await reporter.close();
  const [url, options] = send.mock.calls[0];
  expect(url).toBe("https://zeroleaks.ai/api/v1/shield/receipts");
  expect(options?.redirect).toBe("error");
  const text = String(options?.body);
  expect(text).not.toMatch(PRIVATE_DATA);
  const row = JSON.parse(text);
  expect(row.publicKey).toBe(JSON.parse(descriptor).publicKey);
  expect(row.counts).toMatchObject([
    { forwarded: 1, refused: 1, otherBlocked: 1 },
  ]);
  const publicKey = createPublicKey(
    JSON.parse(readFileSync(key, "utf8")).privateKey
  );
  expect(
    verify(
      "sha256",
      Buffer.from(receiptMessage(row)),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(row.signature, "hex")
    )
  ).toBe(true);
});

it("coalesces activity, recovers lost deliveries and sends nothing while idle", async () => {
  vi.useFakeTimers();
  const { key, policy } = setup();
  const warn = vi.fn();
  const send = vi
    .fn(
      async (_url: string | URL | Request, _options?: RequestInit) =>
        new Response(null, { status: 204 })
    )
    .mockRejectedValueOnce(new Error("private-url"));
  const reporter = createReporter(key, id, policy, warn, send);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(send).not.toHaveBeenCalled();
  const decision = {
    tool: "private_tool",
    kind: "tool_call",
    action: "blocked",
    reason: "call_limit",
  } as const;
  reporter.observe(decision);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(warn).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(warn.mock.calls)).not.toContain("private-url");
  reporter.observe(decision);
  await vi.advanceTimersByTimeAsync(60_000);
  await reporter.close();
  expect(send).toHaveBeenCalledTimes(2);
  expect(JSON.parse(String(send.mock.calls[1][1]?.body))).toMatchObject({
    sequence: 2,
    counts: [{ refused: 2 }],
  });
});

it.each(["rejected", "expired"])(
  "stops sending after a connection is %s",
  async (state) => {
    vi.useFakeTimers();
    const { key, policy } = setup();
    const warn = vi.fn();
    const send = vi.fn(async () => new Response(null, { status: 403 }));
    const reporter = createReporter(key, id, policy, warn, send);
    const decision = {
      tool: "private_tool",
      kind: "tool_call",
      action: "allowed",
      reason: "allowed",
    } as const;
    if (state === "expired") {
      vi.setSystemTime(Date.now() + 86_400_000);
    }
    reporter.observe(decision);
    await vi.advanceTimersByTimeAsync(60_000);
    reporter.observe(decision);
    await vi.advanceTimersByTimeAsync(60_000);
    await reporter.close();
    expect(send).toHaveBeenCalledTimes(state === "expired" ? 0 : 1);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      expect.stringContaining("reporting stopped")
    );
  }
);
