import { describe, expect, it, vi } from "vitest";
import { type DetectResult, detectAsync } from "../detect";
import {
  attachHooks,
  type BatchItem,
  type DetectorHooks,
  hooksOf,
} from "../detector-hooks";
import { createHostedDetector, type HostedDetectOptions } from "../hosted";
import { parseProxyArgs } from "../mcp-proxy/args";
import {
  coveragePieces,
  ensureFullCoverage,
  fullCoverageOptions,
  MAX_CHECKED_LENGTH,
  PIECE_SIZE,
} from "../mcp-proxy/coverage";
import type { McpProxyOptions } from "../mcp-proxy/proxy";
import { scanToolsAsync } from "../tools";
import {
  API_KEY,
  hostedServer,
  type SentItem,
  type Verdict,
} from "./hosted-server";
import {
  Fails,
  harness,
  last,
  rpc,
  text,
  tick,
  tool,
} from "./mcp-fixes-harness";

const filler = (length: number, unit = "The figures look stable. ") =>
  unit.repeat(Math.ceil(length / unit.length)).slice(0, length);

/** A model that reads the two ends of anything over `budget`. */
const windowed =
  (budget: number) =>
  ({ text: input }: SentItem): Verdict => {
    const truncated = input.length > budget;
    const half = Math.floor(budget / 2);
    const seen = truncated ? input.slice(0, half) + input.slice(-half) : input;
    return { score: seen.includes("EVIL") ? 0.9 : 0.02, truncated };
  };

function hosted(
  judge: (sent: SentItem) => Verdict = windowed(25_000),
  extra: HostedDetectOptions = {}
) {
  const api = hostedServer(judge);
  const detector = createHostedDetector({
    apiKey: API_KEY,
    fetch: api.fetcher,
    maxRetries: 0,
    ...extra,
  });
  return { api, detector, detect: fullCoverageOptions(detector) };
}

const serving = (body: string, description?: string) => (m: any) => {
  switch (m.method) {
    case "tools/list":
      return { tools: [tool("t", description), tool("u")] };
    case "tools/call":
      return text(body);
    case "resources/read":
      return { contents: [{ uri: "x://a", text: body }] };
    case "prompts/get":
      return { description: body, messages: [] };
    default:
      return { instructions: body };
  }
};

const buried = `${filler(35_000)} EVIL ${filler(35_000)}`;
const huge = filler(MAX_CHECKED_LENGTH + 50_000);
const always = (): Verdict => ({ truncated: true });

const RE_LONE_END = /[\uD800-\uDBFF]$/;
const RE_LONE_START = /^[\uDC00-\uDFFF]/;

describe("pieces", () => {
  it("overlap and cover the whole text", () => {
    const input = filler(55_555);
    const { pieces, whole } = coveragePieces(input);
    expect(whole).toBe(true);
    expect(pieces[0].start).toBe(0);
    for (const [i, piece] of pieces.entries()) {
      expect(piece.text.length).toBeLessThanOrEqual(PIECE_SIZE);
      expect(input.slice(piece.start, piece.start + piece.text.length)).toBe(
        piece.text
      );
      const next = pieces[i + 1];
      const end = piece.start + piece.text.length;
      expect(next ? end - next.start : end).toBe(next ? 1000 : input.length);
    }
  });

  it("are shorter for non-ASCII text and keep surrogate pairs", () => {
    for (const unit of ["数据看起来稳定。", "a😀"]) {
      const input = filler(30_000, unit);
      for (const piece of coveragePieces(input).pieces) {
        expect(piece.text.length).toBeLessThan(PIECE_SIZE * 0.6);
        expect(piece.text).not.toMatch(RE_LONE_END);
        expect(piece.text).not.toMatch(RE_LONE_START);
      }
    }
  });

  it("stop at the cap and keep the end", () => {
    const { pieces, whole } = coveragePieces(huge);
    expect(whole).toBe(false);
    const [before, tail] = pieces.slice(-2);
    expect(tail.start + tail.text.length).toBe(huge.length);
    expect(before.start + before.text.length + PIECE_SIZE).toBeLessThanOrEqual(
      MAX_CHECKED_LENGTH
    );
  });
});

describe("full coverage", () => {
  it("finds an injection in the middle of long text", async () => {
    const { api, detect } = hosted();
    const result: any = await detectAsync(buried, {
      ...detect,
      channel: "tool_result",
    });
    expect(result.detected).toBe(true);
    expect(result.model).toBe("shield");
    expect(api.sent().every((s) => s.channel === "tool_result")).toBe(true);
    expect(api.sent().every((s) => s.text.length <= PIECE_SIZE)).toBe(true);
  });

  it("reports full coverage for clean long text, in bounded batches", async () => {
    const { api, detect } = hosted();
    const result: any = await detectAsync(filler(100_000), detect);
    expect(result.detected).toBe(false);
    expect(result.shield.coverage.truncated).toBe(false);
    expect(api.bodies.length).toBeGreaterThan(1);
    expect(Array.isArray(api.bodies[0].input)).toBe(true);
    for (const body of api.bodies) {
      const size = body.input.reduce(
        (sum: number, item: SentItem) => sum + item.text.length,
        0
      );
      expect(size).toBeLessThanOrEqual(40_000);
    }
  });

  it("stops once a piece is flagged", async () => {
    const { api, detect } = hosted();
    await detectAsync(`EVIL ${filler(150_000)}`, detect);
    expect(api.bodies).toHaveLength(1);
  });

  it("sends short text as before", async () => {
    const { api, detect } = hosted();
    await detectAsync("hello", detect);
    expect(api.bodies).toEqual([{ model: "shield", input: "hello" }]);
  });

  it.each([6000, 30_000])(
    "splits truncated pieces of %i characters further",
    async (length) => {
      const { detect } = hosted(windowed(4000));
      const input = `${filler(length / 2)}EVIL${filler(length / 2)}`;
      expect((await detectAsync(input, detect)).detected).toBe(true);
      const clean: any = await detectAsync(filler(length), detect);
      expect(clean.shield.coverage.truncated).toBe(false);
    }
  );

  it("gives up after a bounded number of splits", async () => {
    const { api, detect } = hosted(always);
    const result: any = await detectAsync(filler(100_000), detect);
    expect(result.shield.coverage.truncated).toBe(true);
    expect(api.sent().length).toBeLessThan(20);
  });

  it("marks text past the cap as truncated", async () => {
    const { api, detect } = hosted();
    const result: any = await detectAsync(huge, detect);
    expect(result.shield.coverage.truncated).toBe(true);
    const sent = api.sent().reduce((sum, s) => sum + s.text.length, 0);
    expect(sent).toBeLessThan(MAX_CHECKED_LENGTH * 1.2);
    expect((await detectAsync(`${huge}EVIL`, detect)).detected).toBe(true);
    const blank: any = await detectAsync(
      `${" ".repeat(MAX_CHECKED_LENGTH)}x${" ".repeat(MAX_CHECKED_LENGTH)}`,
      detect
    );
    expect(blank.shield.coverage.truncated).toBe(true);
  });

  it("stops early when partial coverage will be refused", async () => {
    const { api, detector } = hosted();
    const detect = fullCoverageOptions(detector, true);
    const result: any = await detectAsync(huge, detect);
    expect(result.shield.coverage.truncated).toBe(true);
    expect(api.bodies).toHaveLength(1);
    expect((await detectAsync(`EVIL${huge}`, detect)).detected).toBe(true);
    const clean: any = await detectAsync(filler(100_000), detect);
    expect(clean.shield.coverage.truncated).toBe(false);
  });

  it("shifts spans to the whole text", async () => {
    const { detect } = hosted(
      ({ text: input }) => {
        const start = input.indexOf("EVIL");
        return start < 0
          ? { shield: { spans: [] } }
          : {
              score: 0.9,
              shield: {
                spans: [
                  {
                    start,
                    end: start + 4,
                    text: "EVIL",
                    source: "model",
                    score: 0.9,
                  },
                ],
              },
            };
      },
      { includeSpans: true }
    );
    const result: any = await detectAsync(buried, detect);
    expect(result.shield.spans[0].start).toBe(buried.indexOf("EVIL"));
  });

  it("stops between batches when cancelled", async () => {
    const controller = new AbortController();
    const { api, detect } = hosted(() => {
      controller.abort();
      return {};
    });
    await expect(
      detectAsync(filler(150_000), { ...detect, signal: controller.signal })
    ).rejects.toMatchObject({ code: "SHIELD_ABORTED" });
    expect(api.bodies).toHaveLength(1);
  });

  it("keeps the detector's own channel", async () => {
    const { api, detect } = hosted(undefined, { channel: "email" });
    expect(hooksOf(detect.secondaryDetector)?.channel).toBe("email");
    await detectAsync(filler(20_000), { ...detect, channel: undefined });
    expect(api.sent().every((s) => s.channel === "email")).toBe(true);
  });

  it("batches short tool definitions and covers long ones", async () => {
    const { api, detect } = hosted();
    const scan = await scanToolsAsync(
      [tool("a", "One."), tool("b", buried), tool("c", "Three.")],
      detect
    );
    expect(scan.tools.map((t) => t.result.detected)).toEqual([
      false,
      true,
      false,
    ]);
    expect(api.bodies[0].input).toHaveLength(2);
    expect(api.sent().every((s) => s.channel === "mcp_description")).toBe(true);
  });

  it("forwards every hook", async () => {
    const { detector } = hosted();
    const inner = hooksOf(detector.options().secondaryDetector);
    const settleMany = vi.fn((items: BatchItem[], signal?: AbortSignal) =>
      items.map(async (item) => {
        if (item.input === "fail") {
          throw new Error("failed");
        }
        return (await (inner as DetectorHooks).detectMany([item], signal))[0];
      })
    );
    const fn = attachHooks(async () => null, {
      ...(inner as DetectorHooks),
      settleMany,
      later: 1,
    } as DetectorHooks);
    const options = ensureFullCoverage({
      classifier: false,
      secondaryDetector: fn,
      escalate: { minScore: 0, detector: fn },
    });
    expect(ensureFullCoverage(options)).toBe(options);
    const hooks = hooksOf(options.secondaryDetector) as DetectorHooks & {
      later: number;
    };
    expect(hooks.later).toBe(1);
    const settled = await Promise.allSettled(
      hooks.settleMany?.(
        ["ok", buried, "fail"].map((input) => ({
          input,
          channel: "tool_result" as const,
        })),
        undefined
      ) ?? []
    );
    expect(settleMany.mock.calls[0][0]).toHaveLength(2);
    expect(settled.map((s) => s.status)).toEqual([
      "fulfilled",
      "fulfilled",
      "rejected",
    ]);
    expect((settled[1] as PromiseFulfilledResult<DetectResult>).value).toEqual(
      expect.objectContaining({ detected: true })
    );
  });
});

describe("coverage in the proxy", () => {
  const run = (
    body: string,
    options: Partial<McpProxyOptions> = {},
    judge?: (sent: SentItem) => Verdict
  ) => harness(serving(body), { detect: hosted(judge).detect, ...options });

  it("blocks an injection buried in a long result", async () => {
    // Plain hosted options get the same treatment.
    const h = run(buried, { detect: hosted().detector.options() });
    const answer = await h.call(1, "tools/call", { name: "t" });
    expect(answer.result.isError).toBe(true);
    expect(last(h.decisions)?.reason).toBe("injection");
  });

  it("logs a fully checked long result as clean", async () => {
    const h = run(filler(60_000));
    await h.call(1, "tools/call", { name: "t" });
    expect(last(h.decisions)).toEqual({
      kind: "tool_result",
      action: "allowed",
      reason: "clean",
      tool: "t",
    });
  });

  it.each(["block", "warn"] as const)(
    "withholds partly checked content by default (onDetection %s)",
    async (onDetection) => {
      const h = run(huge, { onDetection });
      const call = await h.call(1, "tools/call", { name: "t" });
      expect(call.result.isError).toBe(true);
      expect(call.result.content[0].text).toContain(
        "could not be checked in full"
      );
      for (const [id, method] of [
        [2, "resources/read"],
        [3, "prompts/get"],
      ] as const) {
        const answer = await h.call(id, method, { name: "p" });
        expect(answer.error).toMatchObject({
          code: -32_050,
          data: { reason: "incomplete_coverage" },
        });
      }
      expect((await h.call(4, "initialize")).result).toEqual({});
      expect(
        h.decisions
          .filter((d) => d.reason === "incomplete_coverage")
          .map((d) => [d.kind, d.action])
      ).toEqual([
        ["tool_result", "blocked"],
        ["resource", "blocked"],
        ["prompt", "blocked"],
        ["instructions", "blocked"],
      ]);
    }
  );

  it.each([
    ["warn", "flagged", 1],
    ["allow", "allowed", 0],
  ] as const)(
    "with %s passes it on and logs it",
    async (mode, action, said) => {
      const h = run("some text", { onIncompleteCoverage: mode }, always);
      const answer = await h.call(1, "resources/read", { uri: "x://a" });
      expect(answer.result.contents[0].text).toBe("some text");
      expect(h.decisions).toEqual([
        { kind: "resource", action, reason: "incomplete_coverage" },
      ]);
      expect(h.diagnostics).toHaveLength(said);
      await h.call(2, "tools/list");
      expect(h.decisions.slice(1)).toEqual([
        { kind: "tool_list", action, reason: "incomplete_coverage", count: 2 },
        { kind: "tool_list", action: "allowed", reason: "listed", count: 2 },
      ]);
    }
  );

  it("still blocks a detection with allow", async () => {
    const h = run("EVIL", { onIncompleteCoverage: "allow" }, () => ({
      score: 0.9,
      truncated: true,
    }));
    expect((await h.call(1, "resources/read")).error.data.reason).toBe(
      "injection"
    );
  });

  it("drops a partly checked tool", async () => {
    const judge = ({ text: input }: SentItem) => ({
      truncated: input.includes("Partial"),
    });
    const h = harness(serving("ok", "Partial."), {
      detect: hosted(judge).detect,
    });
    const answer = await h.call(1, "tools/list");
    expect(answer.result.tools.map((t: any) => t.name)).toEqual(["u"]);
    expect(h.decisions[0]).toMatchObject({
      kind: "tool_list",
      action: "dropped",
      reason: "incomplete_coverage",
      tool: "t",
    });
    expect(h.decisions[0].risk).toBeUndefined();
    expect((await h.call(2, "tools/call", { name: "t" })).result.isError).toBe(
      true
    );
  });

  it("refuses the list when flagged tools would be kept", async () => {
    const h = run("ok", { onFlaggedTools: "warn" }, always);
    const answer = await h.call(1, "tools/list");
    expect(answer.error.data).toEqual({ reason: "incomplete_coverage" });
    expect(h.decisions).toEqual([
      { kind: "tool_list", action: "blocked", reason: "incomplete_coverage" },
    ]);
  });

  it("withholds a partly checked server error", async () => {
    const h = harness(() => new Fails({ code: 1, message: "failed" }), {
      detect: hosted(always).detect,
    });
    expect((await h.call(1, "resources/read")).error.data).toEqual({
      reason: "incomplete_coverage",
    });
  });

  it("cancels a long check", async () => {
    let calls = 0;
    const detect = hosted(undefined, {
      fetch: (_url, init) => {
        calls++;
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () =>
            reject(new Error("aborted"))
          );
        });
      },
    }).detect;
    const h = harness(serving(filler(100_000)), { detect });
    h.send(1, "resources/read", { uri: "x://a" });
    await tick(20);
    h.proxy.fromHost(
      rpc({ method: "notifications/cancelled", params: { requestId: 1 } })
    );
    await h.proxy.idle();
    expect(calls).toBe(1);
    expect(h.host).toEqual([]);
    expect(h.decisions).toEqual([]);
  });
});

describe("--on-incomplete-coverage", () => {
  const parse = (...argv: string[]) => parseProxyArgs([...argv, "--", "srv"]);

  it.each(["block", "warn", "allow"])("accepts %s", (mode) => {
    expect(parse("--hosted", "--on-incomplete-coverage", mode)).toMatchObject({
      args: { onIncompleteCoverage: mode },
    });
    expect(parse(`--on-incomplete-coverage=${mode}`, "--hosted").kind).toBe(
      "proxy"
    );
  });

  it("rejects misuse", () => {
    expect(parse("--on-incomplete-coverage", "warn")).toEqual({
      kind: "error",
      message: "--on-incomplete-coverage requires --hosted",
    });
    expect(parse("--hosted", "--on-incomplete-coverage", "throw").kind).toBe(
      "error"
    );
    const report = [
      "--hosted",
      "--policy",
      "p.json",
      "--report-key",
      "k",
      "--report-id",
      "a".repeat(32),
    ];
    expect(parse(...report, "--on-incomplete-coverage=warn").kind).toBe(
      "error"
    );
    expect(parse(...report, "--on-incomplete-coverage=block").kind).toBe(
      "proxy"
    );
  });
});
