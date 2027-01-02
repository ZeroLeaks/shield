import { describe, expect, expectTypeOf, it, vi } from "vitest";
import type { DetectContext } from "../detect";
import {
  type BatchingHostedDetector,
  createHostedDetector,
  detect,
  detectBatch,
  type HostedDetectOptions,
  type HostedDetector,
  type HostedDetectResult,
  type ShieldModel,
} from "../hosted";
import {
  SHIELD_CHECK_CHANNELS,
  SHIELD_CHECK_SOURCES,
  type ShieldCheckOptions,
  type ShieldCheckResult,
  type ShieldCheckSource,
  type ShieldCheckTool,
  shieldCheck,
} from "../providers/ai-sdk-tools";
import { API_KEY, hostedServer } from "./hosted-server";

type CheckModel<T> =
  T extends ShieldCheckTool<infer M extends string> ? M : never;

// Checked by the compiler only.
export function typeChecks(
  raw: string,
  options: HostedDetectOptions,
  checkOptions: ShieldCheckOptions,
  result: HostedDetectResult,
  check: ShieldCheckResult
) {
  const untyped = JSON.parse(raw);
  expectTypeOf(
    createHostedDetector(untyped).model
  ).toEqualTypeOf<ShieldModel>();
  expectTypeOf(createHostedDetector().model).toEqualTypeOf<ShieldModel>();
  expectTypeOf(
    createHostedDetector(options).model
  ).toEqualTypeOf<ShieldModel>();
  expectTypeOf(
    createHostedDetector({ model: "shield-base" }).model
  ).toEqualTypeOf<ShieldModel>();
  expectTypeOf(
    detect("a", untyped)
  ).resolves.toEqualTypeOf<HostedDetectResult>();
  expectTypeOf(detectBatch(["a"], untyped)).resolves.toEqualTypeOf<
    HostedDetectResult[]
  >();
  expectTypeOf<
    ReturnType<typeof createHostedDetector>
  >().toEqualTypeOf<BatchingHostedDetector>();
  expectTypeOf<Parameters<typeof createHostedDetector>>().toEqualTypeOf<
    [options?: HostedDetectOptions]
  >();
  const detector: HostedDetector = createHostedDetector(options);
  const factory: (o?: HostedDetectOptions) => HostedDetector =
    createHostedDetector;

  const preview = createHostedDetector({ experimentalModel: "shield-preview" });
  expectTypeOf(preview.model).toEqualTypeOf<"shield-preview">();
  expectTypeOf(
    detect("a", { experimentalModel: "shield-preview" })
  ).resolves.toEqualTypeOf<HostedDetectResult<"shield-preview">>();

  const fields: Record<string, unknown> = result.shield;

  if (check.engine === "hosted") {
    expectTypeOf(check.model).toEqualTypeOf<ShieldModel>();
  }
  expectTypeOf<
    ReturnType<typeof shieldCheck>
  >().toEqualTypeOf<ShieldCheckTool>();
  expectTypeOf(shieldCheck()).toEqualTypeOf<ShieldCheckTool>();
  expectTypeOf(shieldCheck(untyped)).toEqualTypeOf<ShieldCheckTool>();
  expectTypeOf(shieldCheck(checkOptions)).toEqualTypeOf<ShieldCheckTool>();
  expectTypeOf(
    shieldCheck({ hosted: options })
  ).toEqualTypeOf<ShieldCheckTool>();
  expectTypeOf(
    shieldCheck({ hosted: detector })
  ).toEqualTypeOf<ShieldCheckTool>();
  expectTypeOf(
    shieldCheck({ hosted: createHostedDetector() })
  ).toEqualTypeOf<ShieldCheckTool>();
  const wide = shieldCheck({ hosted: { experimentalModel: "shield-preview" } });
  expectTypeOf<CheckModel<typeof wide>>().toEqualTypeOf<"shield-preview">();
  const reused = shieldCheck({ hosted: preview });
  expectTypeOf<CheckModel<typeof reused>>().toEqualTypeOf<"shield-preview">();

  const labels: Record<ShieldCheckSource, string> = {
    user: "",
    tool_result: "",
    document: "",
    web: "",
    email: "",
    mcp_tool_description: "",
  };
  return { factory, fields, labels };
}

describe("shieldCheck compatibility", () => {
  it("keeps the six original sources", async () => {
    expect(SHIELD_CHECK_SOURCES).toEqual([
      "user",
      "tool_result",
      "document",
      "web",
      "email",
      "mcp_tool_description",
    ]);
    expect(Object.keys(SHIELD_CHECK_CHANNELS)).toEqual([
      ...SHIELD_CHECK_SOURCES,
    ]);
    await expect(
      shieldCheck().execute({ text: "a", source: "skill_file" as never }, {})
    ).rejects.toMatchObject({ code: "SHIELD_INVALID_INPUT" });
  });

  it("reports an experimental model", async () => {
    const server = hostedServer();
    const tool = shieldCheck({
      hosted: {
        apiKey: API_KEY,
        fetch: server.fetcher,
        experimentalModel: "shield-preview",
      },
      channel: "agent_message",
    });
    expect(await tool.execute({ text: "hello" }, {})).toMatchObject({
      model: "shield-preview",
      channel: "agent_message",
    });
  });

  it("honors an explicit unspecified over a hosted detector's channel", async () => {
    const server = hostedServer();
    const detectOptions = createHostedDetector({
      apiKey: API_KEY,
      fetch: server.fetcher,
      channel: "web_page",
    }).options();
    await shieldCheck({
      detect: detectOptions,
      channel: "unspecified",
    }).execute({ text: "hello" }, {});
    await shieldCheck({ detect: detectOptions }).execute({ text: "hello" }, {});
    expect(server.sent().map((s) => s.channel)).toEqual([
      "unspecified",
      "web_page",
    ]);
  });
});

describe("shieldCheck cancellation", () => {
  function recording(during?: () => void) {
    const seen: (AbortSignal | undefined)[] = [];
    const detector = vi.fn(
      (_input: string, _result: unknown, context?: DetectContext) => {
        during?.();
        seen.push(context?.signal);
        return Promise.resolve(null);
      }
    );
    return { seen, escalate: { minScore: 0, detector } };
  }

  it("passes on an aborted detect.signal beside a live request signal", async () => {
    const { seen, escalate } = recording();
    const own = new AbortController();
    own.abort();
    const tool = shieldCheck({ detect: { escalate, signal: own.signal } });
    await tool.execute({ text: "hello" }, {});
    await tool.execute(
      { text: "hello" },
      { abortSignal: new AbortController().signal }
    );
    expect(seen.map((signal) => signal?.aborted)).toEqual([true, true]);
  });

  it.each(["own", "request"])(
    "aborts when the %s signal aborts mid-check",
    async (which) => {
      const own = new AbortController();
      const request = new AbortController();
      const reason = new Error("stop");
      const { seen, escalate } = recording(() =>
        (which === "own" ? own : request).abort(reason)
      );
      const tool = shieldCheck({ detect: { escalate, signal: own.signal } });
      await tool
        .execute({ text: "hello" }, { abortSignal: request.signal })
        .catch(() => undefined);
      expect(seen[0]?.aborted).toBe(true);
      expect(seen[0]?.reason).toBe(reason);
    }
  );

  it("stops listening to both signals afterwards", async () => {
    const own = new AbortController().signal;
    const request = new AbortController().signal;
    const removed = [own, request].map((signal) =>
      vi.spyOn(signal, "removeEventListener")
    );
    const { seen, escalate } = recording();
    await shieldCheck({ detect: { escalate, signal: own } }).execute(
      { text: "hello" },
      { abortSignal: request }
    );
    expect(seen[0]?.aborted).toBe(false);
    for (const spy of removed) {
      expect(spy).toHaveBeenCalledWith("abort", expect.any(Function));
    }
  });
});
