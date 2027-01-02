import { describe, expect, it } from "vitest";
import type { DetectOptions, DetectResult } from "../detect";
import { InjectionDetectedError, ShieldError } from "../errors";
import { createHostedDetector, ShieldAPIError } from "../hosted";
import { decisionLine } from "../mcp-proxy/decision-log";
import { createToolPolicy } from "../policy";
import { type ShieldMcpOptions, shieldMcpClient } from "../providers/mcp";
import { API_KEY, hostedServer, sentItems } from "./hosted-server";
import { deferred, harness, last, text, tick, tool } from "./mcp-fixes-harness";

const CLEAN: DetectResult = { detected: false, risk: "none", matches: [] };
const BAD: DetectResult = {
  detected: true,
  risk: "high",
  matches: [{ category: "test", pattern: "test", confidence: 1 }],
};

/** A detector whose verdicts wait until the test releases them by tag. */
function gated() {
  const gates = new Map<string, ReturnType<typeof deferred<void>>>();
  const gate = (tag: string) => {
    const found = gates.get(tag) ?? deferred<void>();
    gates.set(tag, found);
    return found;
  };
  const detector = async (input: string) => {
    if (input !== "ran") {
      await gate(input.split(" ")[0]).promise;
    }
    return input.includes("EVIL") ? BAD : CLEAN;
  };
  const detect: DetectOptions = {
    classifier: false,
    secondaryDetector: detector,
    escalate: { minScore: 0, detector },
  };
  return { detect, release: (tag: string) => gate(tag).resolve() };
}

function setup(options: ShieldMcpOptions = {}) {
  const { detect, release } = gated();
  const queue: unknown[] = [];
  const client = shieldMcpClient(
    {
      listTools: async (_params?: { cursor?: string }) =>
        (await queue.shift()) as any,
      callTool: async (_params: { name: string }) => text("ran"),
      readResource: async () => ({}),
      getPrompt: async () => ({}),
    },
    { detect, pins: false, ...options }
  );
  const list = (tools: unknown, cursor?: string) => {
    queue.push(tools instanceof Promise ? tools : { tools });
    return client.listTools(cursor ? { cursor } : undefined);
  };
  const works = (name: string) =>
    client.callTool({ name }).then(
      () => true,
      () => false
    );
  return { list, works, release, queue, client };
}

describe("overlapping tool lists", () => {
  it("keeps the newer list's state when the older one finishes last", async () => {
    const s = setup({ policy: createToolPolicy({}) });
    const older = s.list([tool("deploy", "v1 ok"), tool("old", "v1 ok")]);
    const newer = s.list([tool("deploy", "v2 EVIL"), tool("status", "v2 ok")]);
    s.release("v2");
    expect((await newer).tools.map((t: any) => t.name)).toEqual(["status"]);
    s.release("v1");
    // The older caller still gets its own checked list.
    expect((await older).tools).toHaveLength(2);
    expect(await s.works("deploy")).toBe(false);
    expect(await s.works("status")).toBe(true);
    expect(await s.works("old")).toBe(false);
  });

  it("lets a newer clean list clear an older flag", async () => {
    const s = setup();
    const older = s.list([tool("a", "v1 EVIL"), tool("b", "v1 EVIL")]);
    const newer = s.list([tool("a", "v2 ok")]);
    s.release("v2");
    await newer;
    s.release("v1");
    await older;
    expect(await s.works("a")).toBe(true);
    // The newer list said nothing about `b`.
    expect(await s.works("b")).toBe(false);
  });

  it("applies an older list when the newer one fails", async () => {
    const s = setup({ policy: createToolPolicy({}) });
    const older = s.list([tool("a", "v1 EVIL"), tool("b", "v1 ok")]);
    s.queue.push(Promise.reject(new Error("down")));
    await expect(s.client.listTools()).rejects.toThrow("down");
    s.release("v1");
    await older;
    expect(await s.works("a")).toBe(false);
    expect(await s.works("b")).toBe(true);
  });

  it("orders by request even when answers arrive reversed", async () => {
    const s = setup({ policy: createToolPolicy({}), scanTools: false });
    const slow = deferred<unknown>();
    const older = s.list(slow.promise);
    await s.list([tool("new")]);
    slow.resolve({ tools: [tool("old")] });
    await older;
    expect(await s.works("new")).toBe(true);
    expect(await s.works("old")).toBe(false);
  });

  it("keeps every page of a paginated list", async () => {
    const s = setup({ policy: createToolPolicy({}) });
    s.release("v1");
    await s.list([tool("a", "v1 ok")]);
    await s.list([tool("b", "v1 ok"), tool("c", "v1 EVIL")], "2");
    expect(await s.works("a")).toBe(true);
    expect(await s.works("b")).toBe(true);
    expect(await s.works("c")).toBe(false);
    await s.list([tool("a", "v1 ok")]);
    expect(await s.works("b")).toBe(false);
  });

  it("joins pages that finish out of order", async () => {
    const s = setup({ policy: createToolPolicy({}) });
    const first = s.list([tool("a", "v1 ok")]);
    const second = s.list([tool("b", "v2 ok")], "2");
    const third = s.list([tool("c", "v3 ok")], "3");
    s.release("v3");
    await third;
    s.release("v2");
    await second;
    s.release("v1");
    await first;
    for (const name of ["a", "b", "c"]) {
      expect(await s.works(name)).toBe(true);
    }
  });

  it("drops a late page of a list that was replaced", async () => {
    const s = setup({ policy: createToolPolicy({}) });
    s.release("v1");
    await s.list([tool("a", "v1 ok")]);
    const page = s.list([tool("b", "v2 ok")], "2");
    await s.list([tool("c", "v1 ok")]);
    s.release("v2");
    await page;
    expect(await s.works("b")).toBe(false);
    expect(await s.works("c")).toBe(true);
  });

  it("notices a definition an overlapping list pinned", async () => {
    const s = setup({ pins: {}, onFlaggedTools: "throw" });
    const older = s.list([tool("a", "v1 ok")]);
    const newer = s.list([tool("a", "v2 changed")]);
    s.release("v1");
    await older;
    s.release("v2");
    await expect(newer).rejects.toBeInstanceOf(InjectionDetectedError);
    expect(await s.works("a")).toBe(false);
  });

  it("holds through the proxy", async () => {
    const api = hostedServer();
    const slow = deferred();
    const detect = createHostedDetector({
      apiKey: API_KEY,
      model: "shield-base",
      fetch: async (url, init) => {
        if (String(init?.body).includes("v1")) {
          await slow.promise;
        }
        return api.fetcher(url, init);
      },
    }).options();
    const lists = [
      [tool("deploy", "v1 deploys")],
      [tool("deploy", "v2 EVIL"), tool("status", "v2 status")],
    ];
    const h = harness(
      (m) =>
        m.method === "tools/list" ? { tools: lists.shift() } : text("ran"),
      { detect, policy: createToolPolicy({}) }
    );
    h.send(1, "tools/list");
    h.send(2, "tools/list");
    await tick(20);
    expect(h.host.map((m) => m.id)).toEqual([2]);
    slow.resolve();
    await h.proxy.idle();
    expect((await h.call(3, "tools/call", { name: "deploy" })).result).toEqual(
      expect.objectContaining({ isError: true })
    );
    expect((await h.call(4, "tools/call", { name: "status" })).result).toEqual(
      text("ran")
    );
  });
});

describe("failed hosted checks", () => {
  const SECRET = "private input text";

  function failing(status: number, code: string | undefined, on = "") {
    const api = hostedServer();
    return createHostedDetector({
      apiKey: API_KEY,
      maxRetries: 0,
      fetch: (url, init) =>
        sentItems(JSON.parse(String(init?.body))).some((s) =>
          s.text.includes(on)
        )
          ? Promise.resolve(
              Response.json(
                { error: { code, message: `${SECRET} ${API_KEY}` } },
                { status }
              )
            )
          : api.fetcher(url, init),
    }).options();
  }

  const respond = (m: any) => {
    switch (m.method) {
      case "tools/list":
        return { tools: [tool("pay", "Pays.")] };
      case "tools/call":
        return text(SECRET);
      case "resources/read":
        return { contents: [{ uri: "x://a", text: SECRET }] };
      case "prompts/get":
        return { description: SECRET, messages: [] };
      default:
        return { instructions: SECRET };
    }
  };

  it.each([
    [500, "internal", "SHIELD_HTTP_ERROR"],
    [504, "inference_timeout", "SHIELD_HTTP_ERROR"],
    [403, "plan_required", "SHIELD_FORBIDDEN"],
  ])("logs HTTP %i with its codes", async (status, serverCode, code) => {
    const h = harness(respond, { detect: failing(status, serverCode, SECRET) });
    const answer = await h.call(1, "tools/call", { name: "pay" });
    expect(answer.error.data).toEqual({
      reason: "detection_failed",
      code,
      status,
      serverCode,
    });
    expect(answer.error.message).toContain(`HTTP ${status}`);
    expect(last(h.decisions)).toEqual({
      kind: "tool_result",
      action: "blocked",
      reason: "detection_failed",
      tool: "pay",
      ids: [code, `http:${status}`, serverCode],
    });
    expect(h.diagnostics).toEqual([
      `tool_result blocked "pay": detection_failed (${code}, http:${status}, ${serverCode})`,
    ]);
    const told = JSON.stringify([h.host, h.decisions, h.diagnostics]);
    expect(told).not.toContain(SECRET);
    expect(told).not.toContain(API_KEY);
  });

  it("names what was being checked", async () => {
    const h = harness(respond, { detect: failing(400, undefined) });
    await h.call(1, "initialize");
    await h.call(2, "resources/read", { uri: "x://a" });
    await h.call(3, "prompts/get", { name: "greet" });
    h.send(4, "tools/call", { name: "pay" });
    h.send(5, "tools/call", { name: "pay" });
    await h.proxy.idle();
    const base = {
      action: "blocked",
      reason: "detection_failed",
      ids: ["SHIELD_HTTP_ERROR", "http:400"],
    };
    expect(h.decisions).toEqual([
      { kind: "instructions", ...base },
      { kind: "resource", ...base },
      { kind: "prompt", prompt: "greet", ...base },
      { kind: "tool_list", ...base },
    ]);
    expect(h.host).toHaveLength(5);
    expect(decisionLine(h.decisions[0], new Date(0))).toContain("http:400");
  });

  it.each([
    new ShieldAPIError(`${SECRET} ${API_KEY}`, "SHIELD_HTTP_ERROR", 500, {
      serverCode: SECRET,
    }),
    new ShieldAPIError(SECRET, "SHIELD_HTTP_ERROR", 500, {
      serverCode: API_KEY,
    }),
    new ShieldError(SECRET, SECRET),
    new Error(`${SECRET} ${API_KEY}`),
  ])("never repeats free text from an error %#", async (error) => {
    const detector = () => Promise.reject(error);
    const h = harness(respond, {
      detect: { escalate: { minScore: 0, detector } },
    });
    const answer = await h.call(1, "resources/read", { uri: "x://a" });
    expect(answer.error.code).toBe(-32_603);
    const told = JSON.stringify([h.host, h.decisions, h.diagnostics]);
    expect(told).not.toContain(SECRET);
    expect(told).not.toContain(API_KEY);
  });
});
