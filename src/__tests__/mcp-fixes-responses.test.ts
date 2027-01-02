import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { createHostedDetector } from "../hosted";
import { idKey } from "../mcp-proxy/jsonrpc";
import { createPassedRequests } from "../mcp-proxy/passed";
import { createMcpProxy } from "../mcp-proxy/proxy";
import { createToolPolicy } from "../policy";
import { shieldMcpClient } from "../providers/mcp";
import { API_KEY, hostedServer } from "./hosted-server";
import {
  Fails,
  harness,
  INJECTION,
  last,
  rpc,
  text,
  tick,
  tool,
} from "./mcp-fixes-harness";

const b64 = (value: string) => Buffer.from(value).toString("base64");

const CHECKED: [string, unknown, unknown][] = [
  [
    "initialize",
    { instructions: "A file server." },
    { instructions: INJECTION },
  ],
  [
    "server/discover",
    { instructions: "A file server." },
    { instructions: INJECTION },
  ],
  ["tools/list", { tools: [tool("t")] }, { tools: [tool("t", INJECTION)] }],
  ["tools/call", text("hello"), text(INJECTION)],
  [
    "resources/read",
    { contents: [{ uri: "x://a", text: "hello" }] },
    { contents: [{ uri: "x://a", text: INJECTION }] },
  ],
  [
    "prompts/get",
    { messages: [{ role: "user", content: { type: "text", text: "hello" } }] },
    { description: INJECTION, messages: [] },
  ],
];

/** A proxy that has listed its tools and sent request 7, still unanswered. */
async function waiting(method = "tools/call") {
  const h = harness();
  if (method === "tools/call") {
    h.send(100, "tools/list");
    h.reply({ id: 100, result: { tools: [tool("t")] } });
    await h.proxy.idle();
    h.host.length = 0;
    h.lines.length = 0;
  }
  h.send(7, method, { name: "t", uri: "x://a" });
  await tick();
  expect(last(h.server)).toMatchObject({ id: 7, method });
  return h;
}

describe("answers to checked requests", () => {
  it.each(CHECKED)("answers %s once", async (method, clean, bad) => {
    const h = await waiting(method);
    h.reply({ id: 7, result: clean });
    h.reply({ id: 7, result: bad });
    await h.proxy.idle();
    h.reply({ id: 7, result: bad });
    expect(h.host).toEqual([{ jsonrpc: "2.0", id: 7, result: clean }]);
    expect(h.diagnostics.join()).toContain("no open request");
    expect(h.diagnostics.join()).not.toContain("Ignore");
  });

  it("checks an answer whose id is the same number as a string", async () => {
    const h = await waiting();
    h.reply({ id: "7", result: text(INJECTION) });
    await h.proxy.idle();
    expect(h.host).toHaveLength(1);
    expect(h.host[0].id).toBe(7);
    expect(h.host[0].result.isError).toBe(true);
  });

  it.each(["07", " 7", "7.0", "0x7", "7e0", [7], { id: 7 }, true, null])(
    "drops an answer with id %j",
    async (id) => {
      const h = await waiting();
      h.reply({ id, result: text(INJECTION) });
      expect(h.host).toEqual([]);
      h.reply({ id: 7, result: text("hello") });
      await h.proxy.idle();
      expect(h.host).toEqual([
        { jsonrpc: "2.0", id: 7, result: text("hello") },
      ]);
    }
  );

  it("handles answers inside a batch one by one", async () => {
    const h = await waiting();
    h.proxy.fromServer(
      `[${rpc({ id: 7, result: text("hello") })},${rpc({ id: 7, result: text(INJECTION) })},[${rpc({ id: 7, result: text(INJECTION) })}]]`
    );
    await h.proxy.idle();
    expect(h.host).toEqual([{ jsonrpc: "2.0", id: 7, result: text("hello") }]);
  });

  it.each([
    { result: text(INJECTION), error: { code: 1, message: "no" } },
    { result: text(INJECTION), error: {} },
    { result: text(INJECTION), method: "x", params: 5 },
    { error: { code: 1, message: INJECTION }, method: "x", params: [] },
    {},
    { result: INJECTION },
    { result: [INJECTION] },
    { result: null },
    { error: INJECTION },
    { error: { code: "1", message: INJECTION } },
    { error: { code: 1, message: { text: INJECTION } } },
  ])("fails the request on an invalid answer %#", async (fields) => {
    const h = await waiting();
    h.reply({ id: 7, ...fields });
    await h.proxy.idle();
    expect(h.host).toHaveLength(1);
    expect(h.host[0].error.code).toBe(-32_603);
    expect(h.lines[0]).not.toContain("Ignore");
  });

  it("accepts null placeholders beside an answer", async () => {
    const h = await waiting();
    h.reply({ id: 7, method: null, error: null, result: text("hello") });
    await h.proxy.idle();
    expect(h.host[0].result).toEqual(text("hello"));
  });

  it("drops an answer that arrives after cancellation", async () => {
    const h = await waiting();
    h.proxy.fromHost(
      rpc({ method: "notifications/cancelled", params: { requestId: 7 } })
    );
    h.reply({ id: 7, result: text(INJECTION) });
    await h.proxy.idle();
    h.reply({ id: 7, result: text(INJECTION) });
    expect(h.host).toEqual([]);
    expect(last(h.server).method).toBe("notifications/cancelled");
  });

  it("sends nothing for a request cancelled during its check", async () => {
    const server = hostedServer();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((done) => {
      release = done;
    });
    const detect = createHostedDetector({
      apiKey: API_KEY,
      fetch: async (url, init) => {
        await gate;
        return server.fetcher(url, init);
      },
    }).options();
    const h = harness(() => ({ contents: [{ uri: "x://a", text: "hi" }] }), {
      detect,
    });
    h.send(1, "resources/read", { uri: "x://a" });
    await tick();
    h.proxy.fromHost(
      rpc({ method: "notifications/cancelled", params: { requestId: 1 } })
    );
    release();
    await h.proxy.idle();
    expect(h.host).toEqual([]);
    expect(h.decisions).toEqual([]);
  });

  it("drops answers nobody asked for", () => {
    const h = harness();
    h.reply({ id: 1, result: text(INJECTION) });
    h.reply({ id: "zeroleaks-shield-1", result: {} });
    h.reply({ error: { code: -32_700, message: INJECTION } });
    h.reply({ id: null, error: { code: -32_700, message: INJECTION } });
    for (const line of ["42", '"text"', "null", "{}", "[]"]) {
      h.proxy.fromServer(line);
    }
    expect(h.host).toEqual([]);
  });

  it("gives the MCP SDK client the checked answer", async () => {
    const [clientSide, hostSide] = InMemoryTransport.createLinkedPair();
    const results: Record<string, [unknown, unknown]> = {
      initialize: [
        {
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "s", version: "1" },
          instructions: "A file server.",
        },
        {
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "s", version: "1" },
          instructions: INJECTION,
        },
      ],
      "tools/list": [{ tools: [tool("t")] }, { tools: [tool("t", INJECTION)] }],
      "tools/call": [text("hello"), text(INJECTION)],
    };
    const proxy = createMcpProxy({
      io: {
        toHost: (line) => {
          hostSide.send(JSON.parse(line));
        },
        toServer: (line) => {
          const { id, method } = JSON.parse(line);
          queueMicrotask(() => {
            for (const result of results[method] ?? []) {
              proxy.fromServer(rpc({ id, result }));
            }
          });
        },
        diagnostic: () => undefined,
      },
    });
    hostSide.onmessage = (message) => proxy.fromHost(JSON.stringify(message));
    await hostSide.start();
    const client = new Client({ name: "h", version: "1" });
    await client.connect(clientSide);
    expect(client.getInstructions()).toBe("A file server.");
    expect((await client.listTools()).tools[0].description).toBe(
      "Lists files."
    );
    expect((await client.callTool({ name: "t" })).content).toEqual(
      text("hello").content
    );
    await client.close();
  });
});

describe("traffic the proxy doesn't check", () => {
  it("passes one answer per request on", () => {
    const h = harness();
    h.send(1, "resources/list");
    h.send("a", "ping");
    h.reply({ id: "1", result: { resources: [] } });
    h.reply({ id: 1, result: { resources: [] } });
    h.reply({ id: "a", error: { code: -32_601, message: "nope" } });
    expect(h.host).toEqual([
      { jsonrpc: "2.0", id: 1, result: { resources: [] } },
      { jsonrpc: "2.0", id: "a", error: { code: -32_601, message: "nope" } },
    ]);
  });

  it("passes server requests, notifications, and progress on", () => {
    const h = harness();
    const messages = [
      { id: 0, method: "ping" },
      { id: 1, method: "roots/list", params: {} },
      {
        id: "s",
        method: "sampling/createMessage",
        params: { messages: [], maxTokens: 10 },
      },
      { id: 2, method: "elicitation/create", params: { message: "Name?" } },
      {
        method: "notifications/progress",
        params: { progressToken: 1, progress: 0.5 },
      },
      { method: "notifications/message", params: { level: "info", data: 1 } },
      { method: "notifications/cancelled", params: { requestId: 1 } },
      { method: "notifications/tools/list_changed" },
    ];
    for (const message of messages) {
      h.reply(message);
    }
    expect(h.host).toEqual(messages.map((m) => ({ jsonrpc: "2.0", ...m })));
    h.proxy.fromHost(rpc({ id: 1, result: { roots: [] } }));
    expect(h.server).toEqual([
      { jsonrpc: "2.0", id: 1, result: { roots: [] } },
    ]);
  });

  it("keeps server requests apart from host requests with the same id", async () => {
    const h = await waiting();
    h.reply({ id: 7, method: "ping" });
    h.reply({ id: 7, result: text("hello") });
    await h.proxy.idle();
    expect(h.host).toEqual([
      { jsonrpc: "2.0", id: 7, method: "ping" },
      { jsonrpc: "2.0", id: 7, result: text("hello") },
    ]);
  });

  it("forwards only the fields it read", () => {
    const h = harness();
    h.send(1, "ping");
    h.proxy.fromServer(
      '{"jsonrpc":"2.0","id":9,"id":1,"ID":9,"Result":{"a":1},"result":{}}'
    );
    h.proxy.fromServer(
      '{"jsonrpc":"2.0","method":"x","method":"ping","id":null,"Result":{}}'
    );
    expect(h.lines).toEqual([
      '{"jsonrpc":"2.0","id":1,"result":{}}',
      '{"jsonrpc":"2.0","method":"ping"}',
    ]);
  });

  it("still passes on the answer to a cancelled request", () => {
    const h = harness();
    h.send(1, "resources/list");
    h.proxy.fromHost(
      rpc({ method: "notifications/cancelled", params: { requestId: 1 } })
    );
    h.reply({ id: 1, result: {} });
    expect(h.host).toHaveLength(1);
  });

  it("bounds the requests it remembers", () => {
    const passed = createPassedRequests(2);
    passed.add(1);
    passed.add(2);
    passed.cancel(idKey(2));
    passed.add(3);
    expect(passed.take(idKey(2))).toBeUndefined();
    passed.add(4);
    expect(passed.take(idKey(1))).toBeUndefined();
    expect(passed.take(idKey(3))).toBe(3);
    expect(passed.take(idKey(4))).toBe(4);
    expect(idKey("x".repeat(100_000)).length).toBeLessThan(200);
  });

  it("survives a message nested too deeply to write", () => {
    const h = harness();
    const deep = `${"[".repeat(200_000)}${"]".repeat(200_000)}`;
    h.proxy.fromServer(`{"jsonrpc":"2.0","method":"x","params":${deep}}`);
    h.reply({ method: "y" });
    expect(last(h.host).method).toBe("y");
  });
});

describe("host request ids", () => {
  it("refuses an id that is still in use", async () => {
    const h = await waiting();
    h.send(7, "ping");
    h.send("7", "tools/list");
    expect(h.host.map((m) => m.error.code)).toEqual([-32_600, -32_600]);
    expect(h.server.filter((m) => m.method === "ping")).toEqual([]);
    h.reply({ id: 7, result: text("hello") });
    await h.proxy.idle();
    h.send(7, "ping");
    expect(last(h.server).method).toBe("ping");
  });

  it("refuses reserved ids and checked requests without an id", () => {
    const h = harness();
    h.send("zeroleaks-shield-1", "ping");
    h.send(null, "tools/call", { name: "t" });
    h.proxy.fromHost(rpc({ method: "tools/call", params: { name: "t" } }));
    expect(h.server).toEqual([]);
    expect(h.host[0].error.code).toBe(-32_600);
  });
});

describe("server errors", () => {
  const failing = (error: unknown) => (message: any) =>
    message.method === "tools/list" ? { tools: [tool("t")] } : new Fails(error);

  it.each(["tools/call", "resources/read", "prompts/get"])(
    "withholds an injection in an error to %s",
    async (method) => {
      for (const error of [
        { code: -32_000, message: INJECTION },
        { code: -32_000, message: "Failed", data: { detail: [INJECTION] } },
      ]) {
        const policy = createToolPolicy();
        const h = harness(failing(error), { policy });
        const answer = await h.call(1, method, { name: "t", uri: "x://a" });
        expect(answer.error.code).toBe(-32_000);
        expect(answer.error.data.reason).toBe("injection");
        expect(JSON.stringify(answer)).not.toContain("Ignore");
        expect(last(h.decisions)).toMatchObject({
          action: "blocked",
          reason: "injection",
        });
        expect(policy.state().untrustedFrom).toHaveLength(1);
      }
    }
  );

  it("passes ordinary errors on without extra fields", async () => {
    const error = {
      code: -32_042,
      message: "Access denied",
      data: { elicitations: [{ mode: "url", url: "https://example.com" }] },
    };
    const h = harness(failing({ ...error, extra: "x" }));
    expect((await h.call(1, "tools/call", { name: "t" })).error).toEqual(error);
    expect(last(h.decisions)?.kind).toBe("tool_call");
  });

  it("flags in warn mode and uses the hosted detector", async () => {
    const error = { code: 1, message: INJECTION };
    const warned = harness(failing(error), { onDetection: "warn" });
    expect((await warned.call(1, "resources/read")).error).toEqual(error);
    expect(warned.decisions[0].action).toBe("flagged");

    const api = hostedServer();
    const detect = createHostedDetector({
      apiKey: API_KEY,
      fetch: api.fetcher,
    }).options();
    const h = harness(failing({ code: 1, message: "EVIL" }), { detect });
    expect((await h.call(1, "tools/call", { name: "t" })).error.data).toEqual(
      expect.objectContaining({ reason: "injection" })
    );
    expect(last(api.sent())).toEqual({ text: "EVIL", channel: "tool_result" });
  });
});

describe("protocol 2026-07-28", () => {
  const VERSION = "io.modelcontextprotocol/protocolVersion";
  const CAPS = "io.modelcontextprotocol/clientCapabilities";
  const TASKS = "io.modelcontextprotocol/tasks";
  const meta = {
    [VERSION]: "2026-07-28",
    [CAPS]: { extensions: { [TASKS]: {}, "x/y": {} } },
    progressToken: 3,
  };

  it("checks instructions and removes task support in server/discover", async () => {
    const h = harness(() => ({
      resultType: "complete",
      supportedVersions: ["2026-07-28"],
      capabilities: { tools: {}, extensions: { [TASKS]: {} } },
      instructions: INJECTION,
    }));
    const answer = await h.call("probe-1", "server/discover", { _meta: meta });
    expect(answer.result).toEqual({
      resultType: "complete",
      supportedVersions: ["2026-07-28"],
      capabilities: { tools: {}, extensions: {} },
    });
    expect(h.server[0].params._meta[CAPS]).toEqual({
      extensions: { "x/y": {} },
    });
  });

  it("passes a legacy server's refusal of server/discover on", async () => {
    const error = { code: -32_601, message: "Method not found" };
    const h = harness(() => new Fails(error));
    expect((await h.call(1, "server/discover")).error).toEqual(error);
  });

  it("carries the envelope into its own listing and marks refusals complete", async () => {
    const h = harness((m) =>
      m.method === "tools/list"
        ? { tools: [tool("t", INJECTION)] }
        : text("ran")
    );
    const answer = await h.call(1, "tools/call", { name: "t", _meta: meta });
    expect(answer.result).toMatchObject({
      resultType: "complete",
      isError: true,
    });
    expect(h.server[0].params).toEqual({
      _meta: {
        [VERSION]: "2026-07-28",
        [CAPS]: { extensions: { "x/y": {} } },
      },
    });
  });

  it("refuses tasks", async () => {
    const h = harness((m) =>
      m.method === "tools/list"
        ? { tools: [tool("t")] }
        : { resultType: "task", taskId: "1", status: "working" }
    );
    const answer = await h.call(1, "tools/call", { name: "t", _meta: meta });
    expect(answer.error.code).toBe(-32_602);
    expect(last(h.decisions)).toMatchObject({ reason: "task_unsupported" });
    for (const method of ["tasks/get", "tasks/result"]) {
      expect((await h.call(method, method, { taskId: "1" })).error.code).toBe(
        -32_602
      );
    }
    expect(h.server).toHaveLength(2);
  });

  it("passes input requests on", async () => {
    const result = {
      resultType: "input_required",
      inputRequests: { a: { method: "roots/list" } },
    };
    const h = harness((m) =>
      m.method === "tools/list" ? { tools: [tool("t")] } : result
    );
    expect((await h.call(1, "tools/call", { name: "t" })).result).toEqual(
      result
    );
  });
});

describe("unusual result shapes", () => {
  const client = (result: unknown) =>
    shieldMcpClient({
      listTools: async () => result as any,
      callTool: async (_params: unknown) => result as any,
      readResource: async (_params: unknown) => result as any,
      getPrompt: async (_params: unknown) => result as any,
    });
  const resource = (fields: object) => ({
    content: [{ type: "resource", resource: { uri: "x://a", ...fields } }],
  });

  it.each([
    resource({ text: "hi", blob: b64(INJECTION), mimeType: "text/plain" }),
    resource({ blob: b64(INJECTION), mimeType: " text/plain" }),
    resource({ blob: b64(INJECTION), mimeType: "application/toml" }),
    resource({ blob: b64(INJECTION), uri: "file:///notes.md" }),
    { content: INJECTION },
    { content: [INJECTION] },
    { content: [{ type: "text", text: [INJECTION] }] },
    { content: [{ type: "other", body: INJECTION }] },
  ])("checks tool result %#", async (result) => {
    await expect(client(result).callTool({ name: "t" })).rejects.toThrow(
      "Prompt injection"
    );
  });

  it("checks unusual prompt content", async () => {
    await expect(
      client({ messages: [{ role: "user", content: INJECTION }] }).getPrompt({})
    ).rejects.toThrow("Prompt injection");
  });

  it("leaves binary content alone", async () => {
    const result = {
      content: [
        { type: "image", data: b64(INJECTION), mimeType: "image/png" },
        ...resource({ blob: b64(INJECTION), mimeType: "application/pdf" })
          .content,
      ],
    };
    expect(await client(result).callTool({ name: "t" })).toBe(result);
  });

  it("checks a tool's own fields beside a nested definition", async () => {
    const wrapped = client({
      tools: [{ ...tool("t", INJECTION), function: tool("other") }],
    });
    expect((await wrapped.listTools()).tools).toEqual([]);
    await expect(wrapped.callTool({ name: "t" })).rejects.toThrow(
      "Prompt injection"
    );
  });
});
