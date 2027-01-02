import { AIMessage, HumanMessage, ToolMessage } from "@langchain/core/messages";
import { FakeListChatModel } from "@langchain/core/utils/testing";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DetectContext, DetectOptions } from "../detect";
import { createHostedDetector } from "../hosted";
import { parseProxyArgs } from "../mcp-proxy/args";
import { createMcpProxy } from "../mcp-proxy/proxy";
import { runProxy } from "../mcp-proxy/run";
import {
  shieldLanguageModelMiddleware,
  shieldMiddleware,
} from "../providers/ai-sdk";
import { shieldCheck } from "../providers/ai-sdk-tools";
import { shieldAnthropic } from "../providers/anthropic";
import { shieldGoogleGenAI } from "../providers/google";
import { shieldGroq } from "../providers/groq";
import type { ShieldProviderOptions } from "../providers/guard";
import { ShieldCallbackHandler, shieldChatModel } from "../providers/langchain";
import { shieldMcpClient } from "../providers/mcp";
import { shieldMistral } from "../providers/mistral";
import { shieldOpenAI } from "../providers/openai";
import {
  shieldInputGuardrail,
  shieldToolOutputGuardrail,
} from "../providers/openai-agents";
import { scanToolsAsync } from "../tools";
import { API_KEY, hostedServer } from "./hosted-server";

const b64 = (text: string) => Buffer.from(text).toString("base64");
const dataUrl = (text: string) => `data:text/plain;base64,${b64(text)}`;
const text = (value: string) => ({ type: "text", text: value });
const mock = (value: unknown = {}) =>
  vi.fn(async (..._args: unknown[]): Promise<unknown> => value);

function recorder() {
  const seen: { text: string; channel: string; signal?: AbortSignal }[] = [];
  const detector = (input: string, _r: unknown, c?: DetectContext) => {
    seen.push({ text: input, channel: c?.channel ?? "", signal: c?.signal });
    return Promise.resolve(null);
  };
  const detect: DetectOptions = {
    classifier: false,
    escalate: { minScore: 0, detector },
  };
  return {
    seen,
    detect,
    texts: () => seen.map((s) => s.text),
    channels: () => seen.map((s) => s.channel),
  };
}

type Send = (
  options: ShieldProviderOptions,
  kind: "tool" | "file" | "plain",
  signal?: AbortSignal
) => Promise<unknown>;

const openai = (o: ShieldProviderOptions): any =>
  shieldOpenAI(
    {
      chat: { completions: { create: mock() } },
      responses: { create: mock() },
    },
    o
  );
const anthropic = (o: ShieldProviderOptions): any =>
  shieldAnthropic({ messages: { create: mock() } }, o);
const google = (o: ShieldProviderOptions): any =>
  shieldGoogleGenAI(
    { models: { generateContent: mock(), generateContentStream: mock() } },
    o
  );
const mistral = (o: ShieldProviderOptions): any =>
  shieldMistral({ chat: { complete: mock(), stream: mock() } }, o);
const mcp = (o: ShieldProviderOptions, result = "payload"): any =>
  shieldMcpClient(
    {
      listTools: mock({
        tools: [{ name: "inbox", description: "Lists mail." }],
      }),
      callTool: mock({ content: [text(result)] }),
      readResource: mock({ contents: [{ text: result }] }),
      getPrompt: mock({ messages: [] }),
    },
    o
  );
const langchain = (o: ShieldProviderOptions) =>
  shieldChatModel(new FakeListChatModel({ responses: ["ok"] }), o);

const providers: Record<string, Send> = {
  openai: (o, kind, signal) =>
    openai(o).chat.completions.create(
      {
        messages:
          kind === "tool"
            ? [
                {
                  role: "assistant",
                  tool_calls: [{ id: "1", function: { name: "inbox" } }],
                },
                { role: "tool", tool_call_id: "1", content: "payload" },
              ]
            : [
                {
                  role: "user",
                  content:
                    kind === "file"
                      ? [
                          {
                            type: "file",
                            file: {
                              file_data: b64("payload"),
                              filename: "a.md",
                            },
                          },
                        ]
                      : "payload",
                },
              ],
      },
      { signal }
    ),
  responses: (o, kind, signal) =>
    openai(o).responses.create(
      {
        input:
          kind === "tool"
            ? [
                { type: "function_call", call_id: "1", name: "inbox" },
                {
                  type: "function_call_output",
                  call_id: "1",
                  output: "payload",
                },
              ]
            : [
                {
                  role: "user",
                  content:
                    kind === "file"
                      ? [{ type: "input_file", file_data: dataUrl("payload") }]
                      : "payload",
                },
              ],
      },
      { signal }
    ),
  anthropic: (o, kind, signal) =>
    anthropic(o).messages.create(
      {
        messages:
          kind === "tool"
            ? [
                {
                  role: "assistant",
                  content: [{ type: "tool_use", id: "1", name: "inbox" }],
                },
                {
                  role: "user",
                  content: [
                    {
                      type: "tool_result",
                      tool_use_id: "1",
                      content: "payload",
                    },
                  ],
                },
              ]
            : [
                {
                  role: "user",
                  content:
                    kind === "file"
                      ? [
                          {
                            type: "document",
                            source: {
                              type: "base64",
                              media_type: "text/plain",
                              data: b64("payload"),
                            },
                          },
                        ]
                      : "payload",
                },
              ],
      },
      { signal }
    ),
  mistral: (o, kind, signal) =>
    mistral(o).chat.complete(
      {
        messages:
          kind === "tool"
            ? [
                {
                  role: "assistant",
                  toolCalls: [{ id: "1", function: { name: "inbox" } }],
                },
                { role: "tool", toolCallId: "1", content: "payload" },
              ]
            : [
                {
                  role: "user",
                  content:
                    kind === "file"
                      ? [
                          {
                            type: "resource",
                            uri: "u",
                            content: text("payload"),
                          },
                        ]
                      : "payload",
                },
              ],
      },
      { fetchOptions: { signal } }
    ),
  google: (o, kind, signal) => {
    const parts = {
      tool: {
        functionResponse: { name: "inbox", response: { out: "payload" } },
      },
      file: {
        fileData: { fileUri: dataUrl("payload"), mimeType: "text/plain" },
      },
      plain: { text: "payload" },
    };
    return google(o).models.generateContent({
      contents: [{ role: "user", parts: [parts[kind]] }],
      config: { abortSignal: signal },
    });
  },
  "ai-sdk": (o, kind, signal) =>
    shieldLanguageModelMiddleware(o).transformParams({
      params: {
        abortSignal: signal,
        prompt: [
          kind === "tool"
            ? {
                role: "tool",
                content: [
                  {
                    type: "tool-result",
                    toolName: "inbox",
                    output: { type: "text", value: "payload" },
                  },
                ],
              }
            : {
                role: "user",
                content: [
                  kind === "file"
                    ? {
                        type: "file",
                        mediaType: "text/plain",
                        data: {
                          type: "data",
                          data: new TextEncoder().encode("payload"),
                        },
                      }
                    : text("payload"),
                ],
              },
        ],
      } as any,
    }),
  langchain: (o, kind, signal) =>
    langchain(o).invoke(
      [
        kind === "tool"
          ? new ToolMessage({
              content: "payload",
              tool_call_id: "1",
              name: "inbox",
            })
          : new HumanMessage({
              content:
                kind === "file"
                  ? ([
                      {
                        type: "text-plain",
                        mimeType: "text/plain",
                        text: "payload",
                      },
                    ] as never)
                  : "payload",
            }),
      ],
      { signal }
    ),
};

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe.each(Object.entries(providers))("%s", (_name, send) => {
  it("maps tool results by tool name", async () => {
    const r = recorder();
    await send({ detect: r.detect, toolChannels: { inbox: "email" } }, "tool");
    expect(r.seen).toMatchObject([{ text: "payload", channel: "email" }]);
  });

  it("reads inline text files as documents", async () => {
    const r = recorder();
    await send({ detect: r.detect }, "file");
    await send(
      { detect: r.detect, contentChannels: { document: "skill_file" } },
      "file"
    );
    expect(r.seen).toMatchObject([
      { text: "payload", channel: "tool_result" },
      { text: "payload", channel: "skill_file" },
    ]);
  });

  it("lets resolveChannel decide", async () => {
    const r = recorder();
    const resolveChannel = vi.fn(() => "agent_message" as const);
    await send({ detect: r.detect, resolveChannel }, "plain");
    expect(r.channels()).toEqual(["agent_message"]);
    expect(resolveChannel).toHaveBeenCalledWith(
      expect.objectContaining({
        source: "user",
        kind: "message",
        channel: "user",
        text: "payload",
      })
    );
  });

  it("forwards the request's abort signal", async () => {
    const r = recorder();
    const { signal } = new AbortController();
    await send({ detect: r.detect }, "plain", signal);
    expect(r.seen[0].signal).toBeInstanceOf(AbortSignal);
  });
});

describe("channel rules", () => {
  it("splits parts given different channels", async () => {
    const r = recorder();
    await openai({
      detect: r.detect,
      resolveChannel: (c) => (c.text === "mail" ? "email" : undefined),
    }).chat.completions.create({
      messages: [
        { role: "user", content: [text("hi"), text("mail"), text("there")] },
      ],
    });
    expect(r.seen).toMatchObject([
      { text: "hi there", channel: "user" },
      { text: "mail", channel: "email" },
    ]);
  });

  it("rejects invalid rules", async () => {
    expect(() => openai({ toolChannels: { a: "nope" as never } })).toThrow(
      "toolChannels"
    );
    expect(() =>
      openai({ contentChannels: { nope: "user" } as never })
    ).toThrow("contentChannels");
    await expect(
      providers.openai({ resolveChannel: () => "nope" as never }, "plain")
    ).rejects.toMatchObject({ code: "SHIELD_INVALID_CONFIGURATION" });
  });

  it("checks system prompts only on request", async () => {
    const r = recorder();
    const messages = [{ role: "system", content: "Be brief." }];
    await openai({ detect: r.detect }).chat.completions.create({ messages });
    expect(r.seen).toEqual([]);
    await openai({
      detect: r.detect,
      scanSystemPrompt: true,
    }).chat.completions.create({ messages });
    await anthropic({
      detect: r.detect,
      scanSystemPrompt: true,
    }).messages.create({ system: "Be brief.", messages: [] });
    await shieldMiddleware({
      detect: r.detect,
      scanSystemPrompt: true,
    }).wrapParamsAsync({ system: "Be brief." });
    expect(r.seen.map((s) => [s.text, s.channel])).toEqual(
      new Array(3).fill(["Be brief.", "system_prompt"])
    );
  });

  it("carries a hosted detector's channel into wrappers", async () => {
    const server = hostedServer();
    const hosted = createHostedDetector({
      apiKey: API_KEY,
      fetch: server.fetcher,
      channel: "web_page",
    });
    expect(hosted.options().channel).toBe("web_page");
    await providers.openai({ detect: hosted.options() }, "plain");
    await providers.openai({ detect: hosted.options() }, "tool");
    await mcp({ detect: hosted.options() }).callTool({ name: "inbox" });
    await providers.openai(
      { detect: { ...hosted.options(), channel: "user" } },
      "tool"
    );
    expect(server.sent().map((s) => s.channel)).toEqual([
      "web_page",
      "web_page",
      "web_page",
      "tool_result",
    ]);
    expect(
      createHostedDetector({ apiKey: API_KEY }).options()
    ).not.toHaveProperty("channel");
  });

  it("applies to MCP and Agents guardrails", async () => {
    const r = recorder();
    await mcp({ detect: r.detect, toolChannels: { inbox: "email" } }).callTool({
      name: "inbox",
    });
    await mcp({
      detect: r.detect,
      contentChannels: { document: "document" },
    }).readResource({ uri: "x" });
    await shieldToolOutputGuardrail({
      detect: r.detect,
      channel: "agent_message",
    }).run({ output: "payload" });
    await shieldInputGuardrail({
      detect: r.detect,
      toolChannels: { inbox: "web_page" },
    }).execute({
      input: [
        { type: "function_call_result", name: "inbox", output: "payload" },
      ],
    });
    expect(r.channels()).toEqual([
      "email",
      "document",
      "agent_message",
      "web_page",
    ]);
  });

  it("forwards shieldCheck sources when enabled", async () => {
    const server = hostedServer();
    const hosted = { apiKey: API_KEY, fetch: server.fetcher };
    const run = (extra: object) =>
      shieldCheck({ hosted, ...extra }).execute(
        { text: "payload", source: "web" },
        {}
      );
    await run({});
    expect(await run({ forwardSourceChannel: true })).toMatchObject({
      channel: "web_page",
    });
    await run({ forwardSourceChannel: { web: "document" } });
    await run({ forwardSourceChannel: true, channel: "tool_result" });
    expect(server.sent().map((s) => s.channel)).toEqual([
      "unspecified",
      "web_page",
      "document",
      "tool_result",
    ]);
  });
});

describe("extraction", () => {
  it("reads Groq documents", async () => {
    const r = recorder();
    const client: any = shieldGroq(
      { chat: { completions: { create: mock() } } },
      { detect: r.detect }
    );
    await client.chat.completions.create({
      messages: [],
      documents: [
        { source: { type: "text", text: "one" } },
        { source: { type: "json", data: { k: "two" } } },
      ],
    });
    expect(r.texts()).toEqual(["one", "two"]);
  });

  it("reads Responses server tool items", async () => {
    const r = recorder();
    await openai({ detect: r.detect }).responses.create({
      input: [
        {
          type: "mcp_list_tools",
          tools: [{ name: "t", description: "desc", input_schema: {} }],
          error: "failed",
        },
        { type: "program_output", result: "out" },
        { type: "file_search_call", results: [{ text: "hit" }] },
      ],
    });
    expect(r.seen.map((s) => [s.text, s.channel])).toEqual([
      ["failed", "tool_result"],
      ["out", "tool_result"],
      ["hit", "tool_result"],
    ]);
  });

  it("reads Anthropic titles and context", async () => {
    const r = recorder();
    await anthropic({ detect: r.detect }).messages.create({
      messages: [
        {
          role: "user",
          content: [
            {
              type: "document",
              title: "T",
              context: "C",
              source: { type: "text", data: "D" },
            },
            { type: "search_result", title: "S", content: [text("R")] },
          ],
        },
      ],
    });
    expect(r.texts()).toEqual(["T\nC\nD", "S\nR"]);
  });

  it("reads AI SDK file shapes", async () => {
    const r = recorder();
    const file = (data: unknown) => ({
      type: "file",
      mediaType: "text/plain",
      data,
    });
    await shieldLanguageModelMiddleware({ detect: r.detect }).transformParams({
      params: {
        prompt: [
          {
            role: "user",
            content: [
              file(b64("one")),
              file({ type: "text", text: "two" }),
              file({ type: "url", url: new URL(dataUrl("three")) }),
              { type: "file", mediaType: "application/pdf", data: b64("skip") },
            ],
          },
          {
            role: "tool",
            content: [
              {
                type: "tool-result",
                output: {
                  type: "content",
                  value: [
                    {
                      type: "file-data",
                      mediaType: "text/csv",
                      data: b64("four"),
                    },
                  ],
                },
              },
            ],
          },
        ],
      },
    });
    expect(r.texts()).toEqual(["one", "two", "three", "four"]);
  });

  it("loads referenced files only through loadFileText", async () => {
    const r = recorder();
    const contents = [
      {
        role: "user",
        parts: [{ fileData: { fileUri: "gs://b/f", mimeType: "text/plain" } }],
      },
    ];
    await google({ detect: r.detect }).models.generateContent({ contents });
    expect(r.seen).toEqual([]);
    const loadFileText = vi.fn(async () => "loaded");
    await google({ detect: r.detect, loadFileText }).models.generateContent({
      contents,
    });
    expect(loadFileText).toHaveBeenCalledWith(
      expect.objectContaining({ url: "gs://b/f" })
    );
    expect(r.texts()).toEqual(["loaded"]);
  });

  it("reads nested LangChain tool results and retrieved documents", async () => {
    const r = recorder();
    await langchain({ detect: r.detect }).invoke([
      new AIMessage({
        content: "",
        tool_calls: [{ id: "1", name: "inbox", args: {} }],
      }),
      new HumanMessage({
        content: [
          { type: "tool_result", tool_use_id: "1", content: [text("nested")] },
        ] as never,
      }),
    ]);
    const handler = new ShieldCallbackHandler({
      detect: r.detect,
      contentChannels: { document: "document" },
    });
    await handler.handleRetrieverEnd([{ pageContent: "doc", metadata: {} }]);
    expect(r.seen.map((s) => [s.text, s.channel])).toEqual([
      ["nested", "tool_result"],
      ["doc", "document"],
    ]);
  });

  it("reads tool titles, annotations, and output schemas", async () => {
    const r = recorder();
    await scanToolsAsync(
      [
        {
          name: "t",
          title: "Title",
          description: "Desc",
          annotations: { title: "Note", readOnlyHint: true },
          outputSchema: { type: "object", description: "Out" },
        },
      ],
      r.detect
    );
    expect(r.texts()).toEqual(["Title\nDesc\nOut\nNote"]);
  });
});

describe("hosted wrappers", () => {
  const hosted = (server = hostedServer()) =>
    createHostedDetector({ apiKey: API_KEY, fetch: server.fetcher }).options();

  it.each([false, true])(
    "batches a request's checks (parallel=%s)",
    async (parallelDetection) => {
      const server = hostedServer();
      const client = openai({ detect: hosted(server), parallelDetection });
      await expect(
        client.chat.completions.create({
          messages: [
            { role: "user", content: "hi" },
            { role: "tool", content: "  " },
            { role: "tool", content: "EVIL" },
          ],
        })
      ).rejects.toMatchObject({
        channel: "tool_result",
        score: 0.9,
        source: "tool",
      });
      expect(server.bodies).toHaveLength(1);
      expect(server.sent()).toHaveLength(2);
    }
  );

  it("attaches channel and score to MCP errors", async () => {
    await expect(
      mcp({ detect: hosted() }, "EVIL").callTool({ name: "inbox" })
    ).rejects.toMatchObject({ channel: "tool_result", score: 0.9 });
  });

  const partial = () => hosted(hostedServer(() => ({ truncated: true })));

  it("applies onIncompleteCoverage", async () => {
    const send = (o: ShieldProviderOptions) =>
      providers.openai({ detect: partial(), ...o }, "plain");
    await send({});
    const onCoverageWarning = vi.fn();
    await send({ onIncompleteCoverage: "warn", onCoverageWarning });
    expect(onCoverageWarning).toHaveBeenCalledWith(expect.anything(), "user");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    await send({ onIncompleteCoverage: "warn" });
    expect(warn).toHaveBeenCalledOnce();
    await expect(send({ onIncompleteCoverage: "block" })).rejects.toMatchObject(
      {
        categories: ["incomplete_coverage"],
      }
    );
    await expect(send({ onIncompleteCoverage: "throw" })).rejects.toMatchObject(
      {
        code: "SHIELD_INCOMPLETE_COVERAGE",
      }
    );
    expect(() => openai({ onIncompleteCoverage: "x" as never })).toThrow(
      "onIncompleteCoverage"
    );
  });

  it("keeps span text out of Agents outputInfo", async () => {
    const server = hostedServer(() => ({
      score: 0.9,
      shield: {
        spans: [
          { start: 0, end: 4, text: "EVIL", source: "model", score: 0.9 },
        ],
      },
    }));
    const detect = createHostedDetector({
      apiKey: API_KEY,
      fetch: server.fetcher,
      includeSpans: true,
    }).options();
    const { outputInfo } = await shieldInputGuardrail({ detect }).execute({
      input: "EVIL",
    });
    expect(JSON.stringify(outputInfo)).not.toContain("EVIL");
    expect(outputInfo.result).toMatchObject({
      shield: { spans: [{ start: 0, end: 4 }] },
    });
  });
});

describe("hosted MCP proxy", () => {
  function proxy(fetcher: typeof fetch) {
    const answers: any[] = [];
    const results: Record<string, unknown> = {
      initialize: { instructions: "Use these tools." },
      "tools/list": {
        tools: [
          { name: "a", description: "Lists." },
          { name: "b", description: "EVIL" },
        ],
      },
      "tools/call": { content: [text("EVIL")] },
    };
    const p = createMcpProxy({
      detect: createHostedDetector({
        apiKey: API_KEY,
        fetch: fetcher,
        maxRetries: 0,
      }).options(),
      io: {
        toHost: (line) => answers.push(JSON.parse(line)),
        toServer: (line) => {
          const { id, method } = JSON.parse(line);
          queueMicrotask(() =>
            p.fromServer(
              JSON.stringify({ jsonrpc: "2.0", id, result: results[method] })
            )
          );
        },
        diagnostic: () => undefined,
      },
    });
    return async (method: string, params: unknown = {}) => {
      p.fromHost(JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }));
      await p.idle();
      return answers.pop();
    };
  }

  it("checks instructions, tools, and results with the hosted detector", async () => {
    const server = hostedServer();
    const call = proxy(server.fetcher);
    await call("initialize");
    expect((await call("tools/list")).result.tools).toHaveLength(1);
    expect((await call("tools/call", { name: "a" })).result.isError).toBe(true);
    expect(server.sent().map((s) => s.channel)).toEqual([
      "mcp_description",
      "mcp_description",
      "mcp_description",
      "tool_result",
    ]);
  });

  it("fails closed and rechecks tools after a failed check", async () => {
    const server = hostedServer();
    let down = true;
    const call = proxy((url, init) =>
      down
        ? Promise.resolve(new Response(null, { status: 503 }))
        : server.fetcher(url, init)
    );
    expect((await call("tools/list")).error.data).toEqual({
      reason: "detection_failed",
      code: "SHIELD_HTTP_ERROR",
      status: 503,
    });
    down = false;
    expect(
      (await call("tools/call", { name: "b" })).result.content[0].text
    ).toContain("was flagged");
  });

  it("parses --hosted and requires a key", async () => {
    expect(
      parseProxyArgs(["--hosted", "--model", "shield-base", "--", "srv"])
    ).toMatchObject({
      args: { hosted: true, model: "shield-base" },
    });
    for (const argv of [
      ["--model", "shield"],
      ["--hosted=1"],
      ["--hosted", "--hosted"],
      ["--hosted", "--model", "x"],
    ]) {
      expect(parseProxyArgs([...argv, "--", "srv"]).kind).toBe("error");
    }
    vi.stubEnv("ZEROLEAKS_API_KEY", undefined);
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const parsed = parseProxyArgs(["--hosted", "--", "srv"]);
    expect(parsed.kind === "proxy" && (await runProxy(parsed.args))).toBe(2);
  });
});
