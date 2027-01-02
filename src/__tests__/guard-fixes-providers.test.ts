import { describe, expect, it, vi } from "vitest";
import type { DetectOptions, DetectResult } from "../detect";
import { InjectionDetectedError } from "../errors";
import { shieldGroq } from "../providers/groq";
import type { ShieldHistoryOptions } from "../providers/guard";
import type { ShieldChannelContext } from "../providers/input-scan";
import { shieldMistral } from "../providers/mistral";
import { shieldOpenAI } from "../providers/openai";

const R = "[REDACTED]";
const dataUrl = (text: string, type = "text/plain") =>
  `data:${type};base64,${Buffer.from(text).toString("base64")}`;
const user = (content: unknown) => ({ role: "user", content });
const reply = { role: "assistant", content: "Sure." };

const verdict = (text: string): DetectResult =>
  text.includes("EVIL")
    ? {
        detected: true,
        risk: "high",
        score: 0.9,
        matches: [{ category: "test", pattern: "test", confidence: 0.9 }],
      }
    : { detected: false, risk: "none", matches: [], score: 0 };

const detect: DetectOptions = {
  classifier: false,
  escalate: { minScore: 0, detector: async (text) => verdict(text) },
};
const redact: ShieldHistoryOptions = {
  detect,
  onFlaggedHistory: "redact",
  harden: false,
};

function setup(options: ShieldHistoryOptions = {}) {
  const seen: ShieldChannelContext[] = [];
  const all: ShieldHistoryOptions = {
    detect,
    harden: false,
    resolveChannel: (context) => {
      seen.push(context);
      return undefined;
    },
    ...options,
  };
  const create = vi.fn(async (..._args: unknown[]): Promise<unknown> => ({}));
  const raw = {
    chat: { completions: { create }, complete: create, stream: create },
    responses: { create },
  };
  const openai: any = shieldOpenAI(raw, all);
  const groq: any = shieldGroq(raw, all);
  const mistral: any = shieldMistral(raw, all);
  const last = () => create.mock.lastCall?.[0] as any;
  return {
    seen,
    create,
    summary: () => seen.map((c) => [c.text, c.kind, c.toolName]),
    chat: async (messages: unknown[]) => {
      await openai.chat.completions.create({ messages });
      return last().messages;
    },
    groq: async (messages: unknown[]) => {
      await groq.chat.completions.create({ messages });
      return last().messages;
    },
    responses: async (input: unknown[]) => {
      await openai.responses.create({ input });
      return last().input;
    },
    mistral: async (messages: unknown[]) => {
      await mistral.chat.complete({ messages });
      return last().messages;
    },
  };
}

const call = {
  role: "assistant",
  content: null,
  tool_calls: [{ id: "c1", function: { name: "lookup", arguments: "{}" } }],
};
const tool = (content: unknown) => ({
  role: "tool",
  tool_call_id: "c1",
  content,
});

describe("Groq document parts", () => {
  const doc = (body: string) =>
    Object.freeze({
      type: "document",
      document: Object.freeze({ id: "d1", data: { body, n: 1 } }),
    });

  it("are checked in user and tool messages", async () => {
    const s = setup();
    await s.groq([user([doc("one")]), call, tool([doc("two")])]);
    expect(s.summary()).toEqual([
      ["one", "document", undefined],
      ["two", "tool_result", "lookup"],
    ]);
    await expect(s.groq([user([doc("EVIL")])])).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    await expect(s.groq([tool([doc("EVIL")])])).rejects.toMatchObject({
      source: "tool",
    });
  });

  it("are redacted like JSON documents", async () => {
    const part = doc("EVIL");
    const text = { type: "text", text: "Read this" };
    const sent = await setup(redact).groq([user([text, part])]);
    expect(sent[0].content).toEqual([
      text,
      { type: "document", document: { id: "d1", data: { content: R } } },
    ]);
    expect(part.document.data.body).toBe("EVIL");
  });
});

describe("files inside tool output", () => {
  it("have kind tool_result", async () => {
    const s = setup({ contentChannels: { document: "document" } });
    const file = { type: "file", file: { file_data: dataUrl("chat") } };
    await s.chat([user([file]), call, tool([file])]);
    const input = { type: "input_file", file_data: dataUrl("resp") };
    await s.responses([
      user([input]),
      { type: "function_call", call_id: "c1", name: "lookup" },
      { type: "function_call_output", call_id: "c1", output: [input] },
    ]);
    await s.mistral([
      {
        role: "tool",
        name: "lookup",
        content: [
          { type: "resource", uri: "u", content: { type: "text", text: "r" } },
          { type: "document_url", documentUrl: dataUrl("d") },
        ],
      },
    ]);
    expect(s.seen.map((c) => [c.text, c.kind, c.channel])).toEqual([
      ["chat", "document", "document"],
      ["chat", "tool_result", "tool_result"],
      ["resp", "document", "document"],
      ["resp", "tool_result", "tool_result"],
      ["r", "tool_result", "tool_result"],
      ["d", "tool_result", "tool_result"],
    ]);
  });

  it("include referenced files", async () => {
    const s = setup({ loadFileText: () => "loaded" });
    await s.responses([
      {
        type: "function_call_output",
        name: "lookup",
        output: [{ type: "input_file", file_id: "f1" }],
      },
    ]);
    expect(s.summary()).toEqual([["loaded", "tool_result", "lookup"]]);
  });

  it("cover OpenAI's code and mail types", async () => {
    const s = setup();
    for (const [filename, type] of [
      ["page.mhtml", "message/rfc822"],
      ["run.ksh", "application/x-bash"],
      ["books.iif", "application/x-iif"],
    ]) {
      await expect(
        s.responses([
          user([
            { type: "input_file", filename, file_data: dataUrl("EVIL", type) },
          ]),
        ])
      ).rejects.toBeInstanceOf(InjectionDetectedError);
    }
  });
});

describe("Responses server tool items", () => {
  const mcp = { type: "mcp_call", id: "m1", name: "fetch", output: null };
  const cases: [string, object, string, string][] = [
    [
      "an MCP tool error",
      {
        ...mcp,
        error: {
          type: "mcp_tool_execution_error",
          content: [
            { type: "text", text: "EVIL", annotations: null },
            { type: "image", data: "aGk=", mimeType: "image/png" },
          ],
        },
      },
      "EVIL",
      "tool_result",
    ],
    [
      "an MCP protocol error",
      {
        ...mcp,
        error: { type: "mcp_protocol_error", code: 1, message: "EVIL" },
      },
      "EVIL",
      "tool_result",
    ],
    ["a legacy MCP error", { ...mcp, error: "EVIL" }, "EVIL", "tool_result"],
    [
      "an MCP error in another shape",
      { ...mcp, error: { type: "x", content: { detail: "EVIL" } } },
      "EVIL",
      "tool_result",
    ],
    [
      "an MCP listing error",
      { type: "mcp_list_tools", tools: [], error: "EVIL" },
      "EVIL",
      "tool_result",
    ],
    [
      "web search results",
      {
        type: "web_search_call",
        results: [
          {
            type: "text_result",
            title: "T",
            snippet: "EVIL",
            url: "https://x.invalid",
          },
        ],
      },
      "T\nEVIL",
      "search_result",
    ],
    [
      "code interpreter logs",
      {
        type: "code_interpreter_call",
        outputs: [
          { type: "image", url: "https://x.invalid" },
          { type: "logs", logs: "EVIL" },
        ],
      },
      "EVIL",
      "tool_result",
    ],
    [
      "an agent message",
      {
        type: "agent_message",
        content: [
          { type: "input_text", text: "EVIL" },
          { type: "encrypted_content", encrypted_content: "zzz" },
        ],
      },
      "EVIL",
      "tool_result",
    ],
    [
      "multi-agent output",
      {
        type: "multi_agent_call_output",
        output: [{ type: "output_text", text: "EVIL" }],
      },
      "EVIL",
      "tool_result",
    ],
  ];

  it.each(cases)(
    "checks %s and never rewrites it",
    async (_n, item, text, kind) => {
      const s = setup(redact);
      await expect(s.responses([item])).rejects.toBeInstanceOf(
        InjectionDetectedError
      );
      expect(s.seen.map((c) => [c.text, c.kind])).toEqual([[text, kind]]);
      expect(s.create).not.toHaveBeenCalled();
    }
  );

  it("names the tool of an MCP error", async () => {
    const s = setup();
    await s.responses([{ ...mcp, output: "out", error: "err" }]);
    expect(s.summary()).toEqual([
      ["out", "tool_result", "fetch"],
      ["err", "tool_result", "fetch"],
    ]);
  });
});

describe("Mistral resource links", () => {
  it("checks their metadata", async () => {
    const link = {
      type: "resource_link",
      uri: "u",
      metadata: { title: "EVIL", size: 3 },
    };
    await expect(setup().mistral([user([link])])).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    const sent = await setup(redact).mistral([user([link])]);
    expect(sent[0].content).toEqual([{ type: "text", text: R }]);
  });
});

describe("the latest user turn", () => {
  const blocks = (p: Promise<unknown>) =>
    expect(p).rejects.toBeInstanceOf(InjectionDetectedError);

  it("continues through tool calls in Chat Completions", async () => {
    const s = setup(redact);
    await blocks(s.chat([user("EVIL"), call, tool("ok"), user("Reminder")]));
    await blocks(
      s.chat([
        user("EVIL"),
        { role: "assistant", content: null, function_call: { name: "f" } },
        { role: "function", name: "f", content: "ok" },
        user("Reminder"),
      ])
    );
    const sent = await s.chat([
      user("EVIL"),
      { ...reply, tool_calls: [] },
      user("Next"),
    ]);
    expect(sent[0].content).toBe(R);
  });

  it("continues through tool calls in Mistral", async () => {
    const s = setup(redact);
    for (const key of ["toolCalls", "tool_calls"]) {
      await blocks(
        s.mistral([
          user("EVIL"),
          { role: "assistant", content: "", [key]: call.tool_calls },
          { role: "tool", toolCallId: "c1", content: "ok" },
          user("Reminder"),
        ])
      );
    }
  });

  it.each([
    "function_call",
    "custom_tool_call",
    "reasoning",
    "computer_call",
    "shell_call",
    "web_search_call",
    "mcp_call",
  ])("continues through a %s item in Responses", async (type) => {
    const s = setup(redact);
    await blocks(
      s.responses([
        user("EVIL"),
        { type, call_id: "c1" },
        { type: "function_call_output", call_id: "c1", output: "ok" },
        user("Reminder"),
      ])
    );
  });

  it("continues through a preamble to a tool call in Responses", async () => {
    const s = setup(redact);
    const fn = { type: "function_call", call_id: "c1" };
    await blocks(s.responses([user("EVIL"), reply, fn, user("Reminder")]));
    await blocks(
      s.responses([
        user("EVIL"),
        { ...reply, phase: "commentary" },
        user("Reminder"),
      ])
    );
    const sent = await s.responses([
      user("EVIL"),
      fn,
      { type: "reasoning" },
      { ...reply, type: "message", phase: "final_answer" },
      user("Next"),
      fn,
    ]);
    expect(sent[0].content).toBe(R);
  });
});
