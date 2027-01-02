import {
  AIMessage,
  type BaseMessage,
  HumanMessage,
  ToolMessage,
} from "@langchain/core/messages";
import { tool } from "@langchain/core/tools";
import { FakeListChatModel } from "@langchain/core/utils/testing";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DetectOptions, DetectResult } from "../detect";
import { InjectionDetectedError } from "../errors";
import type { ShieldHistoryOptions } from "../providers/guard";
import type {
  ShieldChannelContext,
  ShieldFileReference,
} from "../providers/input-scan";
import { ShieldCallbackHandler, shieldChatModel } from "../providers/langchain";

const R = "[REDACTED]";
const b64 = (text: string) => Buffer.from(text).toString("base64");
const dataUrl = (text: string, type = "text/plain") =>
  `data:${type};base64,${b64(text)}`;
const text = (value: string) => ({ type: "text", text: value });
const URL_ = "https://example.invalid/notes.txt";

function setup(options: ShieldHistoryOptions = {}, loaded = "loaded") {
  const seen: ShieldChannelContext[] = [];
  const detect: DetectOptions = {
    classifier: false,
    escalate: {
      minScore: 0,
      detector: async (input): Promise<DetectResult | null> =>
        input.includes("EVIL")
          ? {
              detected: true,
              risk: "high",
              score: 0.9,
              matches: [{ category: "test", pattern: "test", confidence: 0.9 }],
            }
          : null,
    },
  };
  const loadFileText = vi.fn(async (_file: ShieldFileReference) => loaded);
  const config = {
    detect,
    loadFileText,
    resolveChannel: (context: ShieldChannelContext) => {
      seen.push(context);
      return undefined;
    },
    ...options,
  };
  const model = new FakeListChatModel({ responses: ["ok"] });
  const generate = vi.spyOn(model, "_generate");
  const wrapped = shieldChatModel(model, { harden: false, ...config });
  return {
    seen,
    config,
    loadFileText,
    texts: () => seen.map((c) => c.text),
    send: async (messages: BaseMessage[]): Promise<any[]> => {
      await wrapped.invoke(messages);
      return generate.mock.lastCall?.[0] ?? [];
    },
  };
}

const human = (...content: unknown[]) =>
  new HumanMessage({ content: content as never });
const call = () =>
  new AIMessage({
    content: "",
    tool_calls: [{ id: "c1", name: "lookup", args: {} }],
  });
const result = (...content: unknown[]) =>
  new ToolMessage({ content: content as never, tool_call_id: "c1" });
const nested = (...content: unknown[]) =>
  human({ type: "tool_result", tool_use_id: "c1", content });
const later = () => [new AIMessage("Sure."), new HumanMessage("Next")];
const redact = { onFlaggedHistory: "redact" } as const;

afterEach(() => {
  vi.restoreAllMocks();
});

describe("referenced files in tool output", () => {
  const refs: [string, unknown, Partial<ShieldFileReference>][] = [
    [
      "a URL file block",
      {
        type: "file",
        url: URL_,
        mimeType: "text/plain",
        metadata: { uri: URL_, name: "notes.txt" },
      },
      { url: URL_, mediaType: "text/plain", filename: "notes.txt" },
    ],
    ["a file ID block", { type: "file", fileId: "f1" }, { fileId: "f1" }],
    [
      "a 0.3 ID block",
      { type: "file", source_type: "id", id: "f1" },
      { fileId: "f1" },
    ],
    [
      "an Anthropic URL document",
      { type: "document", title: "Doc", source: { type: "url", url: URL_ } },
      { url: URL_, filename: "Doc" },
    ],
    [
      "an Anthropic file document",
      { type: "document", source: { type: "file", file_id: "f1" } },
      { fileId: "f1" },
    ],
    [
      "an OpenAI file part",
      { type: "file", file: { file_id: "f1" } },
      { fileId: "f1" },
    ],
    ["a Responses file", { type: "input_file", file_url: URL_ }, { url: URL_ }],
    [
      "a Gemini media block",
      { type: "media", mimeType: "application/pdf", fileUri: "gs://b/f" },
      { url: "gs://b/f", mediaType: "application/pdf" },
    ],
    [
      "a Bedrock S3 document",
      {
        type: "document",
        document: {
          name: "doc",
          format: "pdf",
          source: { s3Location: { uri: "s3://b/f" } },
        },
      },
      { url: "s3://b/f", filename: "doc" },
    ],
    [
      "a wrapped file block",
      { type: "non_standard", value: { type: "input_file", file_id: "f1" } },
      { fileId: "f1" },
    ],
  ];

  it.each(refs)("loads %s once, as tool output", async (_n, block, ref) => {
    for (const message of [result(block), nested(block)]) {
      const s = setup();
      await s.send([call(), message]);
      expect(s.loadFileText).toHaveBeenCalledOnce();
      expect(s.loadFileText).toHaveBeenCalledWith(expect.objectContaining(ref));
      expect(s.seen.find((c) => c.text === "loaded")).toMatchObject({
        source: "tool",
        kind: "tool_result",
        toolName: "lookup",
        index: 1,
      });
    }
  });

  it.each(refs)("loads %s in handleToolEnd", async (_n, block, ref) => {
    const s = setup();
    const handler = new ShieldCallbackHandler(s.config);
    await handler.handleToolEnd(
      new ToolMessage({
        content: [block] as never,
        tool_call_id: "c1",
        name: "lookup",
      })
    );
    await handler.handleToolEnd({
      lc_direct_tool_output: true,
      update: {
        messages: [
          new ToolMessage({
            content: [block] as never,
            tool_call_id: "c1",
            name: "lookup",
          }),
        ],
      },
    });
    expect(s.loadFileText).toHaveBeenCalledTimes(2);
    expect(s.loadFileText).toHaveBeenCalledWith(expect.objectContaining(ref));
    for (const c of s.seen.filter((c) => c.text === "loaded")) {
      expect(c).toMatchObject({ kind: "tool_result", toolName: "lookup" });
    }
  });

  it("names the tool for output returned without a tool call", async () => {
    const s = setup();
    const lookup = tool(async () => [{ type: "file", url: URL_ }] as never, {
      name: "lookup",
      description: "Looks up.",
      schema: { type: "object", properties: {} },
    });
    await lookup.invoke(
      {},
      { callbacks: [new ShieldCallbackHandler(s.config)] }
    );
    expect(s.seen.find((c) => c.text === "loaded")).toMatchObject({
      kind: "tool_result",
      toolName: "lookup",
    });
  });

  it("still checks the title of a referenced file", async () => {
    const s = setup();
    await s.send([
      human({
        type: "file",
        url: URL_,
        metadata: { title: "Title", context: "Context" },
      }),
    ]);
    expect(s.texts().sort()).toEqual(["Context", "Title", "loaded"]);
    expect(s.seen.every((c) => c.kind === "document")).toBe(true);
  });

  it("does not load images given as generic media", async () => {
    const s = setup();
    await s.send([
      human({ type: "media", mimeType: "image/png", fileUri: "gs://b/i" }),
      result({
        type: "fileData",
        fileData: { mimeType: "video/mp4", fileUri: "gs://b/v" },
      }),
    ]);
    expect(s.loadFileText).not.toHaveBeenCalled();
  });

  it("loads nothing when tool results are not checked", async () => {
    const s = setup({ scanToolResults: false });
    await s.send([call(), result({ type: "file", url: URL_ })]);
    await new ShieldCallbackHandler(s.config).handleToolEnd(
      result({ type: "file", url: URL_ })
    );
    expect(s.loadFileText).not.toHaveBeenCalled();
  });
});

describe("tool output in unknown shapes", () => {
  const issue = { type: "issue", title: "Bug", body: "EVIL body" };

  it.each([
    ["an unknown type", issue],
    ["no type", { kind: "issue", body: "EVIL body" }],
    ["a file type without a file", { type: "file", path: "/a", body: "EVIL" }],
    ["a document type without a source", { type: "document", body: "EVIL" }],
    ["an image type without an image", { type: "image", alt: "EVIL" }],
    [
      "a search result without content",
      { type: "search_result", snippet: "EVIL" },
    ],
    ["prose beside a file", { type: "file", fileId: "f", content: "EVIL" }],
    ["a wrapped unknown block", { type: "non_standard", value: issue }],
  ])("checks %s", async (_n, block) => {
    const s = setup();
    await expect(s.send([call(), result(block)])).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    await expect(s.send([call(), nested(block)])).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    await expect(
      new ShieldCallbackHandler(s.config).handleToolEnd(result(block))
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it("replaces a flagged unknown block with a text block", async () => {
    const message = result(text("fine"), issue);
    const sent = await setup(redact).send([call(), message]);
    expect(sent[1].content).toEqual([text("fine"), text(R)]);
    expect(message.content[1]).toBe(issue);
  });

  it("leaves media, reasoning, and cache blocks unread", async () => {
    const s = setup();
    const png = `data:image/png;base64,${b64("EVIL")}`;
    await s.send([
      call(),
      result(
        { type: "image_url", image_url: { url: png } },
        { type: "image_url", image_url: png },
        { type: "image", mimeType: "image/png", data: b64("EVIL") },
        {
          type: "image",
          source: { type: "base64", media_type: "image/png", data: "EVIL" },
        },
        { type: "image", image: { format: "png", source: { bytes: "EVIL" } } },
        { type: "input_image", image_url: png, detail: "auto" },
        { type: "audio", mimeType: "audio/wav", data: "EVIL" },
        { type: "input_audio", input_audio: { data: "EVIL", format: "wav" } },
        { type: "video", url: "https://example.invalid/EVIL.mp4" },
        { type: "media", mimeType: "image/png", data: "EVIL" },
        {
          type: "inlineData",
          inlineData: { mimeType: "image/png", data: "EVIL" },
        },
        { type: "file", mimeType: "application/pdf", data: "EVIL" },
        { type: "reasoning", reasoning: "", signature: "EVIL" },
        { type: "thinking", thinking: "", signature: "EVIL" },
        { type: "redacted_thinking", data: "EVIL" },
        { type: "cache_point", cachePoint: { type: "default" } },
        { cachePoint: { type: "default" } }
      ),
    ]);
    expect(s.texts()).toEqual([]);
  });

  it("blocks rather than rewrites structured provider blocks", async () => {
    await expect(
      setup(redact).send([
        call(),
        nested({ type: "browser_state", tabs: [{ title: "EVIL" }] }),
      ])
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it("checks fields beside `content` in raw tool output", async () => {
    const handler = new ShieldCallbackHandler(setup().config);
    await expect(
      handler.handleToolEnd({ content: "fine", extra: "EVIL" })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    await expect(
      handler.handleToolEnd({ content: { body: "EVIL" } })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    await expect(
      handler.handleToolEnd([
        { type: "file", mimeType: "text/plain", data: b64("EVIL") },
      ])
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });
});

describe("provider-native blocks", () => {
  const files: [string, unknown, unknown][] = [
    [
      "0.3 base64",
      {
        type: "file",
        source_type: "base64",
        mime_type: "text/plain",
        data: b64("EVIL"),
        metadata: { filename: "a.txt" },
      },
      text(R),
    ],
    [
      "0.3 text",
      {
        type: "file",
        source_type: "text",
        mime_type: "text/plain",
        text: "EVIL",
      },
      text(R),
    ],
    [
      "v1 file",
      { type: "file", mimeType: "text/csv", data: b64("EVIL") },
      text(R),
    ],
    [
      "v1 bytes",
      {
        type: "file",
        mimeType: "text/plain",
        data: new TextEncoder().encode("EVIL"),
      },
      text(R),
    ],
    [
      "raw text in data",
      { type: "file", mimeType: "text/plain", data: "some EVIL text." },
      text(R),
    ],
    [
      "text-plain",
      { type: "text-plain", mimeType: "text/plain", text: "EVIL" },
      text(R),
    ],
    [
      "octet-stream named in metadata",
      {
        type: "file",
        mimeType: "application/octet-stream",
        data: b64("EVIL"),
        metadata: { filename: "a.txt" },
      },
      text(R),
    ],
    [
      "octet-stream named by its URI",
      {
        type: "file",
        mimeType: "application/octet-stream",
        data: b64("EVIL"),
        metadata: { uri: "file:///a.md" },
      },
      text(R),
    ],
    [
      "OpenAI file part",
      { type: "file", file: { file_data: b64("EVIL"), filename: "a.txt" } },
      text(R),
    ],
    [
      "Responses input_file",
      { type: "input_file", file_data: dataUrl("EVIL"), filename: "a.txt" },
      { type: "input_text", text: R },
    ],
    [
      "non_standard wrapper",
      {
        type: "non_standard",
        value: { type: "file", file: { file_data: dataUrl("EVIL") } },
      },
      text(R),
    ],
    [
      "Gemini media",
      { type: "media", mimeType: "text/plain", data: b64("EVIL") },
      text(R),
    ],
    [
      "Gemini inlineData",
      {
        type: "inlineData",
        inlineData: { mimeType: "text/plain", data: b64("EVIL") },
      },
      text(R),
    ],
    [
      "Gemini MIME-typed block",
      { type: "text/plain", data: b64("EVIL") },
      text(R),
    ],
    [
      "text in an image_url",
      { type: "image_url", image_url: { url: `${dataUrl("EVIL text")},x` } },
      text(R),
    ],
    [
      "Bedrock text document",
      {
        type: "document",
        document: { name: "a", format: "txt", source: { text: "EVIL" } },
      },
      text(R),
    ],
    [
      "Bedrock bytes document",
      {
        type: "document",
        document: {
          name: "a",
          format: "md",
          source: { bytes: new TextEncoder().encode("EVIL") },
        },
      },
      text(R),
    ],
    [
      "Groq document",
      { type: "document", document: { id: "d", data: { body: "EVIL" } } },
      { type: "document", document: { id: "d", data: { content: R } } },
    ],
    [
      "Mistral document_url",
      { type: "document_url", document_url: dataUrl("EVIL") },
      text(R),
    ],
    [
      "MCP resource",
      {
        type: "resource",
        resource: {
          uri: "file:///a",
          mimeType: "text/plain",
          blob: b64("EVIL"),
        },
      },
      text(R),
    ],
  ];

  it.each(files)("reads and redacts %s", async (_n, block, expected) => {
    const s = setup(redact);
    const before = JSON.stringify(block);
    const sent = await s.send([human(block)]);
    expect(sent[0].content).toEqual([expected]);
    expect(s.seen[0]).toMatchObject({ source: "tool", kind: "document" });

    const t = setup(redact);
    const out = await t.send([call(), result(block)]);
    expect(out[1].content).toEqual([expected]);
    expect(t.seen[0]).toMatchObject({
      kind: "tool_result",
      toolName: "lookup",
    });
    expect(JSON.stringify(block)).toBe(before);
  });

  it.each([
    [
      "input_text",
      { type: "input_text", text: "EVIL" },
      { type: "input_text", text: R },
    ],
    [
      "wrapped text",
      { type: "non_standard", value: text("EVIL") },
      { type: "non_standard", value: text(R) },
    ],
    ["untyped text", { text: "EVIL" }, { text: R }],
    ["a bare string", "EVIL", R],
  ])("reads %s as the user's message", async (_n, block, expected) => {
    const s = setup(redact);
    await expect(s.send([human(block)])).rejects.toMatchObject({
      source: "user",
    });
    const sent = await s.send([human(block), ...later()]);
    expect(sent[0].content).toEqual([expected]);
  });

  it("reads and redacts title and context in metadata", async () => {
    const block = {
      type: "file",
      source_type: "text",
      mime_type: "text/plain",
      text: "Body",
      metadata: { title: "Report", context: "EVIL" },
    };
    const s = setup(redact);
    const sent = await s.send([human(block)]);
    expect(s.texts()).toEqual(["Report", "EVIL", "Body"]);
    expect(sent[0].content).toEqual([
      { ...block, metadata: { title: "Report", context: R } },
    ]);
    expect(block.metadata.context).toBe("EVIL");
  });

  it("keeps redactions of several parts of one block valid", async () => {
    const s = setup(redact, "EVIL");
    const sent = await s.send([
      call(),
      nested(
        {
          type: "file",
          url: URL_,
          title: "EVIL",
          metadata: { context: "EVIL" },
        },
        { type: "document", title: "EVIL", source: { type: "url", url: URL_ } },
        { type: "text-plain", title: "EVIL", text: "EVIL" }
      ),
    ]);
    expect(sent[1].content[0].content).toEqual([
      text(R),
      {
        type: "document",
        title: R,
        source: { type: "text", media_type: "text/plain", data: R },
      },
      text(R),
    ]);
  });

  it("reads Gemini function responses and server tool results", async () => {
    const s = setup(redact);
    const sent = await s.send([
      human({
        type: "functionResponse",
        functionResponse: { name: "lookup", response: { a: "EVIL" } },
      }),
    ]);
    expect(s.seen[0]).toMatchObject({
      kind: "tool_result",
      toolName: "lookup",
    });
    expect(sent[0].content[0].functionResponse.response).toEqual({ output: R });
    await expect(
      s.send([
        human({
          type: "server_tool_call_result",
          toolCallId: "c1",
          status: "success",
          output: { a: "EVIL" },
        }),
      ])
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });
});

describe("file blocks rewritten for callbacks", () => {
  const run = (config: ShieldHistoryOptions, ...content: unknown[]) => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const { onFlaggedHistory: _o, ...rest } = config;
    return new FakeListChatModel({ responses: ["ok"] }).invoke(
      [human(...content)],
      { callbacks: [new ShieldCallbackHandler(rest)] }
    );
  };

  it("decodes inline text", async () => {
    await expect(
      run(setup().config, {
        type: "file",
        source_type: "base64",
        mime_type: "text/plain",
        data: b64("EVIL"),
      })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it.each([URL_, "https://example.invalid/report.pdf?sig=1"])(
    "loads %s",
    async (url) => {
      const s = setup({}, "EVIL");
      await expect(
        run(s.config, { type: "file", source_type: "url", url })
      ).rejects.toBeInstanceOf(InjectionDetectedError);
      expect(s.loadFileText).toHaveBeenCalledWith(
        expect.objectContaining({ url })
      );
    }
  );

  it("does not load images or URLs it can't identify", async () => {
    const s = setup({}, "EVIL");
    await run(s.config, {
      type: "image",
      source_type: "url",
      url: "https://example.invalid/cat.png",
    });
    await run(
      s.config,
      {
        type: "image_url",
        image_url: { url: "https://example.invalid/img/42" },
      },
      { type: "image_url", image_url: { url: URL_, detail: "low" } },
      { type: "image_url", image_url: { url: dataUrl("EVIL", "image/png") } }
    );
    expect(s.loadFileText).not.toHaveBeenCalled();
  });
});

describe("latest user turn", () => {
  it.each([
    ["tool_calls", call()],
    [
      "a tool_use block",
      new AIMessage({
        content: [
          { type: "tool_use", id: "c1", name: "lookup", input: {} },
        ] as never,
      }),
    ],
    [
      "invalid tool calls",
      new AIMessage({
        content: "",
        invalid_tool_calls: [{ id: "c1", name: "lookup", args: "{" }],
      }),
    ],
  ])("continues through an AI message with %s", async (_n, ai) => {
    await expect(
      setup(redact).send([
        new HumanMessage("EVIL"),
        ai,
        new ToolMessage({ content: "ok", tool_call_id: "c1" }),
        new HumanMessage("Reminder."),
      ])
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it("ends at an AI reply", async () => {
    const sent = await setup(redact).send([
      new HumanMessage("EVIL"),
      ...later(),
    ]);
    expect(sent[0].content).toBe(R);
  });
});
