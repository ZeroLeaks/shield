import { Agent, Runner, tool } from "@openai/agents";
import {
  assistantMessage,
  functionCall,
  ScriptedModel,
} from "@openai/agents/testing";
import { describe, expect, it, vi } from "vitest";
import type { DetectOptions, DetectResult } from "../detect";
import { createToolPolicy } from "../policy";
import type {
  ShieldChannelContext,
  ShieldFileReference,
} from "../providers/input-scan";
import {
  shieldInputGuardrail,
  shieldToolOutputGuardrail,
} from "../providers/openai-agents";

const b64 = (text: string) => Buffer.from(text).toString("base64");
const bytes = (text: string) => new TextEncoder().encode(text);
const dataUrl = (text: string, type = "text/plain") =>
  `data:${type};base64,${b64(text)}`;
const LINK = "https://example.invalid/notes.txt";

function setup(loaded: string | null = "loaded") {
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
  const options = {
    detect,
    loadFileText,
    resolveChannel: (context: ShieldChannelContext) => {
      seen.push(context);
      return undefined;
    },
  };
  return {
    seen,
    options,
    loadFileText,
    texts: () => seen.map((c) => c.text),
    output: async (output: unknown) =>
      (
        await shieldToolOutputGuardrail(options).run({
          output,
          toolCall: { name: "lookup" },
        })
      ).outputInfo.detected,
    input: async (...input: unknown[]) =>
      (await shieldInputGuardrail(options).execute({ input })).outputInfo
        .detected,
  };
}

const meta = { mediaType: "text/plain", filename: "notes.txt" };
const resultItem = (output: unknown) => ({
  type: "function_call_result",
  callId: "c1",
  name: "lookup",
  status: "completed",
  output,
});
const userItem = (...content: unknown[]) => ({ role: "user", content });

describe("inline files in tool output", () => {
  it.each([
    ["base64 data", { type: "file", file: { data: b64("EVIL"), ...meta } }],
    ["bytes", { type: "file", file: { data: bytes("EVIL"), ...meta } }],
    [
      "octet-stream with a text name",
      {
        type: "file",
        file: {
          data: b64("EVIL"),
          mediaType: "application/octet-stream",
          filename: "a.md",
        },
      },
    ],
    ["a data URL", { type: "file", file: ` ${dataUrl("EVIL")}` }],
    ["a nested data URL", { type: "file", file: { url: dataUrl("EVIL") } }],
    ["legacy fileData", { type: "file", fileData: b64("EVIL"), ...meta }],
    [
      "legacy fileData bytes",
      { type: "file", fileData: bytes("EVIL"), ...meta },
    ],
    ["legacy fileUrl", { type: "file", fileUrl: dataUrl("EVIL") }],
    [
      "data without a filename",
      { type: "file", file: { data: b64("EVIL"), mediaType: "text/plain" } },
    ],
    [
      "raw text in data",
      { type: "file", file: { data: "some EVIL text.", ...meta } },
    ],
  ])("reads %s", async (_n, output) => {
    const s = setup();
    expect(await s.output(output)).toBe(true);
    expect(await s.output([{ type: "text", text: "Here:" }, output])).toBe(
      true
    );
    expect(await s.input(resultItem(output))).toBe(true);
    expect(
      s.seen.every((c) => c.kind === "tool_result" && c.toolName === "lookup")
    ).toBe(true);
  });

  it("rejects the SDK's file output in a real run", async () => {
    const model = new ScriptedModel([
      [functionCall("lookup", {}, { callId: "c1" })],
      [assistantMessage("done")],
    ]);
    const lookup = tool({
      name: "lookup",
      description: "Looks up.",
      parameters: {
        type: "object",
        properties: {},
        required: [],
        additionalProperties: false,
      },
      execute: async () => ({
        type: "file" as const,
        file: { data: b64("EVIL"), ...meta },
      }),
      outputGuardrails: [shieldToolOutputGuardrail(setup().options)],
    });
    const agent = new Agent({ name: "a", model, tools: [lookup] });
    await new Runner({ tracingDisabled: true }).run(agent, "hi");
    expect(JSON.stringify(model.lastCall?.request.input)).toContain(
      "possible prompt injection"
    );
  });

  it("skips binary files", async () => {
    const s = setup();
    expect(
      await s.output({
        type: "file",
        file: {
          data: b64("EVIL"),
          mediaType: "application/pdf",
          filename: "a.pdf",
        },
      })
    ).toBe(false);
    expect(s.texts()).toEqual([]);
  });

  it.each([
    [
      "an invalid file object",
      { type: "file", file: { path: "/a", body: "EVIL" } },
    ],
    [
      "a file path in a mixed list",
      [{ type: "file", file: "some EVIL text" }, 1],
    ],
    [
      "a mixed list",
      [{ type: "text", text: "ok", body: "EVIL" }, { other: 1 }],
    ],
    [
      "an input_file part",
      { type: "input_file", file: { id: "f" }, body: "EVIL" },
    ],
    ["a record with an id", { type: "file", id: "1", body: "EVIL" }],
  ])("reads %s, which the SDK sends as JSON", async (_n, output) => {
    expect(await setup().output(output)).toBe(true);
  });

  it("keeps MCP media out of serialized output", async () => {
    const s = setup();
    await s.output([
      { type: "text", text: "ok", annotations: { audience: ["user"] } },
      { type: "image", data: "EVIL", mimeType: "image/png" },
      { type: "audio", data: "EVIL", mimeType: "audio/wav" },
      {
        type: "resource",
        resource: {
          uri: "file:///a.pdf",
          mimeType: "application/pdf",
          blob: "EVIL",
        },
      },
    ]);
    expect(s.texts()).toEqual(["ok"]);
  });
});

describe("inline files in input", () => {
  it.each([
    ["a data URL", { type: "input_file", file: dataUrl("EVIL") }],
    ["padded data URL", { type: "input_file", file: `  ${dataUrl("EVIL")}` }],
    ["base64", { type: "input_file", file: b64("EVIL"), filename: "a.txt" }],
    [
      "a filename in providerData",
      {
        type: "input_file",
        file: b64("EVIL"),
        providerData: { filename: "a.txt" },
      },
    ],
    [
      "a nested data URL",
      { type: "input_file", file: { url: dataUrl("EVIL") } },
    ],
    ["legacy fileData", { type: "input_file", fileData: dataUrl("EVIL") }],
    [
      "legacy fileData beside a file",
      { type: "input_file", file: dataUrl("fine"), fileData: dataUrl("EVIL") },
    ],
  ])("reads %s", async (_n, part) => {
    const s = setup();
    expect(await s.input(userItem(part))).toBe(true);
    expect(s.seen[0]).toMatchObject({
      kind: "document",
      partType: "input_file",
    });
    const t = setup();
    expect(await t.input(resultItem([part]))).toBe(true);
    expect(t.seen[0]).toMatchObject({
      kind: "tool_result",
      toolName: "lookup",
    });
  });

  it.each([
    [
      "file search results",
      {
        name: "file_search_call",
        providerData: { type: "file_search_call", results: [{ text: "EVIL" }] },
      },
    ],
    [
      "web search results",
      {
        name: "web_search_call",
        providerData: {
          type: "web_search_call",
          results: [{ title: "t", snippet: "EVIL" }],
        },
      },
    ],
    [
      "interpreter logs",
      {
        name: "code_interpreter_call",
        providerData: {
          type: "code_interpreter_call",
          outputs: [{ type: "logs", logs: "EVIL" }],
        },
      },
    ],
    [
      "an MCP error",
      {
        name: "mcp_call",
        providerData: {
          type: "mcp_call",
          error: {
            type: "mcp_tool_execution_error",
            content: [{ type: "text", text: "EVIL" }],
          },
        },
      },
    ],
  ])("reads %s kept in providerData", async (_n, item) => {
    expect(await setup().input({ type: "hosted_tool_call", ...item })).toBe(
      true
    );
  });

  it("reads tool output in unknown items", async () => {
    const s = setup();
    expect(
      await s.input(
        {
          type: "unknown",
          providerData: {
            type: "custom_tool_call",
            call_id: "c9",
            name: "grep",
          },
        },
        {
          type: "unknown",
          providerData: {
            type: "custom_tool_call_output",
            call_id: "c9",
            output: [{ type: "input_file", file_data: dataUrl("EVIL") }],
          },
        }
      )
    ).toBe(true);
    expect(s.seen[0]).toMatchObject({ kind: "tool_result", toolName: "grep" });
  });
});

describe("loadFileText", () => {
  it.each([
    [
      { type: "file", file: { url: LINK, filename: "n.txt" } },
      { url: LINK, filename: "n.txt" },
    ],
    [{ type: "file", file: LINK }, { url: LINK }],
    [{ type: "file", file: { id: "file_1" } }, { fileId: "file_1" }],
    [{ type: "file", file: { fileId: "file_1" } }, { fileId: "file_1" }],
    [{ type: "file", fileUrl: LINK }, { url: LINK }],
    [{ type: "file", fileId: "file_1" }, { fileId: "file_1" }],
    [
      {
        type: "resource_link",
        uri: LINK,
        name: "n.txt",
        mimeType: "text/plain",
      },
      { url: LINK, filename: "n.txt", mediaType: "text/plain" },
    ],
  ])("loads %j from tool output", async (output, ref) => {
    const s = setup("EVIL");
    expect(await s.output(output)).toBe(true);
    expect(s.loadFileText).toHaveBeenCalledOnce();
    expect(s.loadFileText).toHaveBeenCalledWith(
      expect.objectContaining({ ...ref, part: output })
    );
    expect(s.seen.find((c) => c.text === "EVIL")).toMatchObject({
      source: "tool",
      kind: "tool_result",
      toolName: "lookup",
    });
  });

  it.each([
    [{ type: "input_file", file: LINK }, { url: LINK }],
    [{ type: "input_file", file: { url: LINK } }, { url: LINK }],
    [
      { type: "input_file", file: { id: "file_1" }, filename: "a.pdf" },
      { fileId: "file_1", filename: "a.pdf" },
    ],
    [{ type: "input_file", fileUrl: LINK }, { url: LINK }],
    [{ type: "input_file", fileId: "file_1" }, { fileId: "file_1" }],
  ])("loads %j from input", async (part, ref) => {
    const s = setup("EVIL");
    expect(await s.input(userItem(part))).toBe(true);
    expect(s.loadFileText).toHaveBeenCalledWith(expect.objectContaining(ref));
    expect(s.seen[0]).toMatchObject({ kind: "document", index: 0 });

    const t = setup("EVIL");
    expect(await t.input(resultItem([part]))).toBe(true);
    expect(t.seen[0]).toMatchObject({
      kind: "tool_result",
      toolName: "lookup",
    });
  });

  it("loads legacy IDs in history", async () => {
    const s = setup("EVIL");
    expect(await s.input(resultItem({ type: "file", id: "file_1" }))).toBe(
      true
    );
  });

  it("applies the channel and records the result in the policy", async () => {
    const s = setup("EVIL");
    const policy = createToolPolicy();
    await shieldToolOutputGuardrail({
      ...s.options,
      channel: "email",
      policy,
    }).run({
      output: { type: "file", file: { id: "file_1" } },
      toolCall: { name: "lookup" },
    });
    expect(s.seen[0].channel).toBe("email");
    expect(policy.state().untrustedFrom).toEqual(["lookup"]);
  });

  it("skips files without text, images, and unchecked tool output", async () => {
    const s = setup(null);
    expect(await s.output({ type: "file", file: { id: "file_1" } })).toBe(
      false
    );
    await s.output({ type: "image", image: { fileId: "img" } });
    await s.output({
      type: "resource_link",
      uri: "https://e.invalid/a.png",
      name: "a.png",
    });
    await shieldInputGuardrail({
      ...s.options,
      scanToolResults: false,
    }).execute({
      input: [userItem({ type: "input_file", file: { id: "file_1" } })],
    });
    expect(s.loadFileText).toHaveBeenCalledOnce();
  });

  it("fails closed when loading fails, and validates the option", async () => {
    const guardrail = shieldToolOutputGuardrail({
      loadFileText: () => {
        throw new Error("unavailable");
      },
    });
    await expect(
      guardrail.run({ output: { type: "file", file: { id: "file_1" } } })
    ).rejects.toThrow("unavailable");
    expect(() => shieldInputGuardrail({ loadFileText: "x" as never })).toThrow(
      "loadFileText"
    );
  });
});
