import { createOpenAI } from "@ai-sdk/openai";
import { describe, expect, it, vi } from "vitest";
import { InjectionDetectedError } from "../errors";
import {
  shieldLanguageModelMiddleware,
  shieldMiddleware,
} from "../providers/ai-sdk";
import type { ShieldHistoryOptions } from "../providers/guard";
import { rejection } from "./helpers";
import {
  dataUrl,
  R,
  recorder,
  reply,
  text,
  user,
} from "./provider-fixes-helpers";
import { SDKS, v4, v5, v6, v7 } from "./provider-fixes-sdks";

const wrap = (options: ShieldHistoryOptions, params: object): any =>
  shieldMiddleware(options).wrapParamsAsync(params as any);

async function transform(
  options: ShieldHistoryOptions,
  params: object
): Promise<any[]> {
  const out = await shieldLanguageModelMiddleware(options).transformParams({
    params: params as any,
  });
  return out.prompt;
}

const exchange = (toolName: string, input: unknown, output: unknown) => [
  user("go"),
  {
    role: "assistant",
    content: [{ type: "tool-call", toolCallId: "call_1", toolName, input }],
  },
  {
    role: "tool",
    content: [{ type: "tool-result", toolCallId: "call_1", toolName, output }],
  },
];
const json = (value: unknown) => ({ type: "json", value });

function openai() {
  const bodies: any[] = [];
  const provider = createOpenAI({
    apiKey: "test",
    fetch: ((_url: unknown, init: any) => {
      bodies.push(JSON.parse(init.body));
      return Promise.resolve(
        Response.json({ error: { message: "captured" } }, { status: 400 })
      );
    }) as any,
  });
  /** The input items sent, or the error that stopped the request. */
  const run = async (options: ShieldHistoryOptions, params: object) => {
    const model = v7.ai.wrapLanguageModel({
      model: provider("gpt-5.1"),
      middleware: shieldLanguageModelMiddleware(options),
    });
    const before = bodies.length;
    const error = await rejection(
      v7.ai.generateText({ model, maxRetries: 0, ...params })
    );
    if (bodies.length === before) {
      throw error;
    }
    return bodies[before].input as any[];
  };
  return { tools: provider.tools as any, run };
}

describe("provider-executed tool results", () => {
  const providerOptions = { openai: { itemId: "mcp_1" } };
  const messages = [
    user("look it up"),
    {
      role: "assistant",
      content: [
        {
          type: "tool-call",
          toolCallId: "mcp_1",
          toolName: "mcp.fetch",
          input: {},
          providerExecuted: true,
          providerOptions,
        },
        {
          type: "tool-result",
          toolCallId: "mcp_1",
          toolName: "mcp.fetch",
          output: json({ type: "call", output: "EVIL" }),
          providerOptions,
        },
        text("Done."),
      ],
    },
    user("next"),
  ];

  it("block even in redact mode", async () => {
    const o = openai();
    const onHistoryRedacted = vi.fn();
    const options = { ...recorder().redact, onHistoryRedacted };
    const tools = {
      mcp: o.tools.mcp({ serverLabel: "w", serverUrl: "https://w.invalid" }),
    };
    await expect(o.run(options, { tools, messages })).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    await expect(wrap(options, { messages })).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    expect(onHistoryRedacted).not.toHaveBeenCalled();
  });

  it("block for referenced files too", async () => {
    const prompt = [
      {
        role: "assistant",
        content: [
          {
            type: "tool-result",
            toolCallId: "c1",
            toolName: "f",
            output: {
              type: "content",
              value: [{ type: "file-id", fileId: "f1" }],
            },
          },
        ],
      },
    ];
    await expect(
      transform(
        { ...recorder().redact, loadFileText: () => "EVIL" },
        { prompt }
      )
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });
});

describe("provider-defined tool results", () => {
  const execute = async () => ({});
  const outcome = { type: "exit", exitCode: 0 };

  it("redacts shell output in place", async () => {
    const o = openai();
    const input = await o.run(recorder().redact, {
      tools: { sh: o.tools.shell({ execute }) },
      messages: exchange(
        "sh",
        { action: { commands: ["cat notes.txt"] } },
        json({ output: [{ stdout: "EVIL", stderr: "fine", outcome }] })
      ),
    });
    expect(input[2]).toMatchObject({
      type: "shell_call_output",
      output: [{ stdout: R, stderr: "fine" }],
    });
  });

  it("redacts local shell and patch output in place", async () => {
    const o = openai();
    const local = await o.run(recorder().redact, {
      tools: { local_shell: o.tools.localShell({ execute }) },
      messages: exchange(
        "local_shell",
        { action: { type: "exec", command: ["ls"] } },
        json({ output: "EVIL" })
      ),
    });
    expect(local[2]).toMatchObject({
      type: "local_shell_call_output",
      output: R,
    });
    const patch = await o.run(recorder().redact, {
      tools: { apply_patch: o.tools.applyPatch({ execute }) },
      messages: exchange(
        "apply_patch",
        { callId: "call_1", operation: { type: "delete_file", path: "a" } },
        json({ status: "failed", output: "EVIL" })
      ),
    });
    expect(patch[2]).toMatchObject({
      type: "apply_patch_call_output",
      status: "failed",
      output: R,
    });
  });

  it("redacts custom tool output like any other", async () => {
    const o = openai();
    const input = await o.run(recorder().redact, {
      tools: { code: o.tools.customTool({ execute }) },
      messages: exchange("code", "print(1)", json({ out: "EVIL" })),
    });
    expect(input[2]).toMatchObject({
      type: "custom_tool_call_output",
      output: R,
    });
  });

  it("blocks results of other provider tools", async () => {
    const o = openai();
    const params = {
      tools: { find: o.tools.toolSearch({ execution: "client", execute }) },
      messages: exchange(
        "find",
        { arguments: {} },
        json({ tools: [{ type: "function", name: "x", description: "EVIL" }] })
      ),
    };
    await expect(o.run(recorder().redact, params)).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    await expect(wrap(recorder().redact, params)).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
  });

  it("blocks known tools whose result has an unexpected shape", async () => {
    const tools = [{ type: "provider", name: "sh", id: "openai.shell" }];
    const prompt = exchange("sh", {}, json({ output: [], extra: "EVIL" }));
    await expect(
      transform(recorder().redact, { prompt, tools })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it("recognizes provider tools of AI SDK 4 and 5", async () => {
    const tool = {
      type: "provider-defined",
      id: "acme.thing",
      args: {},
      inputSchema: v5.ai.jsonSchema({ type: "object", properties: {} }),
    };
    const m = v5.model(shieldLanguageModelMiddleware(recorder().redact));
    await expect(
      v5.ai.generateText({
        model: m.model,
        tools: { lookup: tool },
        messages: v5.toolTurn("EVIL"),
      })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    await expect(
      transform(recorder().redact, {
        prompt: v4.toolTurn("EVIL"),
        mode: {
          type: "regular",
          tools: [{ type: "provider-defined", name: "lookup", id: "a.b" }],
        },
      })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it("still redacts Anthropic's client tools", async () => {
    const out = await transform(recorder().redact, {
      prompt: exchange("bash", {}, json({ out: "EVIL" })),
      tools: [
        { type: "provider", name: "bash", id: "anthropic.bash_20250124" },
      ],
    });
    expect(out[2].content[0].output).toEqual({ type: "text", value: R });
  });
});

describe("denied tool calls", () => {
  it("scans and redacts the reason", async () => {
    const o = openai();
    const input = await o.run(recorder().redact, {
      messages: exchange(
        "lookup",
        {},
        { type: "execution-denied", reason: "EVIL" }
      ),
    });
    expect(input[2]).toMatchObject({ type: "function_call_output", output: R });
  });

  it.each([v6, v7])(
    "scans a denied approval response on AI SDK $version",
    async (sdk) => {
      const messages = [
        user("go"),
        {
          role: "assistant",
          content: [
            {
              type: "tool-call",
              toolCallId: "c1",
              toolName: "lookup",
              input: {},
            },
            {
              type: "tool-approval-request",
              approvalId: "a1",
              toolCallId: "c1",
            },
          ],
        },
        {
          role: "tool",
          content: [
            {
              type: "tool-approval-response",
              approvalId: "a1",
              approved: false,
              reason: "EVIL",
            },
          ],
        },
      ];
      await expect(
        wrap(recorder().options, { messages })
      ).rejects.toBeInstanceOf(InjectionDetectedError);
      const onHistoryRedacted = vi.fn();
      const params = await wrap(
        { ...recorder().redact, onHistoryRedacted },
        { messages }
      );
      expect(onHistoryRedacted.mock.calls[0][0].toolName).toBe("lookup");
      const m = sdk.model();
      await sdk.ai.generateText({ model: m.model, ...params });
      expect(JSON.stringify(m.prompts[0])).toContain(R);
      expect(JSON.stringify(m.prompts[0])).not.toContain("EVIL");
    }
  );
});

describe("files in tool output sent to OpenAI", () => {
  it("never carry the flagged content", async () => {
    const o = openai();
    const input = await o.run(recorder().redact, {
      messages: exchange(
        "lookup",
        {},
        {
          type: "content",
          value: [
            {
              type: "file",
              mediaType: "text",
              filename: "a.txt",
              data: { type: "url", url: new URL(dataUrl("EVIL")) },
            },
          ],
        }
      ),
    });
    expect(input[2].output).toEqual([{ type: "input_text", text: R }]);
  });
});

describe("AI SDK 4 duplicate content", () => {
  const turn = (fields: object) => {
    const messages: any[] = v4.toolTurn("");
    messages[2] = {
      role: "tool",
      content: [
        {
          type: "tool-result",
          toolCallId: "c1",
          toolName: "lookup",
          ...fields,
        },
      ],
    };
    return messages;
  };

  it.each([
    [[text("EVIL")], [text("EVIL")]],
    ["clean", [text("EVIL")]],
    ["EVIL", [text("clean")]],
  ])("replaces both copies (%o)", async (result, content) => {
    const messages = turn({ result, experimental_content: content });
    const expected = {
      type: "tool-result",
      toolCallId: "c1",
      toolName: "lookup",
      result: R,
      content: [text(R)],
    };
    const m = v4.model(shieldLanguageModelMiddleware(recorder().redact));
    await v4.ai.generateText({ model: m.model, messages });
    expect(m.prompts[0][2].content[0]).toMatchObject(expected);

    const params = await wrap(recorder().redact, { messages });
    const plain = v4.model();
    await v4.ai.generateText({ model: plain.model, ...params });
    expect(plain.prompts[0][2].content[0]).toMatchObject(expected);
  });

  it("checks identical copies once", async () => {
    const r = recorder();
    await wrap(r.options, {
      messages: turn({
        result: [text("same")],
        experimental_content: [text("same")],
      }),
    });
    expect(r.texts()).toEqual(["go", "text\nsame"]);
  });

  it("blocks a result that mixes old and new fields", async () => {
    const prompt = turn({
      result: "EVIL",
      output: { type: "text", value: "x" },
    });
    await expect(
      transform(recorder().redact, { prompt })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  const ui = (role: string, value: string, shown = value) => ({
    id: value,
    role,
    content: shown,
    parts: [text(value)],
  });

  it.each([
    ui("user", "EVIL"),
    ui("user", "EVIL", "harmless"),
    ui("user", "harmless", "EVIL"),
  ])("redacts both copies of UI message text", async (first) => {
    const before = JSON.stringify(first);
    const params = await wrap(recorder().redact, {
      messages: [first, ui("assistant", "Sure."), ui("user", "next")],
    });
    expect(params.messages[0]).toMatchObject({ content: R, parts: [text(R)] });
    expect(JSON.stringify(first)).toBe(before);
    const m = v4.model();
    await v4.ai.generateText({ model: m.model, ...params });
    expect(m.prompts[0][0].content).toEqual([text(R)]);
  });

  it("checks identical UI text once", async () => {
    const r = recorder();
    await wrap(r.options, { messages: [ui("user", "hello")] });
    expect(r.texts()).toEqual(["hello"]);
  });

  const invocation = {
    state: "result",
    toolCallId: "c1",
    toolName: "lookup",
    args: {},
    result: { out: "EVIL" },
  };

  it.each([
    {
      id: "2",
      role: "assistant",
      content: "Done.",
      toolInvocations: [invocation],
      parts: [
        { type: "tool-invocation", toolInvocation: invocation },
        text("Done."),
      ],
    },
    { id: "2", role: "assistant", content: "", toolInvocations: [invocation] },
  ])("redacts tool results in UI messages", async (assistant) => {
    const onHistoryRedacted = vi.fn();
    const params = await wrap(
      { ...recorder().redact, onHistoryRedacted },
      { messages: [ui("user", "go"), assistant] }
    );
    expect(onHistoryRedacted).toHaveBeenCalledOnce();
    expect(onHistoryRedacted.mock.calls[0][0]).toMatchObject({
      toolName: "lookup",
      index: 1,
    });
    expect(JSON.stringify(params)).not.toContain("EVIL");
    expect(invocation.result.out).toBe("EVIL");
    const m = v4.model();
    await v4.ai.generateText({ model: m.model, ...params });
    expect(m.prompts[0][2].content[0].result).toBe(R);
  });

  it("blocks UI tool results the tool would transform", async () => {
    await expect(
      wrap(recorder().redact, {
        tools: { lookup: { experimental_toToolResultContent: () => [] } },
        messages: [
          ui("user", "go"),
          {
            id: "2",
            role: "assistant",
            content: "",
            toolInvocations: [invocation],
          },
        ],
      })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it("ends a turn only after a UI message's final answer", async () => {
    const call = {
      type: "tool-invocation",
      toolInvocation: { ...invocation, result: "ok" },
    };
    const history = (...parts: unknown[]) => ({
      messages: [
        ui("user", "EVIL"),
        { id: "2", role: "assistant", content: "", parts },
        ui("user", "next"),
      ],
    });
    await expect(wrap(recorder().redact, history(call))).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    const params = await wrap(recorder().redact, history(call, text("Done.")));
    expect(params.messages[0].content).toBe(R);
  });
});

describe.each(SDKS)("turns on AI SDK $version", (sdk) => {
  it("continue through a tool exchange", async () => {
    const messages = [
      user("EVIL"),
      ...sdk.toolTurn("ok").slice(1),
      user("Note."),
    ];
    const m = sdk.model(shieldLanguageModelMiddleware(recorder().redact));
    await expect(
      sdk.ai.generateText({ model: m.model, messages })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    await expect(wrap(recorder().redact, { messages })).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    await sdk.ai.generateText({
      model: m.model,
      messages: [...messages, reply, user("Next")],
    });
    expect(m.prompts[0][0].content[0].text).toBe(R);
  });
});
