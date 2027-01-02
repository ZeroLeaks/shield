import Anthropic from "@anthropic-ai/sdk";
import { describe, expect, it, vi } from "vitest";
import { InjectionDetectedError } from "../errors";
import { createHostedDetector } from "../hosted";
import { shieldAnthropic } from "../providers/anthropic";
import { holderAt, nestedFileUnits } from "../providers/content-blocks";
import type { ShieldHistoryOptions } from "../providers/guard";
import { slots } from "../providers/input-scan";
import { rejection } from "./helpers";
import { API_KEY, hostedServer } from "./hosted-server";
import { R, recorder, reply, text, user } from "./provider-fixes-helpers";

function anthropic(options: ShieldHistoryOptions) {
  const bodies: any[] = [];
  const fetch = (_url: unknown, init?: { body?: unknown }) => {
    bodies.push(JSON.parse(String(init?.body)));
    return Promise.resolve(
      Response.json({
        id: "msg_1",
        type: "message",
        role: "assistant",
        model: "test",
        content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn",
        usage: { input_tokens: 1, output_tokens: 1 },
      })
    );
  };
  const client = shieldAnthropic(
    new Anthropic({ apiKey: "test", fetch, maxRetries: 0 }),
    options
  );
  const create = (messages: unknown[], extra = {}, opts = {}) =>
    client.messages.create(
      { model: "test", max_tokens: 10, messages, ...extra } as any,
      opts
    );
  return {
    bodies,
    create,
    send: async (messages: unknown[], extra = {}) => {
      await create(messages, extra, {});
      const [last] = bodies.slice(-1);
      return last.messages;
    },
  };
}

const call = {
  role: "assistant",
  content: [{ type: "tool_use", id: "t1", name: "fetch_doc", input: {} }],
};
const result = (content: unknown) => ({
  type: "tool_result",
  tool_use_id: "t1",
  content,
});
const byId = { type: "document", source: { type: "file", file_id: "file_1" } };
const byUrl = {
  type: "document",
  source: { type: "url", url: "https://files.invalid/a.pdf" },
};
const redactedSource = { type: "text", media_type: "text/plain", data: R };

describe("Anthropic referenced documents", () => {
  it.each([
    [byId, { fileId: "file_1" }],
    [byUrl, { url: "https://files.invalid/a.pdf" }],
  ])("loads %o inside a tool result", async (doc, expected) => {
    const r = recorder();
    const loadFileText = vi.fn(() => "loaded body");
    await anthropic({ ...r.options, loadFileText }).send([
      user("go"),
      call,
      user([result([text("Here it is"), doc])]),
    ]);
    expect(loadFileText).toHaveBeenCalledOnce();
    expect(loadFileText).toHaveBeenCalledWith(
      expect.objectContaining({ ...expected, part: doc })
    );
    expect(r.contexts.find((c) => c.text === "loaded body")).toMatchObject({
      kind: "tool_result",
      toolName: "fetch_doc",
      partType: "document",
      index: 2,
    });
  });

  it("blocks a flagged document inside a tool result", async () => {
    const a = anthropic({ ...recorder().options, loadFileText: () => "EVIL" });
    await expect(
      a.send([user("go"), call, user([result([byId])])])
    ).rejects.toBeInstanceOf(InjectionDetectedError);
    expect(a.bodies).toHaveLength(0);
  });

  it("keeps the document block when redacting body and labels", async () => {
    const doc = {
      ...byId,
      title: "EVIL title",
      context: "EVIL context",
      citations: { enabled: true },
      cache_control: { type: "ephemeral" },
    };
    const before = JSON.stringify(doc);
    const a = anthropic({ ...recorder().redact, loadFileText: () => "EVIL" });
    const sent = await a.send([user([doc, text("Summarize")])]);
    expect(sent[0].content[0]).toEqual({
      ...doc,
      title: R,
      context: R,
      source: redactedSource,
    });
    expect(JSON.stringify(doc)).toBe(before);
  });

  it("keeps every redaction inside one tool result", async () => {
    const onHistoryRedacted = vi.fn();
    const a = anthropic({
      ...recorder().redact,
      loadFileText: () => "EVIL",
      onHistoryRedacted,
    });
    const sent = await a.send([
      user("go"),
      call,
      user([result([text("EVIL"), { ...byId, title: "EVIL" }, byUrl])]),
    ]);
    expect(sent[2].content[0].content).toEqual([
      text(R),
      { type: "document", title: R, source: redactedSource },
      { type: "document", source: redactedSource },
    ]);
    expect(onHistoryRedacted.mock.calls[0][0]).toMatchObject({
      kind: "tool_result",
      toolName: "fetch_doc",
    });
  });

  it("offers nestedFileUnits for documents held directly in tool output", () => {
    const content = slots<unknown>([byId, result([byId]), text("hi")]);
    const where = { index: 3, toolName: "lookup" };
    const units = [0, 1, 2].flatMap((i) =>
      nestedFileUnits(holderAt(content, i), where)
    );
    expect(units).toHaveLength(1);
    expect(units[0]).toMatchObject({
      ...where,
      source: "tool",
      kind: "tool_result",
      history: true,
      file: { fileId: "file_1" },
    });
    units[0].parts[0].redact?.();
    expect(content.get(0)).toEqual({
      type: "document",
      source: redactedSource,
    });
  });
});

describe("Anthropic turns, system messages, and aborts", () => {
  it("treats a tool exchange as part of the user's turn", async () => {
    const a = anthropic(recorder().redact);
    const exchange = [user("EVIL"), call, user([result("ok")]), user("Note.")];
    await expect(a.send(exchange)).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    const sent = await a.send([...exchange, reply, user("Next")]);
    expect(sent[0].content).toBe(R);
  });

  it("ends the turn at a reply that used only server tools", async () => {
    const searched = {
      role: "assistant",
      content: [
        { type: "server_tool_use", id: "s1", name: "web_search", input: {} },
        text("Found it."),
      ],
    };
    const sent = await anthropic(recorder().redact).send([
      user("EVIL"),
      searched,
      user("Next"),
    ]);
    expect(sent[0].content).toBe(R);
  });

  it("checks system messages with scanSystemPrompt", async () => {
    const r = recorder();
    const messages = [
      user("hi"),
      { role: "system", content: "Be brief." },
      { role: "system", content: [text("Be kind."), text("Be clear.")] },
    ];
    await anthropic(r.options).send(messages);
    expect(r.texts()).toEqual(["hi"]);
    r.seen.length = 0;
    await anthropic({ ...r.options, scanSystemPrompt: true }).send(messages, {
      system: "Top.",
    });
    expect(r.seen.map((s) => [s.text, s.channel])).toEqual([
      ["Top.", "system_prompt"],
      ["hi", "user"],
      ["Be brief.", "system_prompt"],
      ["Be kind. Be clear.", "system_prompt"],
    ]);
  });

  it("throws the SDK's abort error when aborted during detection", async () => {
    const controller = new AbortController();
    const server = hostedServer();
    const fetcher: typeof fetch = (url, init) => {
      controller.abort();
      return server.fetcher(url, init);
    };
    const detect = createHostedDetector({
      apiKey: API_KEY,
      fetch: fetcher,
    }).options();
    const a = anthropic({ detect });
    const error = await rejection(
      a.create([user("hello")], {}, { signal: controller.signal })
    );
    expect(error).toBeInstanceOf(Anthropic.APIUserAbortError);
    expect(a.bodies).toHaveLength(0);
  });
});
