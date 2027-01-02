import {
  createFunctionResponsePartFromUri,
  createPartFromBase64,
  createPartFromFunctionResponse,
  createPartFromUri,
  GoogleGenAI,
} from "@google/genai";
import { describe, expect, it, vi } from "vitest";
import { InjectionDetectedError } from "../errors";
import { shieldGoogleGenAI } from "../providers/google";
import type { ShieldHistoryOptions } from "../providers/guard";
import { b64, R, recorder, unb64 } from "./provider-fixes-helpers";

const answer = (parts: unknown[]) => ({
  candidates: [{ content: { role: "model", parts }, finishReason: "STOP" }],
});

function google(options: ShieldHistoryOptions, replies: unknown[][] = []) {
  const bodies: any[] = [];
  const fetch = (url: unknown, init?: { body?: unknown }) => {
    bodies.push(JSON.parse(String(init?.body)));
    const body = answer(replies.shift() ?? [{ text: "ok" }]);
    return Promise.resolve(
      String(url).includes("streamGenerateContent")
        ? new Response(`data: ${JSON.stringify(body)}\n\n`, {
            headers: { "content-type": "text/event-stream" },
          })
        : Response.json(body)
    );
  };
  const ai = shieldGoogleGenAI(
    new GoogleGenAI({ apiKey: "test", httpOptions: { fetch } }),
    options
  );
  const send = async (contents: unknown, config?: unknown) => {
    await ai.models.generateContent({
      model: "gemini-test",
      contents,
      config,
    } as any);
    const [last] = bodies.slice(-1);
    return last.contents;
  };
  return { ai, bodies, send };
}

const URI = "https://generativelanguage.googleapis.com/v1beta/files/abc";
const doc = () => createPartFromBase64(b64("EVIL"), "text/plain");
const turn = (role: string, ...parts: unknown[]) => ({ role, parts });
const callPart = { functionCall: { name: "lookup", args: {} } };

describe("Google redaction of bare parts", () => {
  it.each([
    ["a part", doc, [{ text: R }]],
    [
      "a list of parts",
      () => ["Summarize this", doc()],
      [{ text: "Summarize this" }, { text: R }],
    ],
    [
      "a referenced file",
      () => ["Summarize this", createPartFromUri(URI, "text/plain")],
      [{ text: "Summarize this" }, { text: R }],
    ],
  ])("reaches the API for %s", async (_name, make, expected) => {
    const contents = make();
    const before = JSON.stringify(contents);
    const g = google({ ...recorder().redact, loadFileText: () => "EVIL" });
    const sent = await g.send(contents);
    expect(sent[0].parts).toEqual(expected);
    expect(JSON.stringify(contents)).toBe(before);
  });
});

describe("Google files in function responses", () => {
  const response = (...parts: any[]) =>
    turn(
      "user",
      createPartFromFunctionResponse("1", "lookup", { output: "EVIL" }, parts)
    );

  it("loads referenced files as tool results", async () => {
    const r = recorder();
    const loadFileText = vi.fn(() => "loaded body");
    await google({ ...r.options, loadFileText }).send([
      turn("user", { text: "go" }),
      turn("model", callPart),
      turn(
        "user",
        createPartFromFunctionResponse("1", "lookup", { output: "done" }, [
          createFunctionResponsePartFromUri(URI, "text/plain"),
        ])
      ),
    ]);
    expect(loadFileText).toHaveBeenCalledWith(
      expect.objectContaining({ url: URI, mediaType: "text/plain" })
    );
    expect(r.contexts.find((c) => c.text === "loaded body")).toMatchObject({
      kind: "tool_result",
      toolName: "lookup",
      index: 2,
    });
  });

  it("redacts the response and its referenced file together", async () => {
    const g = google({ ...recorder().redact, loadFileText: () => "EVIL" });
    const sent = await g.send([
      response({
        fileData: { fileUri: URI, mimeType: "text/plain", displayName: "a" },
      }),
    ]);
    const { functionResponse } = sent[0].parts[0];
    expect(functionResponse.response).toEqual({ output: R });
    expect(unb64(functionResponse.parts[0].inlineData.data)).toBe(R);
  });

  it("reads URL-safe base64 and snake_case fields", async () => {
    const payload = "EVIL ~~~???>>>";
    const safe = Buffer.from(payload).toString("base64url");
    expect(safe).not.toBe(b64(payload));
    const r = recorder();
    const loadFileText = vi.fn(() => "loaded");
    await google({ ...r.redact, loadFileText }).send([
      turn(
        "user",
        { inlineData: { mimeType: "text/plain", data: safe } },
        { inlineData: { mime_type: "text/plain", data: b64("snake") } },
        { fileData: { file_uri: URI, mime_type: "text/plain" } },
        {
          functionResponse: {
            name: "lookup",
            response: {},
            parts: [
              { inline_data: { mime_type: "text/plain", data: b64("inner") } },
            ],
          },
        }
      ),
    ]);
    expect(r.texts()).toEqual([payload, "snake", "loaded", "inner"]);
    expect(loadFileText).toHaveBeenCalledWith(
      expect.objectContaining({ url: URI })
    );
  });
});

describe("Google turns and automatic function calling", () => {
  it("treats a function call as part of the user's turn", async () => {
    const g = google(recorder().redact);
    const exchange = [
      turn("user", { text: "EVIL" }),
      turn("model", callPart),
      turn("user", {
        functionResponse: { name: "lookup", response: { output: "ok" } },
      }),
      turn("user", { text: "Note." }),
    ];
    await expect(g.send(exchange)).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
    const sent = await g.send([
      ...exchange,
      turn("model", { text: "Done." }),
      turn("user", { text: "Next" }),
    ]);
    expect(sent[0].parts).toEqual([{ text: R }]);
  });

  const tool = {
    tool: async () => ({ functionDeclarations: [{ name: "lookup" }] }),
    callTool: async () => [
      { functionResponse: { name: "lookup", response: { output: "found" } } },
    ],
  };

  it("passes each request's signal to the checks of tool results", async () => {
    const r = recorder();
    const g = google(r.options, [[callPart], [{ text: "ok" }], [callPart]]);
    const first = new AbortController();
    await g.send("hello", { tools: [tool], abortSignal: first.signal });
    await g.send("again", { tools: [tool] });
    const checks = r.seen.filter((s) => s.text === "found");
    expect(checks).toHaveLength(2);
    expect(checks[0].signal).toBeInstanceOf(AbortSignal);
    expect(checks[1].signal).toBeUndefined();
  });

  it("passes the signal in streams too", async () => {
    const r = recorder();
    const g = google(r.options, [[callPart]]);
    const stream = await g.ai.models.generateContentStream({
      model: "gemini-test",
      contents: "hello",
      config: { tools: [tool], abortSignal: new AbortController().signal },
    } as any);
    for await (const _chunk of stream) {
      // Drain the stream so the tool runs.
    }
    expect(r.seen.find((s) => s.text === "found")?.signal).toBeInstanceOf(
      AbortSignal
    );
  });
});
