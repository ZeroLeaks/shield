import { describe, expect, it, vi } from "vitest";
import { InjectionDetectedError } from "../errors";
import {
  shieldLanguageModelMiddleware,
  shieldMiddleware,
} from "../providers/ai-sdk";
import type { ShieldHistoryOptions } from "../providers/guard";
import {
  b64,
  dataUrl,
  R,
  received,
  recorder,
  text,
  user,
} from "./provider-fixes-helpers";
import { SDKS, v4, v5, v6, v7 } from "./provider-fixes-sdks";

const wrap = (options: ShieldHistoryOptions, messages: unknown[]): any =>
  shieldMiddleware(options).wrapParamsAsync({ messages } as any);

async function transform(
  options: ShieldHistoryOptions,
  prompt: unknown[]
): Promise<any[]> {
  const out = await shieldLanguageModelMiddleware(options).transformParams({
    params: { prompt } as any,
  });
  return out.prompt;
}

const ANY_URL = { supportedUrls: { "*/*": [/.*/] } };
const LINK = "https://files.invalid/notes.txt";
const PAYLOAD = "EVIL payload in a file";
const B = b64(PAYLOAD);

const toolTurn = (value: unknown[]) => [
  user("go"),
  {
    role: "assistant",
    content: [
      { type: "tool-call", toolCallId: "c1", toolName: "lookup", input: {} },
    ],
  },
  {
    role: "tool",
    content: [
      {
        type: "tool-result",
        toolCallId: "c1",
        toolName: "lookup",
        output: { type: "content", value },
      },
    ],
  },
];

describe.each(SDKS)("file data on AI SDK $version", (sdk) => {
  it.each([
    ["canonical", `data:text/plain;base64,${B}`],
    ["without the base64 marker", `data:text/plain,${B}`],
    ["with a second comma", `data:text/plain;base64,${B},x`],
    ["with a leading space", ` data:text/plain;base64,${B}`],
    ["with a tab in the scheme", `da\tta:text/plain;base64,${B}`],
    ["with an uppercase scheme", `DATA:text/plain;base64,${B}`],
    [
      "with a line break",
      `data:text/plain;base64,${B.slice(0, 8)}\n${B.slice(8)}`,
    ],
  ])("reads a data URL %s as the SDK does", async (_name, url) => {
    const messages = [user([sdk.file(url)])];
    const m = sdk.model(undefined, sdk.version === 4 ? {} : ANY_URL);
    await sdk.ai.generateText({ model: m.model, messages });
    expect(received(m.prompts[0][0].content[0])).toBe(PAYLOAD);
    await expect(wrap(recorder().options, messages)).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
  });

  it("reads data URLs from UI messages", async () => {
    const url = `data:text/plain,${B}`;
    const messages =
      sdk.version === 4
        ? [
            {
              id: "1",
              role: "user",
              content: "see",
              experimental_attachments: [{ url, contentType: "text/plain" }],
            },
          ]
        : await sdk.ai.convertToModelMessages([
            {
              id: "1",
              role: "user",
              parts: [{ type: "file", mediaType: "text/plain", url }],
            },
          ]);
    await expect(wrap(recorder().options, messages)).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
  });

  it("loads files given by a URL string", async () => {
    const loadFileText = vi.fn(() => "loaded");
    const r = recorder();
    await wrap({ ...r.options, loadFileText }, [user([sdk.file(LINK)])]);
    expect(loadFileText).toHaveBeenCalledWith(
      expect.objectContaining({ url: LINK, mediaType: "text/plain" })
    );
    expect(r.texts()).toEqual(["loaded"]);
  });

  it("redacts a flagged file in a form the SDK accepts", async () => {
    const params = await wrap(recorder().redact, [
      user([text("Read"), sdk.file(dataUrl(PAYLOAD))]),
    ]);
    const m = sdk.model();
    await sdk.ai.generateText({ model: m.model, ...params });
    expect(m.prompts[0][0].content[1]).toMatchObject(text(R));
  });
});

describe("AI SDK file decoding", () => {
  const CLEAN = "a harmless payload";
  const C = b64(CLEAN);
  const file = (data: unknown, mediaType = "text/plain", extra = {}) => ({
    type: "file",
    mediaType,
    data,
    ...extra,
  });
  const scanned = async (...parts: unknown[]) => {
    const r = recorder();
    await wrap(r.options, [user(parts)]);
    return r.texts().join("\n");
  };

  it("reads canonical data URLs once", async () => {
    expect(await scanned(file(dataUrl("plain words")))).toBe("plain words");
    expect(await scanned(file(new URL(dataUrl("plain words"))))).toBe(
      "plain words"
    );
  });

  it("reads percent-encoded data URLs", async () => {
    expect(await scanned(file("data:text/plain,hello%2C%20world"))).toContain(
      "hello, world"
    );
    expect(
      await scanned(file("data:text/plain,100%25%20sure%2C%20%zz"))
    ).toContain("100% sure, %zz");
    const escaped = `%${C.charCodeAt(0).toString(16)}${C.slice(1)}`;
    expect(
      await scanned(file(`data:text/plain;base64,${escaped}#top`))
    ).toContain(CLEAN);
  });

  it("reads base64 that only lenient decoders accept", async () => {
    expect(await scanned(file(`data:text/plain;base64,${C}#top`))).toContain(
      CLEAN
    );
    expect(await scanned(file(`${C.slice(0, 8)}!${C.slice(8)}`))).toContain(
      CLEAN
    );
  });

  it("reads bytes and URL-safe base64", async () => {
    const bytes = new TextEncoder().encode("some bytes");
    expect(await scanned(file(bytes), file(bytes.buffer))).toBe(
      "some bytes\nsome bytes"
    );
    const odd = "~~~???>>>";
    expect(await scanned(file(Buffer.from(odd).toString("base64url")))).toBe(
      odd
    );
  });

  it.each([
    ["text", undefined],
    ["TEXT", undefined],
    ["text/*", undefined],
    ["message/rfc822", undefined],
    ["application/x-bash", undefined],
    ["application/ld+json", undefined],
    ["application", "notes.txt"],
    ["application/octet-stream", "page.mhtml"],
  ])("treats %s (%s) as text", async (mediaType, filename) => {
    const part = file({ type: "data", data: B }, mediaType, { filename });
    const m = v7.model(shieldLanguageModelMiddleware(recorder().options));
    await expect(
      v7.ai.generateText({ model: m.model, messages: [user([part])] })
    ).rejects.toBeInstanceOf(InjectionDetectedError);
  });

  it("honors the media type of the URL and of the part", async () => {
    expect(await scanned(file(dataUrl("from url"), "application/pdf"))).toBe(
      "from url"
    );
    expect(
      await scanned(file(new URL(dataUrl("from part", "application/x-foo"))))
    ).toBe("from part");
    expect(
      await scanned({
        type: "file",
        mediaType: "application/pdf",
        mimeType: "text/plain",
        data: b64("v4 reads mimeType"),
      })
    ).toBe("v4 reads mimeType");
  });

  it("leaves binary files and images alone", async () => {
    const loadFileText = vi.fn(() => "loaded");
    const r = recorder();
    await wrap({ ...r.options, loadFileText }, [
      user([
        file(b64("%PDF-1.7"), "application/pdf"),
        file(dataUrl("%PDF-1.7", "application/pdf"), "application/pdf"),
        { type: "image", image: LINK },
        { type: "image", image: dataUrl("GIF89a", "image/gif") },
        { type: "image", image: b64("GIF89a"), mediaType: "image/gif" },
      ]),
    ]);
    expect(r.seen).toEqual([]);
    expect(loadFileText).not.toHaveBeenCalled();
  });

  it.each([v5, v6, v7])(
    "reads text smuggled in an image part on AI SDK $version",
    async (sdk) => {
      for (const part of [
        { type: "image", image: dataUrl(PAYLOAD) },
        { type: "image", image: B, mediaType: "text/plain" },
      ]) {
        const m = sdk.model();
        await sdk.ai.generateText({ model: m.model, messages: [user([part])] });
        expect(m.prompts[0][0].content[0].mediaType).toBe("text/plain");
        await expect(
          wrap(recorder().options, [user([part])])
        ).rejects.toBeInstanceOf(InjectionDetectedError);
      }
    }
  );

  it("reads parts of unknown type that AI SDK 7 forwards as files", async () => {
    const messages = [
      user([{ type: "other", mediaType: "text/plain", data: B }]),
    ];
    const m = v7.model();
    await v7.ai.generateText({ model: m.model, messages });
    expect(received(m.prompts[0][0].content[0])).toBe(PAYLOAD);
    await expect(wrap(recorder().options, messages)).rejects.toBeInstanceOf(
      InjectionDetectedError
    );
  });

  it("reads the document labels of @ai-sdk/anthropic", async () => {
    const part = file(b64("%PDF-1.7"), "application/pdf", {
      providerOptions: {
        anthropic: { title: "Title", context: "EVIL", containerUpload: false },
      },
    });
    const out = await transform(recorder().redact, [user([part])]);
    expect(out[0].content[0].providerOptions.anthropic).toEqual({
      title: "Title",
      context: R,
      containerUpload: false,
    });
    expect((part as any).providerOptions).toMatchObject({
      anthropic: { context: "EVIL" },
    });
  });
});

describe("AI SDK file references", () => {
  it("loads bare and tagged provider references, one per ID", async () => {
    const loadFileText = vi.fn(() => "loaded");
    const part = (data: unknown) => ({ type: "file", mediaType: "text", data });
    await wrap({ ...recorder().options, loadFileText }, [
      user([
        part({ anthropic: "file_1" }),
        part({
          type: "reference",
          reference: { openai: "file-2", anthropic: "file_3" },
        }),
      ]),
    ]);
    expect(loadFileText.mock.calls.map((c: any) => c[0].fileId)).toEqual([
      "file_1",
      "file-2",
      "file_3",
    ]);
  });

  it.each([
    [
      {
        type: "file",
        mediaType: "text/plain",
        data: { type: "url", url: new URL(LINK) },
      },
      { url: LINK },
    ],
    [
      {
        type: "file",
        mediaType: "text/plain",
        data: { type: "reference", reference: { openai: "f1" } },
      },
      { fileId: "f1" },
    ],
    [{ type: "file-url", url: LINK, mediaType: "text/plain" }, { url: LINK }],
    [{ type: "file-id", fileId: "f1" }, { fileId: "f1" }],
    [
      { type: "file-reference", providerReference: { openai: "f1" } },
      { fileId: "f1" },
    ],
  ])("loads %o inside tool output", async (part, expected) => {
    const r = recorder();
    const loadFileText = vi.fn(() => "loaded");
    const m = v7.model(
      shieldLanguageModelMiddleware({ ...r.options, loadFileText }),
      ANY_URL
    );
    await v7.ai.generateText({ model: m.model, messages: toolTurn([part]) });
    expect(loadFileText).toHaveBeenCalledOnce();
    expect(loadFileText).toHaveBeenCalledWith(
      expect.objectContaining(expected)
    );
    expect(r.contexts.find((c) => c.text === "loaded")).toMatchObject({
      kind: "tool_result",
      toolName: "lookup",
      index: 2,
    });
  });

  it("redacts referenced files beside other tool output", async () => {
    const out = await transform(
      { ...recorder().redact, loadFileText: () => "EVIL" },
      toolTurn([
        text("EVIL"),
        { type: "file-id", fileId: "f1" },
        text("fine"),
        { type: "file-url", url: LINK },
      ])
    );
    expect(out[2].content[0].output.value).toEqual([
      text(R),
      text(R),
      text("fine"),
      text(R),
    ]);
  });

  it("does not load images inside tool output", async () => {
    const loadFileText = vi.fn(() => "loaded");
    await transform({ ...recorder().options, loadFileText }, [
      ...toolTurn([
        { type: "image-url", url: LINK },
        { type: "image-file-id", fileId: "f1" },
      ]),
    ]);
    expect(loadFileText).not.toHaveBeenCalled();
  });

  it("loads AI SDK 4 attachments", async () => {
    const loadFileText = vi.fn(() => "EVIL");
    const params = await wrap({ ...recorder().redact, loadFileText }, [
      {
        id: "1",
        role: "user",
        content: "see",
        experimental_attachments: [
          { url: LINK, contentType: "text/plain", name: "notes.txt" },
        ],
      },
    ]);
    expect(loadFileText).toHaveBeenCalledWith(
      expect.objectContaining({ url: LINK, filename: "notes.txt" })
    );
    const m = v4.model();
    await v4.ai.generateText({ model: m.model, ...params });
    expect(m.prompts[0][0].content).toEqual([text("see"), text(R)]);
  });
});
