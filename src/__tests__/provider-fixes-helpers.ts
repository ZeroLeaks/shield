import type { DetectContext, DetectOptions, DetectResult } from "../detect";
import type { ShieldHistoryOptions } from "../providers/guard";
import type { ShieldChannelContext } from "../providers/input-scan";

export const R = "[REDACTED]";
export const b64 = (text: string) => Buffer.from(text).toString("base64");
export const unb64 = (data: string) => Buffer.from(data, "base64").toString();
export const dataUrl = (text: string, type = "text/plain") =>
  `data:${type};base64,${b64(text)}`;
export const text = (value: string) => ({ type: "text", text: value });
export const user = (content: unknown) => ({ role: "user", content });
export const reply = { role: "assistant", content: "Sure." };

const verdict = (input: string): DetectResult =>
  input.includes("EVIL")
    ? {
        detected: true,
        risk: "high",
        score: 0.9,
        matches: [{ category: "test", pattern: "test", confidence: 0.9 }],
      }
    : { detected: false, risk: "none", matches: [], score: 0 };

/** A detector that flags text containing "EVIL" and records what it saw. */
export function recorder() {
  const seen: { text: string; channel: string; signal?: AbortSignal }[] = [];
  const detector = (input: string, _r: unknown, c?: DetectContext) => {
    seen.push({ text: input, channel: c?.channel ?? "", signal: c?.signal });
    return Promise.resolve(verdict(input));
  };
  const detect: DetectOptions = {
    classifier: false,
    escalate: { minScore: 0, detector },
  };
  const contexts: ShieldChannelContext[] = [];
  const options: ShieldHistoryOptions = {
    detect,
    harden: false,
    resolveChannel: (context) => {
      contexts.push(context);
      return null;
    },
  };
  const redact: ShieldHistoryOptions = {
    ...options,
    onFlaggedHistory: "redact",
  };
  return {
    seen,
    contexts,
    options,
    redact,
    texts: () => seen.map((s) => s.text),
  };
}

const USAGE = {
  inputTokens: { total: 1, noCache: 1 },
  outputTokens: { total: 1, text: 1 },
};

function mockResult(version: number) {
  if (version === 4) {
    return {
      text: "ok",
      finishReason: "stop",
      usage: { promptTokens: 1, completionTokens: 1 },
      rawCall: { rawPrompt: null, rawSettings: {} },
    };
  }
  return {
    content: [{ type: "text", text: "ok" }],
    finishReason: version === 5 ? "stop" : { unified: "stop", raw: "stop" },
    usage:
      version === 5
        ? { inputTokens: 1, outputTokens: 1, totalTokens: 2 }
        : USAGE,
    warnings: [],
  };
}

/** A real AI SDK with a mock model that records the prompts it receives. */
export function harness(version: number, ai: any, Mock: any) {
  const model = (middleware?: unknown, extra: object = {}) => {
    const prompts: any[] = [];
    const mock = new Mock({
      ...extra,
      doGenerate: (options: any) => {
        prompts.push(options.prompt);
        return Promise.resolve(mockResult(version));
      },
    });
    return {
      prompts,
      model: middleware
        ? ai.wrapLanguageModel({ model: mock, middleware })
        : mock,
    };
  };
  const file = (data: unknown, type = "text/plain") =>
    version === 4
      ? { type: "file", mimeType: type, data }
      : { type: "file", mediaType: type, data };
  const toolTurn = (output: string, toolName = "lookup") => [
    user("go"),
    {
      role: "assistant",
      content: [
        {
          type: "tool-call",
          toolCallId: "c1",
          toolName,
          ...(version === 4 ? { args: {} } : { input: {} }),
        },
      ],
    },
    {
      role: "tool",
      content: [
        {
          type: "tool-result",
          toolCallId: "c1",
          toolName,
          ...(version === 4
            ? { result: output }
            : { output: { type: "text", value: output } }),
        },
      ],
    },
  ];
  return { version, ai, model, file, toolTurn };
}

/** The text a model received in a file part of any version. */
export function received(part: any): string {
  const data = part.data?.type === "data" ? part.data.data : part.data;
  return typeof data === "string" ? unb64(data) : Buffer.from(data).toString();
}
