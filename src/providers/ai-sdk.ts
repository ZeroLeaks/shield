import { ShieldError } from "../errors";
import { type HardenOptions, harden } from "../harden";
import { isRecord } from "../type-guards";
import {
  type AnyMessage,
  externalUnits,
  isTextPart,
  toolContext,
  turnRole,
} from "./ai-sdk-scan";
import {
  isUIConversation,
  isUIMessage,
  uiMessageUnits,
  uiText,
  uiTurnRole,
} from "./ai-sdk-ui";
import {
  createShield,
  type OutputGuard,
  type ShieldHistoryOptions,
} from "./guard";
import type { InputGuard } from "./input-guard";
import {
  contentView,
  latestTurnStart,
  messageUnit,
  requestSignal,
  type ScanUnit,
  systemUnit,
} from "./input-scan";
import { extractOpenAIContentText, str } from "./shared";
import {
  type ChunkedSanitizer,
  type ChunkResult,
  chunkString,
  createChunkedSanitizer,
} from "./streaming";

export interface ShieldAISdkOptions extends ShieldHistoryOptions {}

interface MessagePart {
  type: string;
  text?: string;
}
interface Message {
  role: string;
  content: string | MessagePart[];
}
/** AI SDK 6 and later also accept system messages, alone or in an array. */
interface SystemMessage {
  role: "system";
  content: string;
}
interface AISdkParams {
  system?: string | SystemMessage | Array<SystemMessage | MessagePart>;
  /** AI SDK 7's name for `system`, with the same accepted shapes. */
  instructions?: string | SystemMessage | Array<SystemMessage | MessagePart>;
  /** AI SDK 5 and later also accept an array of messages here. */
  prompt?: string | Array<MessagePart | Message>;
  messages?: Message[];
  [key: string]: unknown;
}

function isMessage(item: MessagePart | Message): item is Message {
  return "role" in item;
}

function hardenSystemMessage(
  message: SystemMessage,
  options: HardenOptions
): SystemMessage {
  return message.content
    ? { ...message, content: harden(message.content, options) }
    : message;
}

/**
 * Hardens `system` or `instructions` in the shape it came in. Each system
 * message is hardened on its own, as the language model middleware does,
 * and an array of text parts becomes a single hardened text part.
 */
function hardenSystem(
  system: NonNullable<AISdkParams["system"]>,
  options: HardenOptions
): AISdkParams["system"] {
  if (typeof system === "string") {
    return harden(system, options);
  }
  if (!Array.isArray(system)) {
    return hardenSystemMessage(system, options);
  }
  const parts = system.filter((item): item is MessagePart => !isMessage(item));
  if (parts.length < system.length) {
    return system.map((item) =>
      isMessage(item) ? hardenSystemMessage(item, options) : item
    );
  }
  const text = extractOpenAIContentText(parts);
  return text ? [{ type: "text", text: harden(text, options) }] : system;
}

interface Conversation {
  units: ScanUnit[];
  rewritten: (index: number) => AnyMessage;
}

/**
 * The units of a conversation: user text first, then files and tool
 * results. `separate` checks each text part on its own, as the language
 * model middleware does. Otherwise AI SDK 4 UI messages are read too.
 */
function conversationUnits(
  messages: readonly AnyMessage[],
  tools: boolean,
  separate: boolean,
  params: unknown
): Conversation {
  const ui = !separate && isUIConversation(messages);
  const turn = latestTurnStart(messages.map(ui ? uiTurnRole : turnRole));
  const context = tools ? toolContext(messages, params) : undefined;
  const copies = new Map<number, AnyMessage>();
  const users: ScanUnit[] = [];
  const external: ScanUnit[] = [];
  for (const [index, message] of messages.entries()) {
    if (ui && isUIMessage(message)) {
      const found = uiMessageUnits(
        {
          get: () => copies.get(index) ?? message,
          set: (next) => {
            copies.set(index, next);
          },
        },
        index,
        turn,
        context && { tools: context, params }
      );
      users.push(...found.users);
      external.push(...found.external);
      continue;
    }
    const view = contentView<unknown>(
      message.content,
      (content) => copies.set(index, { ...message, content }),
      isTextPart,
      message
    );
    if (message.role === "user") {
      const unit = messageUnit("user", view, index, turn, { separator: " " });
      users.push(
        ...(separate
          ? unit.parts.map((part) => ({ ...unit, parts: [part] }))
          : [unit])
      );
    }
    if (context && view.content) {
      external.push(
        ...externalUnits(message, view.content, context, {
          index,
          commit: view.commit,
        })
      );
    }
  }
  return {
    units: [...users, ...external],
    rewritten: (index) => copies.get(index) ?? messages[index],
  };
}

function systemText(system: AISdkParams["system"]): string {
  if (typeof system === "string") {
    return system;
  }
  if (Array.isArray(system)) {
    return system
      .map((item) =>
        isMessage(item) ? str(item.content) : isTextPart(item) && item.text
      )
      .filter(Boolean)
      .join("\n");
  }
  return (system && str(system.content)) ?? "";
}

/** The units of `params`, and `params` with any redactions applied. */
function paramUnits(
  params: AISdkParams,
  input: InputGuard
): { units: ScanUnit[]; apply: <P extends AISdkParams>(params: P) => P } {
  const { prompt } = params;
  const listed = params.messages ?? [];
  const promptItems = Array.isArray(prompt) ? prompt : [];
  const inPrompt = promptItems.filter(isMessage);
  const messages = [...listed, ...inPrompt];
  const promptText =
    typeof prompt === "string"
      ? prompt
      : extractOpenAIContentText(
          promptItems.filter((p): p is MessagePart => !isMessage(p))
        );
  const { units, rewritten } = conversationUnits(
    messages,
    input.tool,
    false,
    params
  );
  const instructions = input.system
    ? systemUnit(
        [
          systemText(params.system),
          systemText(params.instructions),
          ...messages.filter((m) => m.role === "system").map((m) => uiText(m)),
        ]
          .filter(Boolean)
          .join("\n")
      )
    : [];

  const apply = <P extends AISdkParams>(next: P): P => {
    if (messages.every((m, i) => rewritten(i) === m)) {
      return next;
    }
    let at = listed.length;
    return {
      ...next,
      ...(params.messages
        ? { messages: listed.map((_, i) => rewritten(i)) }
        : {}),
      ...(inPrompt.length > 0
        ? {
            prompt: promptItems.map((item) =>
              isMessage(item) ? rewritten(at++) : item
            ),
          }
        : {}),
    };
  };
  return {
    units: [
      ...instructions,
      {
        source: "user",
        kind: "message",
        parts: promptText ? [{ text: promptText, part: prompt }] : [],
      },
      ...units,
    ],
    apply,
  };
}

function hasAsyncDetection(
  options: ShieldAISdkOptions,
  input: InputGuard
): boolean {
  return (
    input.redact ||
    input.loadsFiles ||
    [options.detect, options.scanToolResults].some(
      (value) =>
        typeof value === "object" &&
        Boolean(value.secondaryDetector || value.escalate)
    )
  );
}

function withHardenedSystem<P extends AISdkParams>(
  params: P,
  options: HardenOptions | false
): P {
  if (options === false || !(params.system || params.instructions)) {
    return { ...params };
  }
  return {
    ...params,
    ...(params.system ? { system: hardenSystem(params.system, options) } : {}),
    ...(params.instructions
      ? { instructions: hardenSystem(params.instructions, options) }
      : {}),
  };
}

export function shieldMiddleware(options: ShieldAISdkOptions = {}) {
  const shield = createShield(options);
  return {
    wrapParams<P extends AISdkParams>(params: P): P {
      if (hasAsyncDetection(options, shield.input)) {
        throw new ShieldError(
          "Use wrapParamsAsync for hosted or asynchronous detection, history redaction, and loadFileText.",
          "ASYNC_DETECTION_REQUIRES_AWAIT"
        );
      }
      shield.input.scanSync(paramUnits(params, shield.input).units);

      return withHardenedSystem(params, shield.harden);
    },

    async wrapParamsAsync<P extends AISdkParams>(params: P): Promise<P> {
      const { units, apply } = paramUnits(params, shield.input);
      await shield.input.begin(requestSignal(params), true).scan(units);
      return apply(withHardenedSystem(params, shield.harden));
    },

    /** Redacts prompt leaks and output findings from `text`. */
    sanitizeOutput(text: string, systemPrompt?: string): string {
      return shield.output.text(text, systemPrompt ?? options.systemPrompt);
    },
  };
}

interface PromptMessage {
  role: string;
  content: unknown;
}

/** The part of the call options every AI SDK middleware version receives. */
interface LanguageModelCallOptions {
  prompt: PromptMessage[];
}

interface ContentPart {
  type: string;
  text?: string;
  /** Tool call arguments on AI SDK 5 and later. */
  input?: unknown;
}

interface LanguageModelGenerateResult {
  /** AI SDK 5 and later. */
  content?: ContentPart[];
  /** AI SDK 4. */
  text?: string;
  /** AI SDK 4. */
  toolCalls?: Array<{ args?: unknown }>;
  /** AI SDK 5 and later. Its `body` is the provider's raw response. */
  response?: object;
  /** AI SDK 4. Its `body` is the provider's raw response. */
  rawResponse?: object;
}

/**
 * AI SDK 5 and later send `text-delta` parts with an `id` and `delta`, and
 * tool call arguments as `tool-input-delta` parts before the `tool-call`.
 * AI SDK 4 sends `text-delta` parts with `textDelta` and no id, and
 * `tool-call-delta` parts with `argsTextDelta`.
 */
interface LanguageModelStreamPart {
  type: string;
  id?: string;
  delta?: string;
  textDelta?: string;
  argsTextDelta?: string;
  toolCallId?: string;
  toolCallType?: string;
  toolName?: string;
  /** Tool call arguments on AI SDK 5 and later. */
  input?: unknown;
  /** Tool call arguments on AI SDK 4. */
  args?: unknown;
  providerMetadata?: unknown;
  error?: unknown;
}

interface LanguageModelStreamResult {
  stream: ReadableStream<LanguageModelStreamPart>;
}

/** Assignable to `LanguageModelMiddleware` from AI SDK 4, 5, 6, and 7. */
export interface ShieldLanguageModelMiddleware {
  readonly specificationVersion: "v3";
  transformParams: <P extends LanguageModelCallOptions>(options: {
    params: P;
  }) => Promise<P>;
  wrapGenerate: <R extends LanguageModelGenerateResult>(options: {
    doGenerate: () => PromiseLike<R>;
    params: LanguageModelCallOptions;
  }) => Promise<R>;
  wrapStream: <R extends LanguageModelStreamResult>(options: {
    doStream: () => PromiseLike<R>;
    params: LanguageModelCallOptions;
  }) => Promise<R>;
}

/** Extract system prompt from AI SDK internal prompt format. */
function extractSystemFromPrompt(prompt: PromptMessage[]): string {
  return prompt
    .filter(
      (m): m is { role: string; content: string } =>
        m.role === "system" && typeof m.content === "string"
    )
    .map((m) => m.content)
    .join("\n");
}

/**
 * Guards the text and tool call arguments of a `doGenerate` result. If any of
 * it was redacted, the provider's raw response body is dropped too, since it
 * still holds the original.
 */
function guardGenerateResult<R extends LanguageModelGenerateResult>(
  result: R,
  systemPrompt: string,
  output: OutputGuard
): R {
  let redacted = false;
  const guardText = (text: string): string => {
    const safe = output.text(text, systemPrompt);
    redacted ||= safe !== text;
    return safe;
  };
  const guardArgs = (args: unknown): unknown => {
    if (typeof args === "string") {
      return guardText(args);
    }
    if (!isRecord(args)) {
      return args;
    }
    const safe = output.value(args, systemPrompt);
    redacted ||= safe !== args;
    return safe;
  };

  let guarded = result;
  if (result.content) {
    guarded = {
      ...result,
      content: result.content.map((part) => {
        if (part.type === "text" && typeof part.text === "string") {
          return { ...part, text: guardText(part.text) };
        }
        if (part.type === "tool-call" && "input" in part) {
          const input = guardArgs(part.input);
          return input === part.input ? part : { ...part, input };
        }
        return part;
      }),
    };
  } else if (typeof result.text === "string") {
    guarded = { ...result, text: guardText(result.text) };
  }
  if (Array.isArray(result.toolCalls)) {
    guarded = {
      ...guarded,
      toolCalls: result.toolCalls.map((call) => {
        const args = guardArgs(call.args);
        return args === call.args ? call : { ...call, args };
      }),
    };
  }
  if (!redacted) {
    return guarded;
  }
  const { response, rawResponse } = guarded;
  return {
    ...guarded,
    ...(response && { response: { ...response, body: undefined } }),
    ...(rawResponse && { rawResponse: { ...rawResponse, body: undefined } }),
  };
}

type DeltaField = "delta" | "textDelta" | "argsTextDelta";

/** Which block a streamed delta belongs to, and how to emit more of it. */
interface DeltaBlock {
  key: string;
  field: DeltaField;
  /** The part to put text in when the block is flushed. */
  template: LanguageModelStreamPart;
}

const textKey = (id: string | undefined): string => `text:${id ?? ""}`;
const toolKey = (id: string | undefined): string => `tool:${id ?? ""}`;

function deltaBlock(part: LanguageModelStreamPart): DeltaBlock | undefined {
  switch (part.type) {
    case "text-delta":
      return part.id === undefined
        ? {
            key: textKey(undefined),
            field: "textDelta",
            template: { type: "text-delta" },
          }
        : {
            key: textKey(part.id),
            field: "delta",
            template: { type: "text-delta", id: part.id },
          };
    case "tool-input-delta":
      return {
        key: toolKey(part.id),
        field: "delta",
        template: { type: "tool-input-delta", id: part.id },
      };
    case "tool-call-delta":
      return {
        key: toolKey(part.toolCallId),
        field: "argsTextDelta",
        template: {
          type: "tool-call-delta",
          toolCallType: part.toolCallType,
          toolCallId: part.toolCallId,
          toolName: part.toolName,
        },
      };
    default:
      return;
  }
}

/** The block whose deltas end at `part`, other than at `finish`. */
function endedBlock(part: LanguageModelStreamPart): string | undefined {
  switch (part.type) {
    case "text-end":
      return textKey(part.id);
    case "tool-input-end":
      return toolKey(part.id);
    // AI SDK 4 sends no end part for tool call deltas.
    case "tool-call":
      return toolKey(part.toolCallId);
    default:
      return;
  }
}

/** Where a `tool-call` part holds its arguments as a string. */
function argumentField(
  part: LanguageModelStreamPart
): "input" | "args" | undefined {
  if (typeof part.input === "string") {
    return "input";
  }
  if (typeof part.args === "string") {
    return "args";
  }
}

/**
 * Guards the text and tool call arguments of a model stream and passes every
 * other part through, except `raw` parts, which carry the provider's chunks
 * before sanitization. Each text block and each tool call's argument deltas
 * are held until they end (or, with a finite `chunkSize`, until a chunk
 * fills), then re-emitted in 64-character deltas ahead of their end part:
 * `text-end`, `tool-input-end`, the `tool-call` on AI SDK 4, or `finish`.
 *
 * With `throwOnLeak` or `blockOnOutputFindings`, a leak or blocked finding
 * ends the stream with an `error` part in place of the text. Every AI SDK
 * version reports an `error` part through `onError` and `fullStream` and
 * still settles its result promises, which erroring the stream itself does
 * not do on AI SDK 4 and 5.
 */
function guardStreamParts(
  systemPrompt: string,
  chunkSize: number,
  output: OutputGuard,
  options: ShieldAISdkOptions
): TransformStream<LanguageModelStreamPart, LanguageModelStreamPart> {
  type Controller = TransformStreamDefaultController<LanguageModelStreamPart>;
  const blocks = new Map<
    string,
    { sanitizer: ChunkedSanitizer; block: DeltaBlock }
  >();
  const overlap = output.overlap(chunkSize);

  /** Always returns false, since the stream has ended. */
  const stop = (controller: Controller, error: ShieldError): false => {
    controller.enqueue({ type: "error", error });
    controller.terminate();
    return false;
  };

  /** Returns false if a leak or blocked finding ended the stream. */
  const enqueueText = (
    controller: Controller,
    part: LanguageModelStreamPart,
    field: DeltaField,
    results: ChunkResult[]
  ): boolean => {
    for (const result of results) {
      const verdict = output.report(result);
      if (verdict.leak && options.throwOnLeak) {
        return stop(controller, verdict.leak);
      }
      if (verdict.block) {
        return stop(controller, verdict.block);
      }
      for (const text of chunkString(result.sanitized)) {
        controller.enqueue({ ...part, [field]: text });
      }
    }
    return true;
  };

  const flushBlock = (controller: Controller, key: string): boolean => {
    const entry = blocks.get(key);
    if (!entry) {
      return true;
    }
    blocks.delete(key);
    const last = entry.sanitizer.flush();
    const { template, field } = entry.block;
    return !last || enqueueText(controller, template, field, [last]);
  };

  const flushBlocks = (controller: Controller): boolean => {
    for (const key of [...blocks.keys()]) {
      if (!flushBlock(controller, key)) {
        return false;
      }
    }
    return true;
  };

  const pushDelta = (
    controller: Controller,
    part: LanguageModelStreamPart,
    block: DeltaBlock
  ): void => {
    let entry = blocks.get(block.key);
    if (!entry) {
      entry = {
        sanitizer: createChunkedSanitizer(
          systemPrompt,
          output.scanWindow,
          chunkSize,
          overlap
        ),
        block,
      };
      blocks.set(block.key, entry);
    }
    const results = entry.sanitizer.push(String(part[block.field] ?? ""));
    if (!enqueueText(controller, part, block.field, results)) {
      return;
    }
    // Keep provider metadata that arrives on a delta whose text is still
    // held back.
    if (part.providerMetadata && !results.some((r) => r.sanitized)) {
      controller.enqueue({ ...part, [block.field]: "" });
    }
  };

  /** The tool call with its arguments guarded, or undefined if that ended the stream. */
  const guardToolCall = (
    controller: Controller,
    part: LanguageModelStreamPart
  ): LanguageModelStreamPart | undefined => {
    const field = argumentField(part);
    if (!field) {
      return part;
    }
    const text = part[field] as string;
    try {
      const safe = output.text(text, systemPrompt);
      return safe === text ? part : { ...part, [field]: safe };
    } catch (error) {
      if (error instanceof ShieldError) {
        stop(controller, error);
        return;
      }
      throw error;
    }
  };

  /** Flushes the blocks `part` ends. Returns false if that ended the stream. */
  const flushEnded = (
    controller: Controller,
    part: LanguageModelStreamPart
  ): boolean => {
    if (part.type === "finish") {
      return flushBlocks(controller);
    }
    const key = endedBlock(part);
    return key === undefined || flushBlock(controller, key);
  };

  return new TransformStream({
    transform(part, controller) {
      if (part.type === "raw") {
        return;
      }
      const block = deltaBlock(part);
      if (block) {
        pushDelta(controller, part, block);
        return;
      }
      if (!flushEnded(controller, part)) {
        return;
      }
      const next =
        part.type === "tool-call" ? guardToolCall(controller, part) : part;
      if (next) {
        controller.enqueue(next);
      }
    },
    flush(controller) {
      flushBlocks(controller);
    },
  });
}

/**
 * AI SDK language model middleware. Pass it to `wrapLanguageModel` for
 * automatic hardening, injection detection on user input and tool results,
 * and output guarding in `generateText` and `streamText`, with no manual
 * `sanitizeOutput` call. Works with AI SDK 4, 5, 6, and 7.
 *
 * @example
 * ```ts
 * import { wrapLanguageModel, generateText } from "ai";
 * import { openai } from "@ai-sdk/openai";
 * import { shieldLanguageModelMiddleware } from "@zeroleaks/shield/ai-sdk";
 *
 * const model = wrapLanguageModel({
 *   model: openai("gpt-5.5"),
 *   middleware: shieldLanguageModelMiddleware(),
 * });
 *
 * const result = await generateText({ model, system: "You are helpful.", prompt: "Hi" });
 * // result.text is sanitized against the system prompt
 * ```
 */
export function shieldLanguageModelMiddleware(
  options: ShieldAISdkOptions = {}
): ShieldLanguageModelMiddleware {
  const shield = createShield(options);
  const { output } = shield;
  // The AI SDK hands the params object transformParams returns to
  // wrapGenerate and wrapStream, so key the pre-hardening prompt on it.
  // Params from anywhere else fall back to `options.systemPrompt` or the
  // system messages they carry.
  const systemPrompts = new WeakMap<LanguageModelCallOptions, string>();
  const systemPromptFor = (params: LanguageModelCallOptions): string =>
    systemPrompts.get(params) ??
    options.systemPrompt ??
    extractSystemFromPrompt(params.prompt);

  return {
    specificationVersion: "v3",

    transformParams: async ({ params }) => {
      const { input } = shield;
      const { units, rewritten } = conversationUnits(
        params.prompt,
        input.tool,
        true,
        params
      );
      await input
        .begin(requestSignal(params), true)
        .scan([
          ...(input.system
            ? systemUnit(extractSystemFromPrompt(params.prompt))
            : []),
          ...units,
        ]);
      const checked = params.prompt.some((msg, i) => rewritten(i) !== msg)
        ? params.prompt.map((_, i) => rewritten(i) as PromptMessage)
        : params.prompt;

      const hardenOptions = shield.harden;
      const prompt =
        hardenOptions === false
          ? checked
          : checked.map((msg) =>
              msg.role === "system" && typeof msg.content === "string"
                ? { ...msg, content: harden(msg.content, hardenOptions) }
                : msg
            );
      const transformed = { ...params, prompt };
      systemPrompts.set(
        transformed,
        options.systemPrompt ?? extractSystemFromPrompt(params.prompt)
      );
      return transformed;
    },

    wrapGenerate: async ({ doGenerate, params }) => {
      const result = await doGenerate();
      const systemText = systemPromptFor(params);
      if (!output.active(systemText)) {
        return result;
      }
      return guardGenerateResult(result, systemText, output);
    },

    wrapStream: async ({ doStream, params }) => {
      const result = await doStream();
      const systemText = systemPromptFor(params);
      const mode = options.streamingSanitize ?? "buffer";
      if (mode === "passthrough" || !output.active(systemText)) {
        return result;
      }

      const chunkSize =
        mode === "chunked"
          ? (options.streamingChunkSize ?? 8192)
          : Number.POSITIVE_INFINITY;
      return {
        ...result,
        stream: result.stream.pipeThrough(
          guardStreamParts(systemText, chunkSize, output, options)
        ),
      };
    },
  };
}
