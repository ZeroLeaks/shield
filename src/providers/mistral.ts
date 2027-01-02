/**
 * Wraps a Mistral client (`@mistralai/mistralai`): `chat.complete` and
 * `chat.stream`.
 */

import { type HardenOptions, harden } from "../harden";
import { isRecord } from "../type-guards";
import { derivedPart, fieldOf, type Holder, holderAt } from "./content-blocks";
import {
  callProvider,
  createShield,
  endWhenSettled,
  jsonText,
  type OutputGuard,
  type ShieldHistoryOptions,
  whenSettled,
} from "./guard";
import type { InputScope } from "./input-guard";
import {
  assistantTurn,
  attachments,
  callNames,
  contentView,
  fileUnit,
  latestTurnStart,
  messageUnit,
  REDACTED,
  requestSignal,
  type ScanPart,
  type ScanUnit,
  systemUnit,
  type TurnRole,
  userTurn,
} from "./input-scan";
import {
  dataUrlText,
  fileText,
  hardenTextItems,
  joined,
  list,
  str,
  withOverrides,
} from "./shared";
import {
  chunkedReplay,
  createSlotSanitizer,
  isAsyncIterable,
  rewriteSlots,
  streamLike,
  type TextSlot,
} from "./streaming";

export interface ShieldMistralOptions extends ShieldHistoryOptions {}

interface ContentChunk {
  type?: string;
  text?: unknown;
  [key: string]: unknown;
}

interface ToolCall {
  index?: number;
  function?: { arguments?: unknown; [key: string]: unknown };
  [key: string]: unknown;
}

interface Message {
  role?: string;
  content?: string | ContentChunk[] | null;
  toolCalls?: ToolCall[] | null;
  [key: string]: unknown;
}

interface Choice {
  index?: number;
  message?: Message;
  messages?: Message[];
  delta?: Message;
  [key: string]: unknown;
}

interface Completion {
  choices?: Choice[];
  [key: string]: unknown;
}

/** What `chat.stream` yields: server-sent events that carry a completion chunk. */
interface CompletionEvent {
  data?: Completion;
  [key: string]: unknown;
}

interface Request {
  messages?: Message[];
  [key: string]: unknown;
}

/** Text chunks may leave out their type. Thinking chunks are left out. */
function isTextChunk(chunk: unknown): chunk is ContentChunk & { text: string } {
  return (
    isRecord(chunk) &&
    typeof chunk.text === "string" &&
    (chunk.type === undefined || chunk.type === "text")
  );
}

function chunkText(chunk: unknown): string {
  return isTextChunk(chunk) ? chunk.text : "";
}

function contentText(content: Message["content"]): string {
  if (typeof content === "string") {
    return content;
  }
  return Array.isArray(content)
    ? content.map(chunkText).filter(Boolean).join("\n")
    : "";
}

function hardenContent(
  content: Message["content"],
  options: HardenOptions
): Message["content"] {
  if (typeof content === "string") {
    return content ? harden(content, options) : content;
  }
  if (!Array.isArray(content)) {
    return content;
  }
  return hardenTextItems(
    content,
    chunkText,
    (chunk, text) => ({ ...chunk, text }),
    options
  );
}

function hardenSystemMessages(
  messages: Message[],
  options: HardenOptions
): void {
  for (const message of messages) {
    if (message?.role === "system") {
      message.content = hardenContent(message.content, options);
    }
  }
}

function inner(holder: Holder, field: string): Holder {
  return {
    get: () => holder.get()[field] as Record<string, unknown>,
    set: (next) => holder.set({ ...holder.get(), [field]: next }),
  };
}

/** Text inside a `resource` chunk, in the chat shape or the MCP shape. */
function resourceParts(holder: Holder): ScanPart[] {
  const chunk = holder.get();
  if (isTextChunk(chunk.content)) {
    return fieldOf(inner(holder, "content"), "text", "resource");
  }
  const { resource } = chunk;
  if (!isRecord(resource)) {
    return [];
  }
  if (typeof resource.text === "string") {
    return fieldOf(inner(holder, "resource"), "text", "resource");
  }
  const { blob, ...rest } = resource;
  return derivedPart(
    holder,
    fileText(blob, resource.mimeType ?? resource.mime_type),
    (current) => ({ ...current, resource: { ...rest, text: REDACTED } })
  );
}

/** What a `resource_link` chunk says about its resource. */
function linkParts(holder: Holder): ScanPart[] {
  const { title, description, metadata } = holder.get();
  return derivedPart(
    holder,
    joined([str(title) ?? "", str(description) ?? "", jsonText(metadata)]),
    () => ({ type: "text", text: REDACTED })
  );
}

function chunkUnits(
  holder: Holder,
  where: Pick<ScanUnit, "index" | "toolName" | "commit"> & {
    kind: "document" | "tool_result";
  }
): ScanUnit[] {
  const chunk = holder.get();
  if (chunk.type === "resource" || chunk.type === "resource_link") {
    return [
      {
        ...where,
        source: "tool",
        history: true,
        parts: attachments(
          chunk.type === "resource" ? resourceParts(holder) : linkParts(holder)
        ),
      },
    ];
  }
  const url = str(chunk.documentUrl ?? chunk.document_url);
  const fileId = str(chunk.fileId ?? chunk.file_id);
  if (!(url || fileId)) {
    return [];
  }
  const filename = str(chunk.documentName ?? chunk.document_name);
  return fileUnit(
    dataUrlText(url, filename),
    { url, fileId, filename, part: chunk },
    () => holder.set({ type: "text", text: REDACTED }),
    { ...where, history: true, partType: str(chunk.type) }
  );
}

function rememberCalls(
  message: Message,
  names: ReturnType<typeof callNames>
): void {
  for (const call of list(message.toolCalls ?? message.tool_calls)) {
    if (isRecord(call) && isRecord(call.function)) {
      names.add(call.id, call.function.name);
    }
  }
}

function turnRole(message: Message): TurnRole {
  if (message?.role === "assistant") {
    return assistantTurn(
      list(message.toolCalls ?? message.tool_calls).length > 0
    );
  }
  return message?.role === "user"
    ? userTurn(contentText(message.content))
    : "other";
}

function messageUnits(messages: Message[]): ScanUnit[] {
  const turn = latestTurnStart(messages.map(turnRole));
  const names = callNames();
  return messages.flatMap((message, index) => {
    const role = message?.role;
    if (role === "assistant") {
      rememberCalls(message, names);
    }
    if (role !== "user" && role !== "tool") {
      return [];
    }
    const toolName =
      role === "tool"
        ? (str(message.name) ??
          names.get(message.toolCallId ?? message.tool_call_id))
        : undefined;
    const view = contentView<Message["content"]>(
      message.content,
      (next) => {
        message.content = next;
      },
      isTextChunk,
      message
    );
    const { content, commit } = view;
    const extra = content
      ? content.value().flatMap((chunk, i) =>
          isRecord(chunk) && !isTextChunk(chunk)
            ? chunkUnits(holderAt(content, i), {
                index,
                toolName,
                commit,
                kind: role === "tool" ? "tool_result" : "document",
              })
            : []
        )
      : [];
    return [messageUnit(role, view, index, turn, { toolName }), ...extra];
  });
}

function signalOf(requestOptions: unknown): AbortSignal | undefined {
  return requestSignal(
    requestOptions,
    isRecord(requestOptions) ? requestOptions.fetchOptions : undefined
  );
}

/** The text of a message's content, as slots under `key`. */
function contentSlots(message: Message, key: string): TextSlot[] {
  const { content } = message;
  if (typeof content === "string") {
    return [
      {
        key,
        text: content,
        set: (text) => {
          message.content = text;
        },
      },
    ];
  }
  if (!Array.isArray(content)) {
    return [];
  }
  return content.filter(isTextChunk).map((chunk) => ({
    key,
    text: chunk.text,
    set: (text: string) => {
      chunk.text = text;
    },
  }));
}

const choiceKey = (choice: Choice, position: number): string =>
  String(choice?.index ?? position);

/** Guards arguments given as an object, in place. Returns the string ones as slots. */
function toolCallSlots(
  message: Message,
  key: string,
  systemPrompt: string | undefined,
  output: OutputGuard
): TextSlot[] {
  const slots: TextSlot[] = [];
  for (const [position, call] of (message.toolCalls ?? []).entries()) {
    const fn = call?.function;
    if (!isRecord(fn)) {
      continue;
    }
    if (typeof fn.arguments === "string") {
      slots.push({
        key: `${key}:tool:${call.index ?? position}`,
        text: fn.arguments,
        set: (text) => {
          fn.arguments = text;
        },
      });
    } else if (isRecord(fn.arguments)) {
      fn.arguments = output.value(fn.arguments, systemPrompt);
    }
  }
  return slots;
}

/** Guards the text and tool call arguments of every message of a completion, in place. */
function guardCompletion(
  response: unknown,
  systemPrompt: string | undefined,
  output: OutputGuard
): void {
  const choices = (response as Completion | undefined)?.choices;
  if (!Array.isArray(choices)) {
    return;
  }
  const guard = (text: string): string => output.text(text, systemPrompt);
  for (const [position, choice] of choices.entries()) {
    const messages = [choice?.message, ...(choice?.messages ?? [])];
    for (const [i, message] of messages.entries()) {
      if (!isRecord(message)) {
        continue;
      }
      const key = `${choiceKey(choice, position)}:${i}`;
      rewriteSlots(contentSlots(message, key), guard);
      for (const slot of toolCallSlots(message, key, systemPrompt, output)) {
        rewriteSlots([slot], guard);
      }
    }
  }
}

/** The text and string tool call arguments of every delta in an event. */
function eventSlots(
  event: CompletionEvent,
  systemPrompt: string | undefined,
  output: OutputGuard
): { text: TextSlot[]; args: TextSlot[] } {
  const text: TextSlot[] = [];
  const args: TextSlot[] = [];
  for (const [position, choice] of (event?.data?.choices ?? []).entries()) {
    const { delta } = choice ?? {};
    if (!isRecord(delta)) {
      continue;
    }
    const key = choiceKey(choice, position);
    text.push(...contentSlots(delta, key));
    args.push(...toolCallSlots(delta, key, systemPrompt, output));
  }
  return { text, args };
}

/**
 * Reads the whole stream, guards each choice's full text and each tool
 * call's full arguments, and replays the events with them rewritten in
 * place. Nothing else in them changes.
 */
async function bufferStream(
  stream: AsyncIterable<CompletionEvent>,
  systemPrompt: string | undefined,
  output: OutputGuard
): Promise<AsyncGenerator<CompletionEvent>> {
  const events: CompletionEvent[] = [];
  for await (const event of stream) {
    events.push(event);
  }
  const slots = events.flatMap((event) => {
    const { text, args } = eventSlots(event, systemPrompt, output);
    return [...text, ...args];
  });
  rewriteSlots(slots, (text) => output.text(text, systemPrompt));
  return (async function* () {
    yield* events;
  })();
}

/** Adds `text` to the content of choice `key` in `event`. */
function appendText(event: CompletionEvent, key: string, text: string): void {
  event.data ??= {};
  event.data.choices ??= [];
  let choice = event.data.choices.find(
    (c, position) => choiceKey(c, position) === key
  );
  if (!choice) {
    choice = { index: Number(key), delta: {}, finishReason: null };
    event.data.choices.push(choice);
  }
  choice.delta ??= {};
  const { delta } = choice;
  const { content } = delta;
  if (typeof content === "string") {
    delta.content = content + text;
    return;
  }
  if (!Array.isArray(content)) {
    delta.content = text;
    return;
  }
  const last = content.filter(isTextChunk).pop();
  if (last) {
    last.text += text;
  } else {
    content.push({ type: "text", text });
  }
}

/**
 * Guards each choice's text in chunks. Tool call arguments, which Mistral
 * sends whole in one delta, are guarded delta by delta.
 */
function chunkedStream(
  stream: AsyncIterable<CompletionEvent>,
  systemPrompt: string | undefined,
  output: OutputGuard,
  options: ShieldMistralOptions
): AsyncGenerator<CompletionEvent> {
  const sanitizer = createSlotSanitizer(systemPrompt ?? "", output, options);
  const guard = (text: string): string => output.text(text, systemPrompt);
  return chunkedReplay(
    stream,
    sanitizer,
    (event) => {
      const { text, args } = eventSlots(event, systemPrompt, output);
      for (const slot of args) {
        rewriteSlots([slot], guard);
      }
      return text;
    },
    appendText
  );
}

type Method = (...args: unknown[]) => Promise<unknown>;

interface Chat {
  complete(...args: unknown[]): unknown;
  stream(...args: unknown[]): unknown;
}

export function shieldMistral<
  // Method syntax makes the parameter check bivariant, so the SDK's `chat`,
  // whose methods take specific request types, satisfies it.
  T extends { chat: Chat },
>(client: T, options: ShieldMistralOptions = {}): T {
  const shield = createShield(options);
  const { chat } = client;

  /** Copies, hardens, and checks the request. Returns it and its system prompt. */
  const prepare = async (
    request: unknown,
    scope: InputScope
  ): Promise<{ params: Request; systemPrompt: string | undefined }> => {
    const original = (request ?? {}) as Request;
    const messages = Array.isArray(original.messages)
      ? original.messages.map((m) => ({ ...m }))
      : undefined;
    const params: Request = messages
      ? { ...original, messages }
      : { ...original };
    const system = messages?.find((m) => m?.role === "system");
    const systemPrompt =
      options.systemPrompt ??
      ((system && contentText(system.content)) || undefined);
    if (messages) {
      const instructions = shield.input.system
        ? systemUnit(
            messages
              .filter((m) => m?.role === "system")
              .map((m) => contentText(m.content))
              .filter(Boolean)
              .join("\n")
          )
        : [];
      if (shield.harden) {
        hardenSystemMessages(messages, shield.harden);
      }
      await scope.scan([...instructions, ...messageUnits(messages)]);
    }
    return { params, systemPrompt };
  };

  const complete: Method = async (request, ...rest) => {
    const scope = shield.input.begin(signalOf(rest[0]));
    const { params, systemPrompt } = await prepare(request, scope);
    const response = await callProvider(scope, () =>
      chat.complete(params, ...rest)
    );
    await whenSettled(scope, response);
    if (shield.output.active(systemPrompt)) {
      guardCompletion(response, systemPrompt, shield.output);
    }
    return response;
  };

  const stream: Method = async (request, ...rest) => {
    const scope = shield.input.begin(signalOf(rest[0]));
    const { params, systemPrompt } = await prepare(request, scope);
    const events = await callProvider(scope, () =>
      chat.stream(params, ...rest)
    );
    const mode = options.streamingSanitize ?? "buffer";
    if (
      mode === "passthrough" ||
      !shield.output.active(systemPrompt) ||
      !isAsyncIterable<CompletionEvent>(events)
    ) {
      return whenSettled(scope, events);
    }
    const guarded =
      mode === "chunked"
        ? chunkedStream(
            await whenSettled(scope, events),
            systemPrompt,
            shield.output,
            options
          )
        : await bufferStream(
            endWhenSettled(scope, events),
            systemPrompt,
            shield.output
          );
    return streamLike(guarded, events);
  };

  return withOverrides(client, {
    chat: withOverrides(chat, { complete, stream }),
  });
}
