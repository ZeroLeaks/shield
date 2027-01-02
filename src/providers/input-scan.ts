/**
 * What a provider wrapper found in one request, described the same way for
 * every provider: which text to check, where it came from, and how to
 * replace it in the outgoing copy.
 */

import {
  isShieldChannel,
  SHIELD_CHANNELS,
  type ShieldChannel,
} from "../channels";
import type { DetectResult } from "../detect";
import { type InjectionSource, ShieldError } from "../errors";
import { DEFAULT_REDACTION_TEXT } from "../output";
import { isBlank } from "../text-input";
import { hasOwn, isRecord } from "../type-guards";
import { withoutEmbeddedBinary } from "./embedded-data";

export const REDACTED = DEFAULT_REDACTION_TEXT;

/** The kind of content a wrapper is about to check. */
export type ShieldContentKind =
  | "message"
  | "tool_result"
  | "document"
  | "search_result"
  | "web_page"
  | "system_prompt";

const KINDS: readonly ShieldContentKind[] = [
  "message",
  "tool_result",
  "document",
  "search_result",
  "web_page",
  "system_prompt",
];

/** What `resolveChannel` is told about one piece of text. */
export interface ShieldChannelContext {
  source: InjectionSource;
  kind: ShieldContentKind;
  /** The channel that applies when the resolver returns nothing. */
  channel: ShieldChannel;
  text: string;
  /** The tool that produced a tool result, when the request names it. */
  toolName?: string;
  /** The provider's own type for the part, such as `input_file` or `document`. */
  partType?: string;
  /** Index of the message or item in the request. */
  index?: number;
  /** The provider's part or message, as given. Do not modify it. */
  part?: unknown;
}

export type ShieldChannelResolver = (
  context: ShieldChannelContext
) => ShieldChannel | null | undefined;

/** A file the request refers to without including its content. */
export interface ShieldFileReference {
  url?: string;
  fileId?: string;
  filename?: string;
  mediaType?: string;
  /** The provider's part, as given. */
  part: unknown;
}

export type ShieldFileLoader = (
  file: ShieldFileReference
) => string | null | undefined | Promise<string | null | undefined>;

/** What `onHistoryRedacted` reports. Never the text. */
export interface ShieldRedaction {
  result: DetectResult;
  source: InjectionSource;
  kind: ShieldContentKind;
  channel: ShieldChannel;
  index?: number;
  toolName?: string;
}

export function configError(message: string): ShieldError {
  return new ShieldError(message, "SHIELD_INVALID_CONFIGURATION");
}

export function validChannel(value: unknown, option: string): ShieldChannel {
  if (!isShieldChannel(value)) {
    throw configError(
      `${option} must give one of: ${SHIELD_CHANNELS.join(", ")}.`
    );
  }
  return value;
}

export interface ChannelRules {
  resolveChannel?: ShieldChannelResolver;
  toolChannels?: Readonly<Record<string, ShieldChannel>>;
  contentChannels?: Partial<Record<ShieldContentKind, ShieldChannel>>;
}

/** A snapshot of the caller's channel rules, or `undefined` without any. */
export function channelRules(options: ChannelRules): ChannelRules | undefined {
  const { resolveChannel, toolChannels, contentChannels } = options;
  if (resolveChannel !== undefined && typeof resolveChannel !== "function") {
    throw configError("resolveChannel must be a function.");
  }
  for (const [name, map] of [
    ["toolChannels", toolChannels],
    ["contentChannels", contentChannels],
  ] as const) {
    if (map === undefined) {
      continue;
    }
    if (!isRecord(map)) {
      throw configError(`${name} must be an object.`);
    }
    for (const [key, value] of Object.entries(map)) {
      if (name === "contentChannels" && !KINDS.some((k) => k === key)) {
        throw configError(
          `contentChannels keys must be one of: ${KINDS.join(", ")}.`
        );
      }
      validChannel(value, `${name}.${key}`);
    }
  }
  if (!(resolveChannel || toolChannels || contentChannels)) {
    return;
  }
  return {
    resolveChannel,
    toolChannels: toolChannels && { ...toolChannels },
    contentChannels: contentChannels && { ...contentChannels },
  };
}

/** The channel the caller's rules give `context`, or `context.channel`. */
export function ruleChannel(
  rules: ChannelRules | undefined,
  context: ShieldChannelContext
): ShieldChannel {
  if (!rules) {
    return context.channel;
  }
  const { toolChannels, contentChannels, resolveChannel } = rules;
  const { toolName } = context;
  const mapped =
    toolChannels && toolName !== undefined && hasOwn(toolChannels, toolName)
      ? toolChannels[toolName]
      : (contentChannels?.[context.kind] ?? context.channel);
  const resolved = resolveChannel?.({ ...context, channel: mapped });
  return resolved === undefined || resolved === null
    ? mapped
    : validChannel(resolved, "resolveChannel");
}

export interface ScanPart {
  text: string;
  part?: unknown;
  partType?: string;
  /** Replaces this part's text in the outgoing copy. */
  redact?: () => void;
  /** Text of an attached file or its labels. See `attachments`. */
  attachment?: boolean;
}

/**
 * Marks `parts` as the content or labels of an attached file, without the
 * encoded binary data such files embed. The guard checks attachments more
 * cautiously than messages: see `attachmentOptions` in `input-guard`.
 */
export function attachments(parts: ScanPart[]): ScanPart[] {
  return parts.map((part) => ({
    ...part,
    text: withoutEmbeddedBinary(part.text),
    attachment: true,
  }));
}

/** Text checked together, such as the text parts of one message. */
export interface ScanUnit {
  source: InjectionSource;
  kind: ShieldContentKind;
  parts: ScanPart[];
  separator?: string;
  toolName?: string;
  index?: number;
  /** Whether `onFlaggedHistory: "redact"` may replace this text. */
  history?: boolean;
  /** A channel that replaces the configured one, below the caller's rules. */
  fixedChannel?: ShieldChannel;
  /** Runs after parts were redacted, to attach the rewritten copy. */
  commit?: () => void;
  /** A referenced file whose text `loadFileText` may supply. */
  file?: ShieldFileReference;
}

export function joinParts(parts: ScanPart[], separator = "\n"): string {
  return parts.length === 1
    ? parts[0].text
    : parts.map((p) => p.text).join(separator);
}

/**
 * How a message counts toward the latest user turn. `user`: a user message
 * with text. `assistant`: a reply from the model. `other`: anything that
 * neither starts nor ends a user turn, such as tool calls and their
 * results, system messages, and user messages without text.
 */
export type TurnRole = "user" | "assistant" | "other";

/**
 * The role of an assistant message. One that calls tools continues the
 * user's turn, so a message a harness adds after a tool exchange does not
 * turn the prompt that started it into history.
 */
export function assistantTurn(callsTools: boolean): TurnRole {
  return callsTools ? "other" : "assistant";
}

/**
 * The index where the latest user turn starts. That turn holds the last
 * user message with text and every user message before it back to the
 * previous assistant reply. Messages before the index are history.
 */
export function latestTurnStart(roles: readonly TurnRole[]): number {
  let start = roles.lastIndexOf("user");
  if (start === -1) {
    return 0;
  }
  while (start > 0 && roles[start - 1] !== "assistant") {
    start--;
  }
  return start;
}

export function userTurn(text: string): TurnRole {
  return isBlank(text) ? "other" : "user";
}

/** Copy-on-write access to the elements of an array the caller owns. */
export interface Slots<T> {
  get(index: number): T;
  set(index: number, value: T): void;
  /** The original array, or a copy holding every replacement. */
  value(): T[];
}

export function slots<T>(items: T[]): Slots<T> {
  let copy: T[] | undefined;
  return {
    get: (index) => (copy ?? items)[index],
    set(index, value) {
      copy ??= [...items];
      copy[index] = value;
    },
    value: () => copy ?? items,
  };
}

/** A part for `field` of the object at `index`, replaced in a shallow copy. */
export function fieldPart<T>(
  target: Slots<T>,
  index: number,
  field = "text"
): ScanPart | undefined {
  const item: unknown = target.get(index);
  const text = isRecord(item) ? item[field] : undefined;
  if (!(isRecord(item) && typeof text === "string" && text)) {
    return;
  }
  return {
    text,
    part: item,
    partType: typeof item.type === "string" ? item.type : undefined,
    redact: () => {
      target.set(index, {
        ...(target.get(index) as object),
        [field]: REDACTED,
      } as T);
    },
  };
}

/** Collects the defined parts of `items` that `accept` selects. */
export function collectParts<T>(
  target: Slots<T>,
  accept: (item: T) => boolean,
  field = "text"
): ScanPart[] {
  const parts: ScanPart[] = [];
  for (const [index, item] of target.value().entries()) {
    const part = accept(item) ? fieldPart(target, index, field) : undefined;
    if (part) {
      parts.push(part);
    }
  }
  return parts;
}

/** One part for a string held by `write`. */
export function stringPart(
  text: unknown,
  write: (text: string) => void,
  part?: unknown,
  partType?: string
): ScanPart[] {
  return typeof text === "string" && text
    ? [{ text, part, partType, redact: () => write(REDACTED) }]
    : [];
}

/** The abort signal a provider request carries, if any. */
export function requestSignal(...holders: unknown[]): AbortSignal | undefined {
  for (const holder of holders) {
    if (!isRecord(holder)) {
      continue;
    }
    for (const signal of [holder.signal, holder.abortSignal]) {
      if (
        isRecord(signal) &&
        typeof signal.aborted === "boolean" &&
        typeof signal.addEventListener === "function"
      ) {
        return signal as unknown as AbortSignal;
      }
    }
  }
}

/** The error a request's own aborted `signal` stands for. */
export function abortReason(signal: AbortSignal): unknown {
  const { reason } = signal as { reason?: unknown };
  if (reason !== undefined) {
    return reason;
  }
  const error = new Error("This operation was aborted");
  error.name = "AbortError";
  return error;
}

/**
 * Builds the abort error of a client whose class exposes
 * `APIUserAbortError`, as the OpenAI, Anthropic, and Groq SDKs do.
 */
export function clientAbort(
  client: unknown
): ((signal: AbortSignal) => unknown) | undefined {
  const owner = (client as { constructor?: unknown } | null)?.constructor;
  const Abort =
    typeof owner === "function"
      ? (owner as { APIUserAbortError?: unknown }).APIUserAbortError
      : undefined;
  if (typeof Abort !== "function") {
    return;
  }
  return (signal) => {
    try {
      return new (Abort as new () => unknown)();
    } catch {
      return abortReason(signal);
    }
  };
}

/**
 * A unit for a file in a request. Inline text is checked directly; a file
 * known only by reference is checked when `loadFileText` supplies it. A
 * file inside a tool result has kind `tool_result`.
 */
export function fileUnit(
  text: string,
  file: ShieldFileReference,
  redact: (() => void) | undefined,
  where: Pick<ScanUnit, "index" | "toolName" | "history" | "commit"> & {
    partType?: string;
    kind?: "document" | "tool_result";
    /** Check the text like any other, as earlier versions did. */
    full?: boolean;
  }
): ScanUnit[] {
  const { partType, kind, full, ...rest } = where;
  const referenced = !text && Boolean(file.url || file.fileId);
  if (!(text || referenced)) {
    return [];
  }
  // Text `loadFileText` supplies was asked for, so it is checked in full.
  const parts: ScanPart[] = [{ text, part: file.part, partType, redact }];
  return [
    {
      source: "tool",
      kind: kind ?? "document",
      ...rest,
      parts: text && !full ? attachments(parts) : parts,
      ...(referenced ? { file } : {}),
    },
  ];
}

/** A unit for a system prompt, checked only with `scanSystemPrompt`. */
export function systemUnit(text: string | undefined): ScanUnit[] {
  return text
    ? [{ source: "tool", kind: "system_prompt", parts: [{ text }] }]
    : [];
}

export interface ContentView {
  parts: ScanPart[];
  /** The elements, when the content is an array. */
  content?: Slots<unknown>;
  commit?: () => void;
}

/** The text of string or array content, replaced through `write`. */
export function contentView<C>(
  value: unknown,
  write: (next: C) => void,
  accept: (item: unknown) => boolean,
  owner?: unknown,
  ownerType?: string
): ContentView {
  if (!Array.isArray(value)) {
    return {
      parts: stringPart(value, (text) => write(text as C), owner, ownerType),
    };
  }
  const content = slots<unknown>(value);
  return {
    parts: collectParts(content, accept),
    content,
    commit: () => write(content.value() as C),
  };
}

/** The unit for a user or tool message's own text. */
export function messageUnit(
  source: InjectionSource,
  view: ContentView,
  index: number,
  turn: number,
  extra: Partial<ScanUnit> = {}
): ScanUnit {
  const isUser = source === "user";
  return {
    source,
    kind: isUser ? "message" : "tool_result",
    parts: view.parts,
    commit: view.commit,
    index,
    history: !isUser || index < turn,
    ...extra,
  };
}

/** Remembers which tool each call ID belongs to. */
export function callNames() {
  const names = new Map<string, string>();
  return {
    add(id: unknown, name: unknown): void {
      if (typeof id === "string" && typeof name === "string" && name) {
        names.set(id, name);
      }
    },
    get(id: unknown): string | undefined {
      return typeof id === "string" ? names.get(id) : undefined;
    },
  };
}
