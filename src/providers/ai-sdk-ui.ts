/**
 * Reads the UI messages `useChat` posts. AI SDK 4's `generateText` accepts
 * them directly and reads `parts` ahead of `content`.
 */

import { isRecord } from "../type-guards";
import { readAttachment } from "./ai-sdk-files";
import { takesPlainOutput } from "./ai-sdk-provider-tools";
import {
  type AnyMessage,
  externalUnits,
  isTextPart,
  resultText,
  type ToolContext,
  turnRole,
  unitsOfFile,
  userText,
} from "./ai-sdk-scan";
import { eachChild } from "./content-blocks";
import {
  assistantTurn,
  messageUnit,
  REDACTED,
  type ScanPart,
  type ScanUnit,
  slots,
  type TurnRole,
  userTurn,
} from "./input-scan";
import { joined, list, str } from "./shared";

type Fields = Record<string, unknown>;

interface UIMessage extends AnyMessage {
  experimental_attachments?: unknown;
}

/** A UI message that can be replaced without touching the caller's object. */
interface MessageHolder {
  get(): UIMessage;
  set(next: UIMessage): void;
}
type Where = Pick<ScanUnit, "index" | "commit">;

const present = (value: unknown): boolean =>
  value !== undefined && value !== null;

const UI_FIELDS = ["parts", "toolInvocations", "experimental_attachments"];

export const isUIMessage = (message: unknown): boolean =>
  isRecord(message) && UI_FIELDS.some((key) => present(message[key]));

/**
 * Whether `messages` are UI messages of AI SDK 4, which carry `content`
 * beside `parts`. Later versions convert UI messages before generation.
 */
export const isUIConversation = (messages: readonly unknown[]): boolean =>
  messages.some(
    (m) =>
      isRecord(m) &&
      isUIMessage(m) &&
      ["content", "toolInvocations", "experimental_attachments"].some((key) =>
        present(m[key])
      )
  );

/** The text of a UI message's `parts`, and of `content` when that differs. */
export function uiText(message: AnyMessage): string {
  const texts = list(message.parts)
    .filter(isTextPart)
    .map((part) => part.text);
  const content = userText(message);
  const repeated = ["", "\n", " "].some((gap) => texts.join(gap) === content);
  return joined(repeated ? texts : [...texts, content]);
}

const invocationOf = (part: unknown): Fields | undefined =>
  isRecord(part) &&
  part.type === "tool-invocation" &&
  isRecord(part.toolInvocation)
    ? part.toolInvocation
    : undefined;

/**
 * A UI assistant message holds a whole turn, tool calls and final answer
 * together, so it continues the turn only when it ends with a tool call.
 */
export function uiTurnRole(message: AnyMessage): TurnRole {
  if (!isUIMessage(message)) {
    return turnRole(message);
  }
  if (message.role === "user") {
    return userTurn(uiText(message));
  }
  if (message.role !== "assistant") {
    return "other";
  }
  if (!present(message.parts)) {
    return assistantTurn(list(message.toolInvocations).length > 0);
  }
  const spoken = list(message.parts).filter(
    (part) => invocationOf(part) || (isTextPart(part) && part.text)
  );
  return assistantTurn(invocationOf(spoken.pop()) !== undefined);
}

const redactTexts = (items: unknown[]): unknown[] =>
  items.map((item) => (isTextPart(item) ? { ...item, text: REDACTED } : item));

/** The text of a UI user message. `content` and `parts` are replaced together. */
function uiUserParts(holder: MessageHolder): ScanPart[] {
  const message = holder.get();
  const text = uiText(message);
  if (!text) {
    return [];
  }
  const redact = (): void => {
    const current = holder.get();
    holder.set({
      ...current,
      ...(typeof current.content === "string" ? { content: REDACTED } : {}),
      ...(Array.isArray(current.parts)
        ? { parts: redactTexts(current.parts) }
        : {}),
    });
  };
  // UI messages hold a string in `content`. Anything else is left to block.
  return [
    {
      text,
      part: message,
      redact: Array.isArray(message.content) ? undefined : redact,
    },
  ];
}

const redactedAttachment = (attachment: Fields): Fields => ({
  ...attachment,
  contentType: "text/plain",
  url: `data:text/plain;base64,${btoa(REDACTED)}`,
});

interface UIContext {
  tools: ToolContext;
  params: unknown;
}

function rewritable({ tools, params }: UIContext, name: string | undefined) {
  const id = tools.provider(name);
  if (id !== undefined && !takesPlainOutput(id)) {
    return false;
  }
  const declared = isRecord(params) ? params.tools : undefined;
  const tool =
    isRecord(declared) && name !== undefined ? declared[name] : undefined;
  // That function would receive the replacement in place of its own result.
  return !(isRecord(tool) && present(tool.experimental_toToolResultContent));
}

const invocationsIn = (message: UIMessage): Fields[] => [
  ...list(message.parts).flatMap<Fields>((part) => invocationOf(part) ?? []),
  ...list(message.toolInvocations).flatMap((item) =>
    isRecord(item) ? [item] : []
  ),
];

const sameCall = (a: Fields, b: Fields): boolean =>
  a === b || (a.toolCallId !== undefined && a.toolCallId === b.toolCallId);

/** `message` with the result of `call` replaced in both places it may be. */
function withoutResult(message: UIMessage, call: Fields): UIMessage {
  const redact = (invocation: unknown): unknown =>
    isRecord(invocation) && sameCall(invocation, call)
      ? { ...invocation, result: REDACTED }
      : invocation;
  return {
    ...message,
    ...(Array.isArray(message.parts)
      ? {
          parts: message.parts.map((part) =>
            invocationOf(part)
              ? { ...part, toolInvocation: redact(part.toolInvocation) }
              : part
          ),
        }
      : {}),
    ...(Array.isArray(message.toolInvocations)
      ? { toolInvocations: message.toolInvocations.map(redact) }
      : {}),
  };
}

function invocationUnits(
  holder: MessageHolder,
  context: UIContext,
  where: Where
): ScanUnit[] {
  const seen: { call: Fields; text: string }[] = [];
  return invocationsIn(holder.get()).flatMap((call) => {
    const text = resultText(call.result);
    if (seen.some((s) => s.text === text && sameCall(s.call, call))) {
      return [];
    }
    seen.push({ call, text });
    const toolName = str(call.toolName);
    const part: ScanPart = {
      text,
      part: call,
      partType: "tool-invocation",
      redact: () => holder.set(withoutResult(holder.get(), call)),
    };
    return [
      {
        ...where,
        source: "tool" as const,
        kind: "tool_result" as const,
        toolName,
        history: rewritable(context, toolName),
        parts: text ? [part] : [],
      },
    ];
  });
}

function uiExternalUnits(
  holder: MessageHolder,
  context: UIContext,
  where: Where
): ScanUnit[] {
  const message = holder.get();
  const units = invocationUnits(holder, context, where);
  if (message.role === "user") {
    const fields = {
      get: () => ({ ...holder.get() }),
      set: (next: Fields) => holder.set({ ...holder.get(), ...next }),
    };
    units.push(
      ...eachChild(fields, "experimental_attachments", (attachment) =>
        unitsOfFile(
          readAttachment(attachment.get()),
          "attachment",
          () => attachment.set(redactedAttachment(attachment.get())),
          { ...where, history: true }
        )
      )
    );
  }
  if (Array.isArray(message.content)) {
    const content = slots<unknown>(message.content);
    for (const unit of externalUnits(message, content, context.tools, where)) {
      units.push({ ...unit, history: false });
    }
  }
  return units;
}

/** The units of one UI message. */
export function uiMessageUnits(
  holder: MessageHolder,
  index: number,
  turn: number,
  context: UIContext | undefined
): { users: ScanUnit[]; external: ScanUnit[] } {
  return {
    users:
      holder.get().role === "user"
        ? [messageUnit("user", { parts: uiUserParts(holder) }, index, turn)]
        : [],
    external: context ? uiExternalUnits(holder, context, { index }) : [],
  };
}
