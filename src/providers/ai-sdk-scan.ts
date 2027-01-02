/** Finds and redacts the text in AI SDK messages. */

import { isRecord } from "../type-guards";
import { type FileContent, readFile, readUserFile } from "./ai-sdk-files";
import {
  type ProviderTools,
  providerTools,
  shapedParts,
  takesPlainOutput,
} from "./ai-sdk-provider-tools";
import {
  derivedPart,
  eachChild,
  fieldOf,
  type Holder,
  holderAt,
} from "./content-blocks";
import { jsonText } from "./guard";
import {
  assistantTurn,
  attachments,
  callNames,
  fileUnit,
  REDACTED,
  type ScanPart,
  type ScanUnit,
  type Slots,
  type TurnRole,
  userTurn,
} from "./input-scan";
import { extractOpenAIContentText, list, str } from "./shared";

type Fields = Record<string, unknown>;

export interface AnyMessage {
  role: string;
  content?: unknown;
  /** UI messages only. */
  parts?: unknown;
  toolInvocations?: unknown;
}

type Where = Pick<ScanUnit, "index" | "commit" | "history" | "toolName">;

export const isTextPart = (
  part: unknown
): part is { type: string; text: string } =>
  isRecord(part) && part.type === "text" && typeof part.text === "string";

export function userText(message: AnyMessage): string {
  return typeof message.content === "string" || Array.isArray(message.content)
    ? extractOpenAIContentText(
        Array.isArray(message.content)
          ? message.content.filter(isTextPart)
          : message.content
      )
    : "";
}

const isClientCall = (part: unknown): boolean =>
  isRecord(part) && part.type === "tool-call" && part.providerExecuted !== true;

export function turnRole(message: AnyMessage): TurnRole {
  if (message.role === "assistant") {
    // Results the provider produced itself are part of a finished reply.
    return assistantTurn(list(message.content).some(isClientCall));
  }
  return message.role === "user" ? userTurn(userText(message)) : "other";
}

export const redactedText = (): Fields => ({ type: "text", text: REDACTED });

function child(holder: Holder, field: string): Holder {
  return {
    get: () => holder.get()[field] as Fields,
    set: (next) => holder.set({ ...holder.get(), [field]: next }),
  };
}

/** The units of one file: its text, or one per reference. */
export function unitsOfFile(
  read: FileContent,
  partType: string,
  redact: (() => void) | undefined,
  where: Where & { kind?: "tool_result" }
): ScanUnit[] {
  return read.files.flatMap((file) =>
    fileUnit(read.text, file, redact, { ...where, partType })
  );
}

/** The title and context `@ai-sdk/anthropic` sends with a document. */
function documentLabels(holder: Holder, partType: string): ScanPart[] {
  return ["providerOptions", "providerMetadata"].flatMap((key) => {
    const options = holder.get()[key];
    if (!(isRecord(options) && isRecord(options.anthropic))) {
      return [];
    }
    const labels = child(child(holder, key), "anthropic");
    return [
      ...fieldOf(labels, "title", partType),
      ...fieldOf(labels, "context", partType),
    ];
  });
}

function fileUnits(content: Slots<unknown>, where: Where): ScanUnit[] {
  return content.value().flatMap((part, i) => {
    const read = isRecord(part) ? readUserFile(part) : undefined;
    if (!(read && isRecord(part))) {
      return [];
    }
    const partType = String(part.type);
    const at = { ...where, history: true };
    const labels = attachments(documentLabels(holderAt(content, i), partType));
    return [
      ...(labels.length > 0
        ? [
            {
              ...at,
              source: "tool" as const,
              kind: "document" as const,
              parts: labels,
            },
          ]
        : []),
      ...unitsOfFile(read, partType, () => content.set(i, redactedText()), at),
    ];
  });
}

/** Reads content parts of tool output, collecting referenced files in `files`. */
function contentOutputParts(
  output: Holder,
  field: string,
  files: ScanUnit[],
  where: Where
): ScanPart[] {
  return eachChild(output, field, (inner) => {
    const part = inner.get();
    if (part.type === "text") {
      return fieldOf(inner, "text");
    }
    const read = readFile(part);
    if (!read) {
      return [];
    }
    if (!read.text) {
      files.push(
        ...unitsOfFile(
          read,
          String(part.type),
          () => inner.set(redactedText()),
          { ...where, kind: "tool_result" }
        )
      );
    }
    return attachments(derivedPart(inner, read.text, redactedText));
  });
}

/** Text of an `output` of AI SDK 5 and later. */
function outputParts(
  output: Holder,
  files: ScanUnit[],
  where: Where
): ScanPart[] {
  const { type, value } = output.get();
  switch (type) {
    case "text":
    case "error-text":
      return fieldOf(output, "value", "tool-result");
    case "execution-denied":
      return fieldOf(output, "reason", "tool-result");
    case "json":
    case "error-json":
      return derivedPart(
        output,
        jsonText(value),
        (current) => ({
          ...current,
          type: type === "json" ? "text" : "error-text",
          value: REDACTED,
        }),
        "tool-result"
      );
    case "content":
      return contentOutputParts(output, "value", files, where);
    default:
      return [];
  }
}

const LEGACY_CONTENT = ["experimental_content", "content"];

const legacyFields = (part: Fields): string[] =>
  LEGACY_CONTENT.filter((key) => part[key] !== undefined && part[key] !== null);

export const resultText = (result: unknown): string =>
  typeof result === "string" ? result : jsonText(result);

/**
 * Text of an AI SDK 4 result. `experimental_content`, or `content` in a
 * language model call, may hold a second copy that providers prefer, so
 * every copy is replaced together.
 */
function legacyParts(
  holder: Holder,
  files: ScanUnit[],
  where: Where
): ScanPart[] {
  const part = holder.get();
  const copies = legacyFields(part);
  const text = "result" in part ? resultText(part.result) : "";
  if (copies.length === 0) {
    return derivedPart(holder, text, (current) => ({
      ...current,
      result: REDACTED,
    }));
  }
  const redact = (): void => {
    const next: Fields = { ...holder.get(), result: REDACTED };
    for (const key of copies) {
      next[key] = [redactedText()];
    }
    holder.set(next);
  };
  const texts = [text];
  for (const key of copies) {
    const found: ScanUnit[] = [];
    const copy = contentOutputParts(holder, key, found, where)
      .map((p) => p.text)
      .join("\n");
    files.push(
      ...found.map((unit) => ({
        ...unit,
        parts: unit.parts.map((p) => ({ ...p, redact })),
      }))
    );
    if (copy && !texts.includes(copy) && resultText(part[key]) !== text) {
      texts.push(copy);
    }
  }
  return texts
    .filter(Boolean)
    .map((t) => ({ text: t, part, partType: "tool-result", redact }));
}

const hasOutput = (part: Fields): boolean =>
  isRecord(part.output) && typeof part.output.type === "string";

/** What the conversation and the request say about its tools. */
export interface ToolContext {
  provider: ProviderTools;
  /** IDs of calls the provider ran itself. */
  executed: Set<unknown>;
  /** The tool call ID behind each approval ID. */
  approvals: Map<unknown, unknown>;
  names: ReturnType<typeof callNames>;
}

function partsOf(messages: readonly AnyMessage[], role: string): Fields[] {
  return messages
    .filter((message) => message.role === role)
    .flatMap((message) => list(message.content).filter((p) => isRecord(p)));
}

export function toolContext(
  messages: readonly AnyMessage[],
  params: unknown
): ToolContext {
  const executed = new Set<unknown>();
  const names = callNames();
  const approvals = new Map<unknown, unknown>();
  for (const part of partsOf(messages, "assistant")) {
    if (part.type === "tool-call") {
      names.add(part.toolCallId, part.toolName);
      if (part.providerExecuted === true) {
        executed.add(part.toolCallId);
      }
    } else if (part.type === "tool-approval-request") {
      approvals.set(part.approvalId, part.toolCallId);
    }
  }
  return { provider: providerTools(params), executed, approvals, names };
}

function toolResultUnits(
  holder: Holder,
  rewritable: boolean,
  tools: ToolContext,
  at: Where
): ScanUnit[] {
  const part = holder.get();
  const toolName = str(part.toolName);
  const id = tools.provider(toolName);
  const structured = id !== undefined && !takesPlainOutput(id) ? id : undefined;
  const client =
    rewritable &&
    part.providerExecuted !== true &&
    !tools.executed.has(part.toolCallId);
  const where = {
    ...at,
    toolName,
    history: client && structured === undefined,
  };
  const unit = (parts: ScanPart[], history = where.history): ScanUnit => ({
    ...where,
    history,
    source: "tool",
    kind: "tool_result",
    parts,
  });
  const files: ScanUnit[] = [];
  if (!hasOutput(part)) {
    return [unit(legacyParts(holder, files, where)), ...files];
  }
  const output = child(holder, "output");
  if ("result" in part || legacyFields(part).length > 0) {
    // AI SDK 4 reads `result` and later versions read `output`.
    const mixed = { ...where, history: false };
    const parts = [
      ...outputParts(output, files, mixed),
      ...legacyParts(holder, files, mixed),
    ];
    return [unit(parts, false), ...files];
  }
  const inPlace =
    client && structured !== undefined
      ? shapedParts(structured, output)
      : undefined;
  return inPlace
    ? [unit(inPlace, true)]
    : [unit(outputParts(output, files, where)), ...files];
}

/** The reason of a denied approval, which the AI SDK makes the tool's output. */
function denialUnits(
  holder: Holder,
  tools: ToolContext,
  at: Where
): ScanUnit[] {
  const part = holder.get();
  if (part.type !== "tool-approval-response" || part.approved !== false) {
    return [];
  }
  const id = tools.approvals.get(part.approvalId);
  return [
    {
      ...at,
      source: "tool",
      kind: "tool_result",
      toolName: tools.names.get(id),
      history: part.providerExecuted !== true && !tools.executed.has(id),
      parts: fieldOf(holder, "reason"),
    },
  ];
}

export function externalUnits(
  message: AnyMessage,
  content: Slots<unknown>,
  tools: ToolContext,
  where: Pick<ScanUnit, "index" | "commit">
): ScanUnit[] {
  const results = content.value().flatMap((part, i): ScanUnit[] => {
    if (!isRecord(part)) {
      return [];
    }
    if (part.type === "tool-result") {
      // Providers may ignore or drop a rewritten result in an assistant message.
      return toolResultUnits(
        holderAt(content, i),
        message.role !== "assistant",
        tools,
        where
      );
    }
    return denialUnits(holderAt(content, i), tools, where);
  });
  return message.role === "user"
    ? [...fileUnits(content, where), ...results]
    : results;
}
