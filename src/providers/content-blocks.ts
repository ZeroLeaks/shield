/**
 * Reads and rewrites the text in Anthropic-style content blocks, which
 * LangChain also passes through: text, documents, search results, and tool
 * results that nest them.
 */

import { isRecord } from "../type-guards";
import {
  attachments,
  fileUnit,
  REDACTED,
  type ScanPart,
  type ScanUnit,
  type ShieldContentKind,
  type Slots,
  slots,
} from "./input-scan";
import { fileText, str } from "./shared";

type Block = Record<string, unknown>;

/** A block that can be replaced without touching the caller's object. */
export interface Holder {
  get(): Block;
  set(next: Block): void;
}

export function holderAt(target: Slots<unknown>, index: number): Holder {
  return {
    get: () => target.get(index) as Block,
    set: (next) => target.set(index, next),
  };
}

function child(holder: Holder, field: string): Holder {
  return {
    get: () => holder.get()[field] as Block,
    set: (next) => holder.set({ ...holder.get(), [field]: next }),
  };
}

export function fieldOf(
  holder: Holder,
  field: string,
  partType?: string
): ScanPart[] {
  const block = holder.get();
  const text = str(block[field]);
  if (!text) {
    return [];
  }
  return [
    {
      text,
      part: block,
      partType: partType ?? str(block.type),
      redact: () => holder.set({ ...holder.get(), [field]: REDACTED }),
    },
  ];
}

/** A part whose text is derived from the block and replaced as a whole. */
export function derivedPart(
  holder: Holder,
  text: string,
  replace: (block: Block) => Block,
  partType?: string
): ScanPart[] {
  const block = holder.get();
  return text
    ? [
        {
          text,
          part: block,
          partType: partType ?? str(block.type),
          redact: () => holder.set(replace(holder.get())),
        },
      ]
    : [];
}

/** Maps over the blocks in `holder[field]`, writing replacements back. */
export function eachChild<T>(
  holder: Holder,
  field: string,
  read: (child: Holder) => T[]
): T[] {
  const items = holder.get()[field];
  if (!Array.isArray(items)) {
    return [];
  }
  const target = slots<unknown>(items);
  return items.flatMap((item, i) =>
    isRecord(item)
      ? read({
          get: () => target.get(i) as Block,
          set: (next) => {
            target.set(i, next);
            holder.set({ ...holder.get(), [field]: target.value() });
          },
        })
      : []
  );
}

function textOnly(holder: Holder): ScanPart[] {
  return holder.get().type === "text" ? fieldOf(holder, "text") : [];
}

function contentParts(
  holder: Holder,
  read: (child: Holder) => ScanPart[],
  partType?: string
): ScanPart[] {
  return typeof holder.get().content === "string"
    ? fieldOf(holder, "content", partType)
    : eachChild(holder, "content", read);
}

/**
 * A document with its body replaced. It stays a document, so that later
 * citations keep their index and its other fields stay valid.
 */
function withRedactedSource(block: Block): Block {
  return {
    ...block,
    source: { type: "text", media_type: "text/plain", data: REDACTED },
  };
}

/** Text of a document block. PDFs and URLs are not read. */
function documentBody(holder: Holder): ScanPart[] {
  const { source } = holder.get();
  if (!isRecord(source)) {
    return [];
  }
  const inner = child(holder, "source");
  switch (source.type) {
    case "text":
      return fieldOf(inner, "data", "document");
    case "content":
      return contentParts(inner, textOnly, "document");
    case "base64":
      return attachments(
        derivedPart(
          holder,
          fileText(source.data, source.media_type),
          withRedactedSource
        )
      );
    default:
      return [];
  }
}

/** Labels are read with the body, or as an attachment's when it has none. */
function labelled(labels: ScanPart[], body: ScanPart[]): ScanPart[] {
  const alone = body.every((part) => part.attachment);
  return [...(alone ? attachments(labels) : labels), ...body];
}

function documentParts(holder: Holder): ScanPart[] {
  return labelled(
    [...fieldOf(holder, "title"), ...fieldOf(holder, "context")],
    documentBody(holder)
  );
}

function searchResultParts(holder: Holder): ScanPart[] {
  return labelled(
    fieldOf(holder, "title"),
    eachChild(holder, "content", textOnly)
  );
}

/** Text of the blocks a tool result holds: text, documents, and search results. */
export function nestedParts(holder: Holder): ScanPart[] {
  switch (holder.get().type) {
    case "text":
      return fieldOf(holder, "text");
    case "document":
      return documentParts(holder);
    case "search_result":
      return searchResultParts(holder);
    default:
      return [];
  }
}

export interface ExternalBlock {
  kind: ShieldContentKind;
  parts: ScanPart[];
  callId?: string;
  /** Whether the client wrote the block, so it may be rewritten. */
  rewritable: boolean;
}

/**
 * Text the model reads from outside the conversation: tool results,
 * documents, search results, and fetched web pages. `undefined` for any
 * other block.
 */
export function externalBlock(
  holder: Holder,
  nested: (child: Holder) => ScanPart[] = (c) => nestedParts(c)
): ExternalBlock | undefined {
  const block = holder.get();
  const callId = str(block.tool_use_id);
  switch (block.type) {
    case "tool_result":
      return {
        kind: "tool_result",
        parts: contentParts(holder, nested),
        callId,
        rewritable: true,
      };
    case "document":
      return {
        kind: "document",
        parts: documentParts(holder),
        rewritable: true,
      };
    case "search_result":
      return {
        kind: "search_result",
        parts: searchResultParts(holder),
        rewritable: true,
      };
    case "web_fetch_tool_result": {
      const { content } = block;
      const fetched =
        isRecord(content) &&
        content.type === "web_fetch_result" &&
        isRecord(content.content);
      return {
        kind: "web_page",
        parts: fetched
          ? documentParts(child(child(holder, "content"), "content"))
          : [],
        callId,
        rewritable: false,
      };
    }
    default:
      return;
  }
}

/**
 * Units for every external block in `content`, including the referenced
 * documents inside tool results.
 */
export function externalUnits(
  content: Slots<unknown>,
  names: { get(id: unknown): string | undefined },
  where: Pick<ScanUnit, "index" | "commit" | "toolName">,
  nested: (child: Holder) => ScanPart[] = (c) => nestedParts(c)
): ScanUnit[] {
  return content.value().flatMap((block, i) => {
    if (!isRecord(block)) {
      return [];
    }
    const holder = holderAt(content, i);
    const toolName = names.get(str(block.tool_use_id)) ?? where.toolName;
    const files: ScanUnit[] = [];
    // Read through the same holders, so that redactions of both survive.
    const found = externalBlock(holder, (inner) => {
      files.push(...nestedFileUnits(inner, { ...where, toolName }));
      return nested(inner);
    });
    return found
      ? [
          ...referencedDocument(holder, where),
          ...files,
          {
            ...where,
            source: "tool" as const,
            kind: found.kind,
            parts: found.parts,
            toolName: names.get(found.callId) ?? where.toolName,
            history: found.rewritable,
          },
        ]
      : [];
  });
}

/** A document known only by URL or file ID, for `loadFileText`. */
function referencedDocument(
  holder: Holder,
  where: Pick<ScanUnit, "index" | "commit" | "toolName">,
  kind: "document" | "tool_result" = "document"
): ScanUnit[] {
  const block = holder.get();
  const { source } = block;
  if (block.type !== "document" || !isRecord(source)) {
    return [];
  }
  const url = source.type === "url" ? str(source.url) : undefined;
  const fileId = source.type === "file" ? str(source.file_id) : undefined;
  return fileUnit(
    "",
    { url, fileId, filename: str(block.title), part: block },
    () => holder.set(withRedactedSource(holder.get())),
    { ...where, history: true, partType: "document", kind }
  );
}

/**
 * The unit for one block of tool output, when that block is a document
 * known only by URL or file ID. It complements `nestedParts`, which reads
 * the block's inline text. `externalUnits` already covers documents inside
 * `tool_result` blocks, so those give nothing here.
 */
export function nestedFileUnits(
  holder: Holder,
  where: Pick<ScanUnit, "index" | "commit" | "toolName">
): ScanUnit[] {
  return referencedDocument(holder, where, "tool_result");
}
