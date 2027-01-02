/**
 * Reads and rewrites the text in LangChain content blocks: LangChain's own
 * standard and 0.3 blocks, and the provider-native blocks its chat models
 * pass through.
 */

import { asRecord, isRecord } from "../type-guards";
import {
  derivedPart,
  externalBlock,
  externalUnits,
  fieldOf,
  type Holder,
  holderAt,
  nestedParts,
} from "./content-blocks";
import { withoutEmbeddedBinary } from "./embedded-data";
import { jsonText } from "./guard";
import {
  attachments,
  fileUnit,
  REDACTED,
  type ScanPart,
  type ScanUnit,
  type ShieldContentKind,
  type ShieldFileReference,
  type Slots,
  slots,
  stringPart,
} from "./input-scan";
import {
  dataUrlMedia,
  distinctText,
  inlineDataText,
  inlineUrlText,
  isBinaryMedia,
  isDataUrl,
  isInlineData,
  namesDocument,
  pickName,
  urlName,
} from "./langchain-files";
import { isTextMedia, joined, list, str } from "./shared";

type Block = Record<string, unknown>;
type Where = Pick<ScanUnit, "index" | "commit" | "toolName">;

export interface CallNames {
  get(id: unknown): string | undefined;
}

/** Where blocks are read from. */
interface Scope {
  where: Where;
  names: CallNames;
  /** Whether the blocks are tool output. */
  tool: boolean;
  /** Whether LangChain may have rewritten a file block for tracing. */
  traced: boolean;
  depth: number;
}

/** The inline text of some blocks, and units checked on their own. */
export interface Found {
  parts: ScanPart[];
  units: ScanUnit[];
}

const MAX_DEPTH = 8;
const nothing = (): Found => ({ parts: [], units: [] });
const only = (parts: ScanPart[]): Found => ({ parts, units: [] });

function merge(into: Found, found: Found): Found {
  for (const part of found.parts) {
    into.parts.push(part);
  }
  for (const unit of found.units) {
    into.units.push(unit);
  }
  return into;
}

function child(holder: Holder, field: string): Holder {
  return {
    get: () => holder.get()[field] as Block,
    set: (next) => holder.set({ ...holder.get(), [field]: next }),
  };
}

/** Copy-on-write access to the array in `holder[field]`. */
function childrenOf(holder: Holder, field: string): Slots<unknown> {
  const target = slots<unknown>(list(holder.get()[field]));
  return {
    get: (i) => target.get(i),
    set: (i, next) => {
      target.set(i, next);
      holder.set({ ...holder.get(), [field]: target.value() });
    },
    value: () => target.value(),
  };
}

/** A block that may be replaced whole, after which edits inside it lapse. */
interface Slot extends Holder {
  replace(): void;
}

const RESPONSES_TYPES = new Set(["input_file", "input_text", "input_image"]);

/** The text block that stands in for a redacted one. */
function redactedBlock(block: Block): Block {
  // Responses tool output stays native only while every part is native.
  const type = RESPONSES_TYPES.has(String(block.type)) ? "input_text" : "text";
  return { type, text: REDACTED };
}

function slotOf(
  holder: Holder,
  outer: Holder = holder,
  replacement: (block: Block) => Block = redactedBlock
): Slot {
  let replaced = false;
  return {
    get: () => holder.get(),
    set: (next) => {
      if (!replaced) {
        holder.set(next);
      }
    },
    replace: () => {
      if (!replaced) {
        outer.set(replacement(holder.get()));
        replaced = true;
      }
    },
  };
}

const typeOf = (block: Block): string | undefined => str(block.type);

function wholePart(slot: Slot, text: string, partType?: string): ScanPart[] {
  const block = slot.get();
  return text
    ? [
        {
          text,
          part: block,
          partType: partType ?? typeOf(block),
          redact: () => slot.replace(),
        },
      ]
    : [];
}

const frozen = (parts: ScanPart[]): ScanPart[] =>
  parts.map(({ redact: _redact, ...part }) => part);

function unitOf(
  scope: Scope,
  kind: ShieldContentKind,
  parts: ScanPart[],
  extra: Partial<ScanUnit> = {}
): ScanUnit[] {
  return parts.length > 0
    ? [
        {
          ...scope.where,
          source: "tool",
          kind,
          history: true,
          parts,
          ...extra,
        },
      ]
    : [];
}

/** Text from outside the conversation: part of the tool output, or a unit. */
function externalFound(
  scope: Scope,
  parts: ScanPart[],
  units: ScanUnit[],
  kind: ShieldContentKind = "document"
): Found {
  return scope.tool
    ? { parts, units }
    : { parts: [], units: [...units, ...unitOf(scope, kind, parts)] };
}

/** Inline text of a file: part of the tool output, or a document of its own. */
const fileFound = (scope: Scope, parts: ScanPart[], units: ScanUnit[]): Found =>
  externalFound(scope, attachments(parts), units);

type Reference = Omit<ShieldFileReference, "part">;

function reference(
  slot: Slot,
  scope: Scope,
  ref: Reference,
  redact: () => void = () => slot.replace(),
  partType = typeOf(slot.get())
): ScanUnit[] {
  return fileUnit("", { ...ref, part: slot.get() }, redact, {
    ...scope.where,
    history: true,
    partType,
    kind: scope.tool ? "tool_result" : "document",
  });
}

/* Text */

const TEXT_TYPES = new Set(["text", "input_text", "output_text", "text_delta"]);

function isText(block: Block): boolean {
  return (
    typeof block.text === "string" &&
    (block.type === undefined || TEXT_TYPES.has(String(block.type)))
  );
}

function unwrap(block: unknown): unknown {
  let inner = block;
  for (
    let i = 0;
    i < MAX_DEPTH &&
    isRecord(inner) &&
    inner.type === "non_standard" &&
    isRecord(inner.value);
    i++
  ) {
    inner = inner.value;
  }
  return inner;
}

/** The text one element of message content shows as the message's own. */
export function inputBlockText(item: unknown): string {
  if (typeof item === "string") {
    return item;
  }
  const block = unwrap(item);
  return isRecord(block) && isText(block) ? (block.text as string) : "";
}

/* Files */

const first = (...values: unknown[]): string | undefined =>
  values.map(str).find(Boolean);

function mediaOf(block: Block): string | undefined {
  return first(
    block.mimeType,
    block.mime_type,
    block.mediaType,
    block.media_type
  );
}

/** The names a file block goes by, in the order providers look for them. */
function namesOf(block: Block): unknown[] {
  const meta = asRecord(block.metadata) ?? {};
  return [
    block.filename,
    meta.filename,
    meta.name,
    meta.title,
    block.fileName,
    block.name,
  ];
}

/** One part per distinct `title` or `context`, on the block or in its metadata. */
function labelParts(slot: Slot, fields = ["title", "context"]): ScanPart[] {
  const block = slot.get();
  const holders = [slot as Holder];
  for (const key of ["metadata", "extras"]) {
    if (asRecord(block[key])) {
      holders.push(child(slot, key));
    }
  }
  const byText = new Map<string, (() => void)[]>();
  for (const field of fields) {
    for (const holder of holders) {
      const text = str(holder.get()[field]);
      if (text) {
        const edits = byText.get(text) ?? [];
        edits.push(() => holder.set({ ...holder.get(), [field]: REDACTED }));
        byText.set(text, edits);
      }
    }
  }
  return [...byText].map(([text, edits]) => ({
    text,
    part: block,
    partType: typeOf(block),
    redact: () => {
      for (const edit of edits) {
        edit();
      }
    },
  }));
}

interface FileSources {
  texts: string[];
  url?: string;
  fileId?: string;
  mediaType?: string;
  filename?: string;
  /** A name that tells whether untyped data is text. */
  hint?: string;
  /** Whether the block holds any file content or reference. */
  present: boolean;
}

/** Adds a URL: its text when inline, else a reference. */
function addUrl(into: FileSources, value: unknown): void {
  const url = str(value);
  if (!url) {
    return;
  }
  into.present = true;
  const text = inlineUrlText(url, into.mediaType, into.hint ?? into.filename);
  if (text) {
    into.texts.push(text);
  } else {
    into.url ??= url;
  }
}

function addData(into: FileSources, data: unknown, raw = false): void {
  if (isInlineData(data)) {
    into.present = true;
    into.texts.push(
      inlineDataText(data, into.mediaType, into.hint ?? into.filename, raw)
    );
  }
}

function addId(into: FileSources, value: unknown): void {
  const id = str(value);
  if (id) {
    into.present = true;
    into.fileId ??= id;
  }
}

function addText(into: FileSources, value: unknown): void {
  if (typeof value === "string") {
    into.present = true;
    into.texts.push(value);
  }
}

function sourcesFound(
  slot: Slot,
  scope: Scope,
  sources: FileSources,
  labels: ScanPart[] = [],
  partType?: string
): Found {
  const { url, fileId, mediaType, filename } = sources;
  return fileFound(
    scope,
    [...labels, ...wholePart(slot, distinctText(sources.texts), partType)],
    reference(
      slot,
      scope,
      { url, fileId, filename, mediaType },
      undefined,
      partType
    )
  );
}

/** A standard `file` or `text-plain` block, a 0.3 data block, or OpenAI's. */
function fileSources(block: Block): FileSources {
  const native = asRecord(block.file) ?? {};
  const names = [native.filename, ...namesOf(block)];
  const sources: FileSources = {
    texts: [],
    present: false,
    mediaType:
      mediaOf(block) ??
      (block.type === "text-plain" ? "text/plain" : undefined),
    filename: first(...names),
    // The MCP adapter keeps an embedded resource's URI in metadata.
    hint: pickName(...names, urlName(asRecord(block.metadata)?.uri)),
  };
  addText(sources, block.text);
  // LangChain's translators put raw text in `data` for some documents.
  addData(sources, block.data, true);
  addData(sources, block.base64);
  addData(sources, native.file_data);
  addData(sources, native.data);
  addUrl(sources, block.url);
  addId(sources, first(block.fileId, block.file_id, native.file_id));
  if (block.source_type === "id") {
    addId(sources, block.id);
  }
  return sources;
}

function readFile(slot: Slot, scope: Scope): Found | undefined {
  const sources = fileSources(slot.get());
  const labels = labelParts(slot);
  if (sources.present) {
    return sourcesFound(slot, scope, sources, labels);
  }
  // A `file` without content is ordinary data in tool output.
  return scope.tool ? undefined : fileFound(scope, labels, []);
}

/** OpenAI Responses `input_file`. */
function readInputFile(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  const sources: FileSources = {
    texts: [],
    present: false,
    filename: str(block.filename),
  };
  addData(sources, block.file_data);
  addUrl(sources, block.file_url);
  addId(sources, block.file_id);
  return sources.present ? sourcesFound(slot, scope, sources) : undefined;
}

/** Mistral `document_url`. */
function readDocumentUrl(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  const sources: FileSources = {
    texts: [],
    present: false,
    filename: first(block.document_name, block.documentName),
  };
  addUrl(sources, first(block.document_url, block.documentUrl));
  return sources.present ? sourcesFound(slot, scope, sources) : undefined;
}

/** Media of any kind, as Gemini takes it. Images, audio, and video are skipped. */
function readAnyMedia(
  slot: Slot,
  scope: Scope,
  media: { data?: unknown; url?: unknown; mediaType?: string; name?: string },
  partType: string
): Found | undefined {
  if (!(isInlineData(media.data) || str(media.url))) {
    return;
  }
  const mediaType = media.mediaType ?? dataUrlMedia(media.url);
  if (isBinaryMedia(mediaType, media.name ?? urlName(media.url))) {
    return nothing();
  }
  const sources: FileSources = {
    texts: [],
    present: false,
    mediaType,
    filename: media.name,
  };
  addData(sources, media.data);
  addUrl(sources, media.url);
  return sourcesFound(slot, scope, sources, [], partType);
}

function readGeminiPart(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  const blob = asRecord(block.inlineData);
  if (blob) {
    return readAnyMedia(
      slot,
      scope,
      {
        data: blob.data,
        mediaType: mediaOf(blob),
        name: str(blob.displayName),
      },
      "inlineData"
    );
  }
  const file = asRecord(block.fileData);
  return file
    ? readAnyMedia(
        slot,
        scope,
        {
          url: file.fileUri,
          mediaType: mediaOf(file),
          name: str(file.displayName),
        },
        "fileData"
      )
    : undefined;
}

/* Media */

const MEDIA_FIELDS = [
  "data",
  "base64",
  "url",
  "uri",
  "fileId",
  "file_id",
  "image_url",
  "imageUrl",
  "video_url",
  "audio_url",
  "input_audio",
  "inputAudio",
];
const MEDIA_OBJECTS = [
  "source",
  "image",
  "image_url",
  "imageUrl",
  "video",
  "video_url",
  "audio",
  "audio_url",
  "input_audio",
  "inlineData",
  "fileData",
];

function hasMedia(block: Block): boolean {
  return (
    MEDIA_FIELDS.some((key) => isInlineData(block[key])) ||
    MEDIA_OBJECTS.some((key) => asRecord(block[key]) !== undefined) ||
    (block.source_type === "id" && str(block.id) !== undefined)
  );
}

function mediaUrl(block: Block): string | undefined {
  const image = block.image_url ?? block.imageUrl;
  return first(
    image,
    asRecord(image)?.url,
    block.url,
    asRecord(block.source)?.url
  );
}

/** Whether `block` has exactly the shape LangChain gives a traced 0.3 block. */
function looksTraced(block: Block): boolean {
  const image = asRecord(block.image_url);
  return (
    block.type === "image_url" &&
    image !== undefined &&
    Object.keys(block).length === 2 &&
    Object.keys(image).length === 1 &&
    typeof image.url === "string"
  );
}

function declaredText(data: unknown, mediaType: string | undefined): string {
  return isTextMedia(mediaType) ? inlineDataText(data, mediaType) : "";
}

/**
 * An image, audio, or video block. Only content declared as text is read:
 * Gemini forwards it, and LangChain shows callbacks 0.3 file blocks as
 * `image_url`.
 */
function readMedia(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  if (!hasMedia(block)) {
    return;
  }
  const source = asRecord(block.source) ?? {};
  const url = mediaUrl(block);
  const text = distinctText([
    declaredText(block.data ?? block.base64, mediaOf(block)),
    declaredText(source.data, mediaOf(source)),
    declaredText(url, dataUrlMedia(url)),
  ]);
  const traced =
    scope.traced && looksTraced(block) && !isDataUrl(url) && namesDocument(url);
  return fileFound(
    scope,
    wholePart(slot, text),
    traced ? reference(slot, scope, { url, filename: urlName(url) }) : []
  );
}

/* Documents */

const ANTHROPIC_SOURCES = new Set(["text", "content", "base64", "url", "file"]);

function readAnthropicDocument(slot: Slot, scope: Scope, source: Block): Found {
  const block = slot.get();
  const ref: Reference = {
    url: source.type === "url" ? str(source.url) : undefined,
    fileId: source.type === "file" ? str(source.file_id) : undefined,
    filename: str(block.title),
  };
  // Keeping the document keeps later citations' indexes valid.
  const redact = (): void =>
    slot.set({
      ...slot.get(),
      source: { type: "text", media_type: "text/plain", data: REDACTED },
    });
  return fileFound(
    scope,
    nestedParts(slot),
    reference(slot, scope, ref, redact)
  );
}

/** Bedrock Converse `document`. */
function readBedrockDocument(slot: Slot, scope: Scope, doc: Block): Found {
  const source = asRecord(doc.source) ?? {};
  const format = str(doc.format);
  const sources: FileSources = {
    texts: [],
    present: true,
    mediaType: format?.includes("/") ? format : undefined,
    filename: str(doc.name),
    hint: format ? `document.${format}` : undefined,
  };
  addText(sources, source.text);
  addText(
    sources,
    joined(list(source.content).map(inputBlockText)) || undefined
  );
  addData(sources, source.bytes);
  addUrl(sources, asRecord(source.s3Location)?.uri);
  const labels = fieldOf(child(slot, "document"), "context", "document");
  return sourcesFound(slot, scope, sources, labels);
}

function readDocument(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  const source = asRecord(block.source);
  if (source && ANTHROPIC_SOURCES.has(String(source.type))) {
    return readAnthropicDocument(slot, scope, source);
  }
  const doc = asRecord(block.document);
  if (doc && asRecord(doc.source)) {
    return readBedrockDocument(slot, scope, doc);
  }
  if (doc && isRecord(doc.data)) {
    // Groq's JSON document part.
    const parts = derivedPart(
      child(slot, "document"),
      jsonText(doc.data),
      (current) => ({ ...current, data: { content: REDACTED } }),
      "document"
    );
    return externalFound(scope, parts, []);
  }
  // Gemini Interactions documents.
  const sources: FileSources = {
    texts: [],
    present: false,
    mediaType: mediaOf(block),
    filename: first(...namesOf(block)),
  };
  if (sources.mediaType) {
    addData(sources, block.data);
    addUrl(sources, block.uri);
  }
  if (sources.present) {
    return sourcesFound(slot, scope, sources, labelParts(slot));
  }
  return scope.tool
    ? undefined
    : { parts: [], units: sharedUnits(slot, scope) };
}

/** An MCP embedded resource, or Mistral's `resource` chunk. */
function readResource(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  const inner = asRecord(block.resource);
  const content = asRecord(block.content);
  const sources: FileSources = { texts: [], present: false };
  if (inner) {
    sources.mediaType = mediaOf(inner);
    sources.hint = urlName(inner.uri);
    addText(sources, inner.text);
    addData(sources, inner.blob);
  } else if (content && isText(content)) {
    addText(sources, content.text);
  } else if (content && hasMedia(content)) {
    sources.present = true;
  }
  return sources.present ? sourcesFound(slot, scope, sources) : undefined;
}

/** An MCP resource link. */
function readResourceLink(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  const url = str(block.uri);
  if (!url) {
    return;
  }
  const mediaType = mediaOf(block);
  const filename = str(block.name);
  const sources: FileSources = {
    texts: [],
    present: true,
    mediaType,
    filename,
  };
  if (!isBinaryMedia(mediaType, filename ?? urlName(url))) {
    addUrl(sources, url);
  }
  return sourcesFound(
    slot,
    scope,
    sources,
    labelParts(slot, ["title", "description"])
  );
}

function readSearchResult(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  if (scope.tool && !Array.isArray(block.content)) {
    return;
  }
  return externalFound(scope, nestedParts(slot), [], "search_result");
}

/* Tool results */

function inner(scope: Scope, toolName: string | undefined): Scope {
  return {
    ...scope,
    where: { ...scope.where, toolName: toolName ?? scope.where.toolName },
    tool: true,
    traced: false,
    depth: scope.depth + 1,
  };
}

/** Content of a tool result: a string, blocks, or any other value as JSON. */
function readOutput(holder: Holder, field: string, scope: Scope): Found {
  const value = holder.get()[field];
  if (typeof value === "string") {
    return only(fieldOf(holder, field));
  }
  if (Array.isArray(value)) {
    return readItems(childrenOf(holder, field), scope);
  }
  return only(
    derivedPart(holder, jsonText(value), (current) => ({
      ...current,
      [field]: REDACTED,
    }))
  );
}

/** Tool output found in `scope`: inline in outer tool output, else a unit. */
function resultFound(scope: Scope, outer: Scope, found: Found): Found {
  return outer.tool
    ? found
    : {
        parts: [],
        units: [...unitOf(scope, "tool_result", found.parts), ...found.units],
      };
}

/** Parts that can't be rewritten, in a unit of their own so others still can. */
function fixedResult(scope: Scope, parts: ScanPart[]): Found {
  return {
    parts: [],
    units: unitOf(scope, "tool_result", frozen(parts), { history: false }),
  };
}

/**
 * A `tool_result` block. Its content is read here and not through
 * `externalUnits`, so each referenced file in it is loaded once.
 */
function readToolResult(slot: Slot, scope: Scope): Found {
  const nested = inner(scope, scope.names.get(slot.get().tool_use_id));
  return resultFound(nested, scope, readOutput(slot, "content", nested));
}

/** Gemini `functionResponse`. */
function readFunctionResponse(slot: Slot, scope: Scope): Found | undefined {
  const response = asRecord(slot.get().functionResponse);
  if (!response) {
    return;
  }
  const nested = inner(scope, str(response.name));
  const holder = child(slot, "functionResponse");
  const found = only(
    derivedPart(
      holder,
      jsonText(response.response),
      (current) => ({ ...current, response: { output: REDACTED } }),
      "functionResponse"
    )
  );
  const parts = childrenOf(holder, "parts");
  for (const [i, part] of parts.value().entries()) {
    if (isRecord(part)) {
      // Gemini takes only file parts here.
      const blob = slotOf(holderAt(parts, i), undefined, () => ({
        inlineData: { mimeType: "text/plain", data: btoa(REDACTED) },
      }));
      merge(found, readGeminiPart(blob, nested) ?? nothing());
    }
  }
  return resultFound(nested, scope, found);
}

/** A result a provider's own tool produced. It is checked, never rewritten. */
function readServerResult(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  if (block.output === undefined) {
    return;
  }
  const nested = inner(
    scope,
    str(block.name) ?? scope.names.get(block.toolCallId)
  );
  const found = readOutput(slot, "output", nested);
  return merge(fixedResult(nested, found.parts), {
    parts: [],
    units: found.units.map((unit) => ({
      ...unit,
      history: false,
      parts: frozen(unit.parts),
    })),
  });
}

/* Everything else */

/** Blocks without text to check, and the fields that identify them. */
const OPAQUE = new Map<string, readonly string[]>([
  ["reasoning", ["reasoning", "summary", "encrypted_content", "signature"]],
  ["thinking", ["thinking", "signature"]],
  ["redacted_thinking", ["data"]],
  [
    "reasoning_content",
    ["reasoningText", "redactedContent", "reasoningContent"],
  ],
  ["thought", ["signature", "summary"]],
  ["tool_reference", ["tool_name"]],
  ["cache_point", ["cachePoint"]],
  ["cachePoint", ["cachePoint"]],
]);

const OPAQUE_UNTYPED = ["cachePoint", "reasoningContent"];

const isOpaque = (block: Block, fields: readonly string[]): boolean =>
  fields.some((key) => block[key] != null);

/** Structured blocks a provider requires in their own shape. */
const FIXED_TYPES = new Set([
  "browser_state",
  "mcp_call",
  "mcp_list_tools",
  "file_search_call",
  "web_search_call",
  "code_interpreter_call",
  "program_output",
  "compaction",
]);

const RE_SERVER_RESULT = /_tool_result$/;

/** Tool output in a shape Shield doesn't know, which providers send as JSON. */
function readUnknown(slot: Slot, scope: Scope): Found {
  const block = slot.get();
  if (!scope.tool) {
    return { parts: [], units: sharedUnits(slot, scope) };
  }
  const shared = externalBlock(slot);
  if (shared && !shared.rewritable && shared.parts.length > 0) {
    return fixedResult(scope, shared.parts);
  }
  const type = typeOf(block) ?? "";
  const { type: _type, ...rest } = block;
  const text = jsonText(Array.isArray(block) ? block : rest);
  return FIXED_TYPES.has(type) || RE_SERVER_RESULT.test(type)
    ? fixedResult(scope, wholePart(slot, text))
    : only(wholePart(slot, text));
}

/** Units `content-blocks` finds in a block this module doesn't read itself. */
function sharedUnits(slot: Slot, scope: Scope): ScanUnit[] {
  if (scope.depth >= MAX_DEPTH) {
    return [];
  }
  const one: Slots<unknown> = {
    get: () => slot.get(),
    set: (_i, next) => slot.set(next as Block),
    value: () => [slot.get()],
  };
  return externalUnits(one, scope.names, scope.where);
}

type Reader = (slot: Slot, scope: Scope) => Found | undefined;

const READERS = new Map<string, Reader>([
  ["file", readFile],
  ["text-plain", readFile],
  ["input_file", readInputFile],
  ["document", readDocument],
  ["document_url", readDocumentUrl],
  ["resource", readResource],
  ["resource_link", readResourceLink],
  ["search_result", readSearchResult],
  ["tool_result", readToolResult],
  ["server_tool_call_result", readServerResult],
  ["functionResponse", readFunctionResponse],
  ["inlineData", readGeminiPart],
  ["fileData", readGeminiPart],
  [
    "media",
    (slot, scope) => {
      const block = slot.get();
      return readAnyMedia(
        slot,
        scope,
        {
          data: block.data,
          url: first(block.fileUri, block.url),
          mediaType: mediaOf(block),
          name: pickName(...namesOf(block), block.displayName),
        },
        "media"
      );
    },
  ],
]);

for (const type of [
  "image",
  "image_url",
  "input_image",
  "computer_screenshot",
  "audio",
  "audio_url",
  "input_audio",
  "video",
  "video_url",
]) {
  READERS.set(type, readMedia);
}

const RE_MIME = /^[a-z]+\/[\w.+-]+$/i;

function readUntyped(slot: Slot, scope: Scope): Found | undefined {
  const block = slot.get();
  if (isOpaque(block, OPAQUE_UNTYPED)) {
    return nothing();
  }
  return readGeminiPart(slot, scope) ?? readFunctionResponse(slot, scope);
}

function readTyped(slot: Slot, scope: Scope, type: string): Found | undefined {
  const block = slot.get();
  const opaque = OPAQUE.get(type);
  if (opaque) {
    return isOpaque(block, opaque) ? nothing() : undefined;
  }
  const reader = READERS.get(type);
  if (reader) {
    return reader(slot, scope);
  }
  // Gemini also takes the media type as the block's type.
  return RE_MIME.test(type) && typeof block.data === "string"
    ? readAnyMedia(slot, scope, { data: block.data, mediaType: type }, type)
    : undefined;
}

/** Fields in which records that merely look like blocks keep their prose. */
const PROSE_FIELDS = [
  "body",
  "content",
  "contents",
  "description",
  "message",
  "snippet",
  "summary",
  "caption",
  "value",
  "text",
  "title",
];

const PART_FIELDS = new Set([
  "text",
  "thoughtSignature",
  "thought_signature",
  "partMetadata",
  "mediaResolution",
]);

/**
 * Prose beside the payload of a known block in tool output. Providers that
 * send tool output as JSON pass `{ type: "file", url, content }` on whole.
 */
function withProse(slot: Slot, scope: Scope, found: Found): Found {
  if (!scope.tool) {
    return found;
  }
  const block = slot.get();
  const seen = new Set(found.parts.map((part) => part.text));
  const attached = found.parts.some((part) => part.attachment);
  // An untyped object with `text` is more often a record than a block.
  const keys =
    block.type === undefined
      ? Object.keys(block).filter((key) => !PART_FIELDS.has(key))
      : PROSE_FIELDS;
  const texts = keys
    .map((key) =>
      key === "content" && block.type === "resource" ? "" : jsonText(block[key])
    )
    .filter(
      (text) =>
        text &&
        !seen.has(text) &&
        !(attached && seen.has(withoutEmbeddedBinary(text)))
    );
  return merge(found, only(wholePart(slot, joined(texts))));
}

/** Readers of blocks that hold one piece of content. */
const LEAF_READERS = new Set<Reader>([
  readFile,
  readInputFile,
  readDocument,
  readDocumentUrl,
  readResource,
  readResourceLink,
  readMedia,
]);

function readBlock(holder: Holder, scope: Scope): Found {
  let target = holder;
  let depth = scope.depth;
  while (
    depth < MAX_DEPTH &&
    target.get().type === "non_standard" &&
    asRecord(target.get().value)
  ) {
    target = child(target, "value");
    depth++;
  }
  const slot = slotOf(target, holder);
  const block = slot.get();
  if (isText(block)) {
    return withProse(
      slot,
      scope,
      only(fieldOf(slot, "text", typeOf(block) ?? "text"))
    );
  }
  const at = depth === scope.depth ? scope : { ...scope, depth };
  if (depth >= MAX_DEPTH) {
    return readUnknown(slot, at);
  }
  const type = typeOf(block);
  const found =
    type === undefined ? readUntyped(slot, at) : readTyped(slot, at, type);
  if (!found) {
    return readUnknown(slot, at);
  }
  const reader = READERS.get(type ?? "");
  return reader && LEAF_READERS.has(reader)
    ? withProse(slot, at, found)
    : found;
}

function readItems(content: Slots<unknown>, scope: Scope): Found {
  const found = nothing();
  for (const [i, item] of content.value().entries()) {
    if (isRecord(item) && !ArrayBuffer.isView(item)) {
      merge(found, readBlock(holderAt(content, i), scope));
    } else if (typeof item === "string") {
      merge(
        found,
        only(stringPart(item, (text) => content.set(i, text), item, "text"))
      );
    }
  }
  return found;
}

const NO_NAMES: CallNames = { get: () => undefined };

/**
 * What the blocks of a message hold. `parts` is the message's own text;
 * `units` are files and tool results checked on their own.
 */
export function readContent(
  content: Slots<unknown>,
  options: {
    tool: boolean;
    where?: Where;
    names?: CallNames;
    traced?: boolean;
  }
): Found {
  return readItems(content, {
    where: options.where ?? {},
    names: options.names ?? NO_NAMES,
    tool: options.tool,
    traced: options.traced ?? false,
    depth: 0,
  });
}
