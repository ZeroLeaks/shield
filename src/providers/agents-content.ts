/**
 * Reads the text in what the OpenAI Agents SDK passes its guardrails: the
 * items of a run's input and whatever a function tool returned.
 */

import type { InjectionSource } from "../errors";
import { asRecord, isNonEmptyString, isRecord } from "../type-guards";
import { jsonText } from "./guard";
import {
  attachments,
  fileUnit,
  type ScanUnit,
  type ShieldFileLoader,
  type ShieldFileReference,
} from "./input-scan";
import {
  distinctText,
  inlineDataText,
  inlineUrlText,
  isBinaryMedia,
  isDataUrl,
  isInlineData,
  urlName,
} from "./langchain-files";
import { joined, list, resourceText, str } from "./shared";

type Item = Record<string, unknown>;
type Where = Pick<ScanUnit, "index" | "toolName">;

const TEXT_PARTS = new Set(["text", "input_text", "output_text"]);

/** Parts that carry media, and the fields that hold it: the SDK's and MCP's. */
const MEDIA_PARTS = new Map<string, readonly string[]>([
  ["image", ["image", "data"]],
  ["input_image", ["image"]],
  ["audio", ["audio", "data"]],
  ["computer_screenshot", ["data"]],
]);

/** Fields that describe a part rather than say something. */
const STRUCTURE_FIELDS = new Set([
  "type",
  "providerData",
  "_meta",
  "annotations",
  "detail",
  "format",
  "mimeType",
  "mediaType",
  "filename",
  "fileId",
  "fileUrl",
  "file_id",
  "file_url",
  "imageUrl",
  "image_url",
  "id",
  "url",
  "uri",
  "promptCacheBreakpoint",
  "prompt_cache_breakpoint",
]);

const RE_BASE64 = /^[A-Za-z0-9+/=]+$/;
const RE_HTTP = /^https?:\/\//i;

const isFilePart = (part: Item): boolean =>
  part.type === "file" || part.type === "input_file";

function isTextPart(part: Item): part is Item & { text: string } {
  return TEXT_PARTS.has(String(part.type)) && typeof part.text === "string";
}

function mediaFields(part: Item): readonly string[] | undefined {
  const fields =
    typeof part.type === "string" ? MEDIA_PARTS.get(part.type) : undefined;
  return fields?.some((field) => field in part) ? fields : undefined;
}

function unit(
  text: string,
  source: InjectionSource,
  extra: Partial<ScanUnit> & { part?: unknown; partType?: string } = {}
): ScanUnit {
  const { part, partType, ...rest } = extra;
  return {
    source,
    kind: source === "user" ? "message" : "tool_result",
    ...rest,
    parts: text ? [{ text, part, partType }] : [],
  };
}

function fileOf(
  text: string,
  extra: Partial<ScanUnit> & { part?: unknown; partType?: string }
): ScanUnit {
  const found = unit(text, "tool", extra);
  return { ...found, parts: attachments(found.parts) };
}

interface FileRead {
  text: string;
  refs: ShieldFileReference[];
}

interface FileFields {
  part: Item;
  filename?: string;
  mediaType?: string;
  texts: string[];
  refs: ShieldFileReference[];
}

function addRef(
  into: FileFields,
  ref: { url?: string; fileId?: string }
): void {
  const { filename, mediaType, part } = into;
  const known = into.refs.some(
    (r) => r.url === ref.url && r.fileId === ref.fileId
  );
  if ((ref.url || ref.fileId) && !known) {
    into.refs.push({ ...ref, filename, mediaType, part });
  }
}

function addUrl(into: FileFields, value: unknown): void {
  const url = str(value)?.trim();
  if (!url) {
    return;
  }
  const text = inlineUrlText(url, into.mediaType, into.filename);
  if (text) {
    into.texts.push(text);
  } else {
    addRef(into, { url });
  }
}

function addData(into: FileFields, data: unknown, mediaType?: string): void {
  if (isInlineData(data)) {
    into.texts.push(
      inlineDataText(
        typeof data === "string" ? data.trim() : data,
        mediaType ?? into.mediaType,
        into.filename,
        true
      )
    );
  }
}

/** A string `file`: a data URL, base64, or a URL, as the SDK reads it. */
function addString(into: FileFields, value: string): void {
  const clean = value.trim();
  if (isDataUrl(clean)) {
    addUrl(into, clean);
  } else if (RE_BASE64.test(clean)) {
    addData(into, clean);
  } else if (
    RE_HTTP.test(clean) ||
    !inlineDataText(clean, into.mediaType, into.filename)
  ) {
    addUrl(into, clean);
  } else {
    // Base64 with line breaks or URL-safe characters.
    addData(into, clean);
  }
}

function addFileObject(into: FileFields, file: Item, fallback?: string): void {
  const mediaType = str(file.mediaType) ?? str(file.mimeType) ?? fallback;
  addData(into, file.data, mediaType);
  addData(into, file.file_data);
  addUrl(into, file.url);
  addRef(into, { fileId: str(file.id) });
  addRef(into, { fileId: str(file.fileId) });
  addRef(into, { fileId: str(file.file_id) });
}

/**
 * The inline text and references of a `file` or `input_file` part. The SDK
 * accepts several spellings and can send more than one of them, so every
 * field present is read.
 */
function readFile(part: Item): FileRead {
  const file = asRecord(part.file);
  const into: FileFields = {
    part,
    filename:
      str(file?.filename) ??
      str(part.filename) ??
      str(asRecord(part.providerData)?.filename),
    mediaType: str(part.mediaType) ?? str(part.mimeType),
    texts: [],
    refs: [],
  };
  // History replays `file` output without a media type as plain text.
  const fallback =
    part.type === "file" ? (into.mediaType ?? "text/plain") : into.mediaType;
  if (typeof part.file === "string") {
    addString(into, part.file);
  } else if (file) {
    addFileObject(into, file, fallback);
  }
  addData(into, part.fileData, fallback);
  addData(into, part.file_data);
  addData(into, part.data);
  addUrl(into, part.fileUrl);
  addUrl(into, part.file_url);
  addRef(into, { fileId: str(part.fileId) });
  addRef(into, { fileId: str(part.file_id) });
  if (part.type === "file" && !isNonEmptyString(part.file)) {
    addRef(into, { fileId: str(part.id) });
  }
  const mediaType = str(file?.mediaType) ?? into.mediaType;
  return {
    text: distinctText(into.texts),
    refs: into.refs.map((ref) => ({ ...ref, mediaType })),
  };
}

function refUnits(
  refs: ShieldFileReference[],
  where: Where,
  kind: "document" | "tool_result",
  partType: unknown
): ScanUnit[] {
  return refs.flatMap((ref) =>
    fileUnit("", ref, undefined, { ...where, kind, partType: str(partType) })
  );
}

function embeddedText(resource: unknown): string {
  const inner = asRecord(resource);
  return (
    resourceText(resource) ||
    (inner
      ? inlineDataText(inner.blob, inner.mimeType, urlName(inner.uri))
      : "")
  );
}

function linkRefs(part: Item): ShieldFileReference[] {
  const url = str(part.uri);
  const mediaType = str(part.mimeType);
  const filename = str(part.name);
  return url && !isBinaryMedia(mediaType, filename ?? urlName(url))
    ? [{ url, filename, mediaType, part }]
    : [];
}

interface PartRead {
  text: string;
  refs: ShieldFileReference[];
  /** Fields `text` and `refs` account for, or that hold binary data. */
  read: readonly string[];
}

const FILE_FIELDS = [
  "file",
  "fileData",
  "fileUrl",
  "fileId",
  "file_data",
  "file_url",
  "file_id",
];

/** `id` names a file only in replayed history. */
function hasFileField(part: Item, replayed: boolean): boolean {
  return (
    FILE_FIELDS.some((key) => key in part) ||
    (replayed && part.type === "file" && isNonEmptyString(part.id))
  );
}

/** What a content part holds, or `undefined` for anything else. */
function readPart(part: Item, replayed: boolean): PartRead | undefined {
  if (isTextPart(part)) {
    return { text: part.text, refs: [], read: ["text"] };
  }
  if (part.type === "resource") {
    return { text: embeddedText(part.resource), refs: [], read: ["resource"] };
  }
  if (part.type === "resource_link") {
    return {
      text: joined([part.title, part.description].filter(isNonEmptyString)),
      refs: linkRefs(part),
      read: ["title", "description", "name", "icons"],
    };
  }
  if (isFilePart(part) && hasFileField(part, replayed)) {
    return {
      ...readFile(part),
      read: ["file", "fileData", "file_data", "data"],
    };
  }
  const media = mediaFields(part);
  return media ? { text: "", refs: [], read: media } : undefined;
}

/** The strings of the fields of `value` that nothing read. */
function leftover(value: unknown, read: readonly string[]): string {
  const record = asRecord(value);
  if (!record) {
    return "";
  }
  return joined(
    Object.entries(record)
      .filter(([key]) => !(read.includes(key) || STRUCTURE_FIELDS.has(key)))
      .map(([, field]) => jsonText(field))
  );
}

/** A string `file` that is neither data nor a URL is plain text here. */
function looseFileText(file: unknown): string {
  const value = str(file)?.trim() ?? "";
  return isDataUrl(value) || RE_BASE64.test(value) || RE_HTTP.test(value)
    ? ""
    : value;
}

function partLeftover(part: Item, read: readonly string[]): string {
  const own = leftover(part, read);
  if (isFilePart(part)) {
    return joined([
      own,
      looseFileText(part.file),
      leftover(part.file, ["data", "file_data"]),
    ]);
  }
  return part.type === "resource"
    ? joined([own, leftover(part.resource, ["text", "blob"])])
    : own;
}

const hasBytes = (value: unknown): boolean =>
  isNonEmptyString(value) || (value instanceof Uint8Array && value.length > 0);

const hasInline = (value: Item, data: unknown): boolean =>
  hasBytes(data) &&
  isNonEmptyString(value.mediaType) &&
  isNonEmptyString(value.filename);

function acceptsFileObject(file: Item | undefined): boolean {
  if (!file) {
    return false;
  }
  return file.data === undefined
    ? [file.url, file.id, file.fileId].some(isNonEmptyString)
    : hasInline(file, file.data);
}

function acceptsImage(part: Item): boolean {
  const image = asRecord(part.image);
  return (
    [part.image, part.imageUrl, part.fileId].some(isNonEmptyString) ||
    hasBytes(part.data) ||
    (image !== undefined &&
      ([image.url, image.fileId, image.id].some(isNonEmptyString) ||
        hasBytes(image.data)))
  );
}

/** Whether the SDK sends `part` as structured content. */
function isStructured(part: unknown): boolean {
  if (!isRecord(part)) {
    return false;
  }
  switch (part.type) {
    case "text":
      return typeof part.text === "string";
    case "image":
      return acceptsImage(part);
    case "file":
      if (
        isNonEmptyString(part.file) ||
        acceptsFileObject(asRecord(part.file))
      ) {
        return true;
      }
      return hasBytes(part.fileData)
        ? hasInline(part, part.fileData)
        : [part.fileUrl, part.fileId].some(isNonEmptyString);
    default:
      return false;
  }
}

function sendsStructured(output: unknown): boolean {
  return Array.isArray(output)
    ? output.length > 0 && output.every(isStructured)
    : isStructured(output);
}

interface OutputRead {
  text: string;
  files: ScanUnit[];
}

/**
 * How an output reaches the model. `structured`: as content parts.
 * `serialized`: as JSON, so fields beside a part's own count too.
 * `replayed`: as an item of a later run's input.
 */
type Delivery = "structured" | "serialized" | "replayed";

/**
 * What a tool output holds: a string, a content part or MCP content block,
 * a list of those, or the string values of anything else. Inline text files
 * are read; images, other files, and audio are not.
 */
function readOutput(
  output: unknown,
  where: Where,
  delivery: Delivery
): OutputRead {
  const texts: string[] = [];
  const files: ScanUnit[] = [];
  for (const item of Array.isArray(output) ? output : [output]) {
    const part = isRecord(item)
      ? readPart(item, delivery === "replayed")
      : undefined;
    if (!(part && isRecord(item))) {
      texts.push(typeof item === "string" ? item : jsonText(item));
      continue;
    }
    // Without `file`, earlier versions read the part whole as JSON.
    const attached =
      isFilePart(item) &&
      part.text !== "" &&
      (delivery === "structured" || "file" in item);
    if (attached) {
      files.push(
        fileOf(part.text, { ...where, part: item, partType: str(item.type) })
      );
    } else {
      texts.push(part.text);
    }
    if (delivery === "serialized") {
      texts.push(partLeftover(item, part.read));
    }
    files.push(...refUnits(part.refs, where, "tool_result", item.type));
  }
  return { text: joined(texts), files };
}

/** The units for what a function tool returned. */
export function toolOutputUnits(
  output: unknown,
  toolName?: string
): ScanUnit[] {
  const { text, files } = readOutput(
    output,
    { toolName },
    sendsStructured(output) ? "structured" : "serialized"
  );
  return [unit(text, "tool", { toolName, part: output }), ...files];
}

/** Text of a user message's content: a string, or its text parts. */
function contentText(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  return joined(
    list(content).map((part) =>
      isRecord(part) && isTextPart(part) ? part.text : ""
    )
  );
}

function userUnits(item: Item, index: number): ScanUnit[] {
  const units = [
    unit(contentText(item.content), "user", { index, part: item }),
  ];
  for (const part of list(item.content)) {
    if (isRecord(part) && isFilePart(part)) {
      const { text, refs } = readFile(part);
      units.push(
        fileOf(text, {
          kind: "document",
          index,
          part,
          partType: str(part.type),
        }),
        ...refUnits(refs, { index }, "document", part.type)
      );
    }
  }
  return units;
}

const field = (value: unknown, ...keys: string[]): string => {
  const record = asRecord(value);
  return record ? joined(keys.map((key) => jsonText(record[key]))) : "";
};

const eachField = (value: unknown, ...keys: string[]): string =>
  joined(list(value).map((entry) => field(entry, ...keys)));

function errorText(error: unknown): string {
  return typeof error === "string" ? error : field(error, "content", "message");
}

/** Results of hosted tools, which the SDK keeps in `providerData` and replays. */
function hostedText(item: Item): string {
  const data = asRecord(item.providerData) ?? {};
  const output = str(item.output) ?? "";
  switch (str(data.type) ?? item.name) {
    case "mcp_call":
      return distinctText([
        output,
        str(data.output) ?? "",
        errorText(data.error),
      ]);
    case "file_search_call":
    case "file_search":
      return joined([output, eachField(data.results, "text", "attributes")]);
    case "web_search_call":
    case "web_search":
      return joined([
        output,
        eachField(data.results, "title", "snippet", "text"),
      ]);
    case "code_interpreter_call":
    case "code_interpreter":
      return joined([output, eachField(data.outputs ?? data.results, "logs")]);
    default:
      return output;
  }
}

const OUTPUT_ITEMS = new Set([
  "function_call_result",
  "function_call_output",
  "custom_tool_call_output",
  "local_shell_call_output",
]);

/** Text of a tool result item in the input list. Empty for any other item. */
function toolItemText(item: Item): string {
  switch (item.type) {
    case "shell_call_output":
      return joined(
        list(item.output).map((out) =>
          isRecord(out)
            ? joined([out.stdout, out.stderr].filter(isNonEmptyString))
            : ""
        )
      );
    case "program_output":
      return str(item.output) ?? str(item.result) ?? "";
    case "apply_patch_call_output":
      return typeof item.output === "string" ? item.output : "";
    case "hosted_tool_call":
      return hostedText(item);
    default:
      return "";
  }
}

function toolItemUnits(
  item: Item,
  index: number,
  names: Map<string, string>
): ScanUnit[] {
  // The SDK replays an `unknown` item's provider data as it is.
  const inner =
    (item.type === "unknown" && asRecord(item.providerData)) || item;
  const callId = str(inner.callId) ?? str(inner.call_id) ?? "";
  const toolName = str(inner.name) ?? names.get(callId);
  const type = String(inner.type);
  let read: OutputRead = { text: toolItemText(inner), files: [] };
  if (OUTPUT_ITEMS.has(type)) {
    read = readOutput(inner.output, { index, toolName }, "replayed");
  } else if (inner !== item) {
    read.text ||= hostedText({ providerData: inner, output: inner.output });
  }
  const extra = { index, part: item, partType: str(item.type), toolName };
  return [
    ...(read.text ? [unit(read.text, "tool", extra)] : []),
    ...read.files,
  ];
}

/** The text in a run's input to check, and where it came from. */
export function inputUnits(input: unknown): ScanUnit[] {
  if (typeof input === "string") {
    return [unit(input, "user", { part: input })];
  }
  const units: ScanUnit[] = [];
  const names = new Map<string, string>();
  for (const [index, item] of list(input).entries()) {
    if (!isRecord(item)) {
      continue;
    }
    const inner =
      (item.type === "unknown" && asRecord(item.providerData)) || item;
    if (inner.role === "user") {
      units.push(...userUnits(inner, index));
      continue;
    }
    const callId = str(inner.callId) ?? str(inner.call_id);
    const name = str(inner.name);
    if (callId && name) {
      names.set(callId, name);
    }
    units.push(...toolItemUnits(item, index, names));
  }
  return units;
}

/** `units` with the text `load` supplies for each referenced file. */
export async function withFileText(
  units: ScanUnit[],
  load: ShieldFileLoader | undefined
): Promise<ScanUnit[]> {
  if (!load) {
    return units;
  }
  const loaded: ScanUnit[] = [];
  for (const { file, ...rest } of units) {
    const text = file ? await load(file) : undefined;
    loaded.push(
      file && typeof text === "string" && text
        ? { ...rest, parts: [{ ...rest.parts[0], part: file.part, text }] }
        : rest
    );
  }
  return loaded;
}
