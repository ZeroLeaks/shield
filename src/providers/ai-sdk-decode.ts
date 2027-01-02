/**
 * Decodes inline file data the ways AI SDK 4 to 7 and their providers do.
 * Where those disagree, every plausible reading is returned.
 */

import { isTextMedia } from "./shared";

const words = (list: string): Set<string> => new Set(list.split(" "));

/** `application/` subtypes that hold text or code, with or without `x-`. */
const TEXT_SUBTYPES = words(
  "awk bash csh csv diff ecmascript graphql httpd-php httpd-php-source iif javascript json json5 jsonl json-seq latex markdown ndjson patch perl php powershell python rtf ruby rust scala sh shellscript sql subrip terraform tex toml tsv typescript www-form-urlencoded xhtml yaml yml"
);

const TEXT_EXTENSIONS = words(
  "asm bat bash c cc cfg cjs conf cpp cs css csv cxx def dic eml go h hh hpp htm html ics ifb iif in ini java js json jsonl jsx ksh kt list log markdown md mdx mht mhtml mime mjs ndjson nws php pl py rb rs rst rtf s sh sql srt swift tex text toml ts tsv tsx txt vcf vtt xhtml xml yaml yml"
);

const RE_STRUCTURED = /\+(json|xml|yaml)$/;
const RE_PREFIXED =
  /^application\/([\w.-]+\+)?(json|xml|yaml|x-yaml|javascript|x-ndjson|csv|markdown|x-sh|sql|toml)\b/;

/** The media type without parameters, in lower case. */
function essence(mediaType: string): string {
  return mediaType.split(";")[0].trim().toLowerCase();
}

/** Whether a media type names text. AI SDK 7 also accepts the bare `text`. */
export function isTextType(mediaType: string | undefined): boolean {
  if (!mediaType) {
    return false;
  }
  const type = essence(mediaType);
  const [top, subtype = ""] = type.split("/");
  if (top === "text" || type === "message/rfc822") {
    return true;
  }
  if (top === "application") {
    const name = subtype.startsWith("x-") ? subtype.slice(2) : subtype;
    if (
      TEXT_SUBTYPES.has(subtype) ||
      TEXT_SUBTYPES.has(name) ||
      RE_STRUCTURED.test(subtype) ||
      RE_PREFIXED.test(type)
    ) {
      return true;
    }
  }
  return isTextMedia(mediaType);
}

/** Whether a media type says nothing about the content. */
function isGenericType(mediaType: string | undefined): boolean {
  const type = mediaType ? essence(mediaType) : "";
  return (
    type === "" ||
    type === "*" ||
    type === "*/*" ||
    type === "application" ||
    type === "application/" ||
    type === "application/*" ||
    type === "application/octet-stream" ||
    type === "binary/octet-stream"
  );
}

function isTextName(filename: string | undefined): boolean {
  const name = filename?.trim().toLowerCase() ?? "";
  const dot = name.lastIndexOf(".");
  return dot !== -1 && TEXT_EXTENSIONS.has(name.slice(dot + 1));
}

/**
 * Whether a file holds text under any of the media types it may be read
 * with, or by its name when one of them is generic.
 */
export function isTextFile(
  mediaTypes: readonly (string | undefined)[],
  filename: string | undefined
): boolean {
  if (mediaTypes.some(isTextType)) {
    return true;
  }
  return (
    isTextName(filename) &&
    (mediaTypes.length === 0 || mediaTypes.some(isGenericType))
  );
}

const utf8 = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

const RE_DASH = /-/g;
const RE_UNDERSCORE = /_/g;

function strictBase64(data: string): Uint8Array | undefined {
  try {
    const binary = atob(data.replace(RE_DASH, "+").replace(RE_UNDERSCORE, "/"));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return undefined;
  }
}

const RE_NOT_BASE64 = /[^A-Za-z0-9+/_-]/g;

function cleanBase64(data: string): string {
  const clean = data.replace(RE_NOT_BASE64, "");
  const bytes = strictBase64(
    clean.length % 4 === 1 ? clean.slice(0, -1) : clean
  );
  return bytes ? utf8(bytes) : "";
}

/**
 * The text of base64. With `lenient`, data `atob` rejects is read as
 * lenient decoders do: up to the first padding, and skipping it.
 */
function base64Text(data: string, lenient: boolean): string {
  const bytes = strictBase64(data);
  if (bytes) {
    return utf8(bytes);
  }
  if (!lenient) {
    return "";
  }
  const end = data.indexOf("=");
  return end === -1
    ? cleanBase64(data)
    : distinct([cleanBase64(data.slice(0, end)), cleanBase64(data)]);
}

const isHex = (code: number): boolean =>
  (code >= 48 && code <= 57) ||
  (code >= 65 && code <= 70) ||
  (code >= 97 && code <= 102);

/** Percent-decoding that keeps malformed escapes, as `fetch` does. */
function percentDecode(data: string): string {
  if (!data.includes("%")) {
    return data;
  }
  const input = new TextEncoder().encode(data);
  const out = new Uint8Array(input.length);
  let length = 0;
  for (let i = 0; i < input.length; i++) {
    if (input[i] === 37 && isHex(input[i + 1]) && isHex(input[i + 2])) {
      out[length++] = Number.parseInt(
        String.fromCharCode(input[i + 1], input[i + 2]),
        16
      );
      i += 2;
    } else {
      out[length++] = input[i];
    }
  }
  return utf8(out.subarray(0, length));
}

/** The distinct texts joined, without those another one contains. */
export function distinct(texts: readonly string[]): string {
  const kept: string[] = [];
  for (const text of texts) {
    if (!text || kept.some((k) => k.includes(text))) {
      continue;
    }
    const inner = kept.findIndex((k) => text.includes(k));
    if (inner === -1) {
      kept.push(text);
    } else {
      kept[inner] = text;
    }
  }
  return kept.join("\n");
}

export function parseUrl(value: string): URL | undefined {
  // Every URL has a scheme, and base64 has no colon.
  if (!value.includes(":")) {
    return;
  }
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
}

export function isUrl(value: unknown): value is URL {
  return (
    value instanceof URL ||
    (typeof value === "object" &&
      value !== null &&
      Object.prototype.toString.call(value) === "[object URL]")
  );
}

/** The bytes of an `ArrayBuffer` or a view of one. */
export function bytesOf(value: unknown): Uint8Array | undefined {
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (
    value instanceof ArrayBuffer ||
    (typeof value === "object" &&
      value !== null &&
      Object.prototype.toString.call(value) === "[object ArrayBuffer]")
  ) {
    return new Uint8Array(value as ArrayBuffer);
  }
}

/** The text of base64 or bytes. */
export function inlineText(data: unknown): string {
  if (typeof data === "string") {
    return base64Text(data, true);
  }
  const bytes = bytesOf(data);
  return bytes ? utf8(bytes) : "";
}

interface DataUrl {
  mediaType: string;
  base64: boolean;
  /** Whether `base64` is the last parameter, as `fetch` requires. */
  endsInBase64: boolean;
  body: string;
}

function splitDataUrl(url: string): DataUrl | undefined {
  const comma = url.indexOf(",");
  if (comma === -1) {
    return;
  }
  const header = url.slice(0, comma);
  const [type, ...params] = header.split(";");
  const names = params.map((p) => p.trim().toLowerCase());
  return {
    // The AI SDK takes what follows the first colon.
    mediaType: type.split(":")[1] ?? "",
    base64: names.includes("base64"),
    endsInBase64: names.pop() === "base64",
    body: url.slice(comma + 1),
  };
}

const before = (text: string, mark: string): string => {
  const at = text.indexOf(mark);
  return at === -1 ? text : text.slice(0, at);
};

function readings(url: DataUrl): string[] {
  // The AI SDK reads the segment up to the next comma as base64, marked or not.
  const texts = [base64Text(before(url.body, ","), url.base64)];
  const fetched = before(url.body, "#");
  if (url.base64) {
    texts.push(
      base64Text(percentDecode(fetched), true),
      base64Text(percentDecode(url.body), false)
    );
  }
  // Consumers that follow the URL standard percent-decode the whole body.
  if (!url.endsInBase64) {
    texts.push(percentDecode(fetched));
    if (fetched !== url.body) {
      texts.push(percentDecode(url.body));
    }
  }
  return texts;
}

/** Whether `value` is a `data:` URL. */
export function isDataUrl(value: unknown): boolean {
  if (isUrl(value)) {
    return value.protocol === "data:";
  }
  return typeof value === "string" && parseUrl(value)?.protocol === "data:";
}

const RE_BREAKS = /[\t\n\r]/g;

/** Whether `value` may be a `data:` URL of a text type. Cheap for images. */
export function mayBeTextDataUrl(value: unknown): boolean {
  let raw: string;
  if (isUrl(value)) {
    raw = value.href;
  } else if (typeof value === "string" && value.includes(":")) {
    raw = value;
  } else {
    return false;
  }
  const comma = raw.indexOf(",");
  if (comma === -1) {
    return false;
  }
  const head = splitDataUrl(`${raw.slice(0, comma).replace(RE_BREAKS, "")},`);
  return head !== undefined && isTextType(head.mediaType) && isDataUrl(raw);
}

/**
 * Every plausible text of a `data:` URL whose own media type, or one of
 * `mediaTypes`, is text. Empty for anything else.
 */
export function dataUrlReadings(
  value: string | URL,
  mediaTypes: readonly (string | undefined)[],
  filename: string | undefined
): string {
  const raw = typeof value === "string" ? value : value.href;
  const url = typeof value === "string" ? parseUrl(value) : value;
  if (url?.protocol !== "data:") {
    return "";
  }
  const normalized = url.toString();
  // AI SDK 4 splits the URL of an attachment as given.
  const forms = raw === normalized ? [normalized] : [normalized, raw];
  return distinct(
    forms.flatMap((form) => {
      const parsed = splitDataUrl(form);
      return parsed && isTextFile([parsed.mediaType, ...mediaTypes], filename)
        ? readings(parsed)
        : [];
    })
  );
}
