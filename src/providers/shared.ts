import { type HardenOptions, harden } from "../harden";
import { isRecord } from "../type-guards";

/**
 * `items` with their text joined into the first item that has text, and
 * hardened. The other text items are dropped; every other item stays where
 * it was. Returns `items` itself when none has text.
 */
export function hardenTextItems<T>(
  items: readonly T[],
  textOf: (item: T) => string,
  withText: (item: T, text: string) => T,
  options: HardenOptions
): T[] {
  const text = items.map(textOf).filter(Boolean).join("\n");
  if (!text) {
    return [...items];
  }
  const hardened = harden(text, options);
  const out: T[] = [];
  let placed = false;
  for (const item of items) {
    if (!textOf(item)) {
      out.push(item);
    } else if (!placed) {
      out.push(withText(item, hardened));
      placed = true;
    }
  }
  return out;
}

/**
 * Wraps `target` so the given properties read as `overrides`. Every other
 * property reads from `target`, with methods bound to it, so SDK classes that
 * keep state in private fields still work.
 */
export function withOverrides<T extends object>(
  target: T,
  overrides: Record<string, unknown>
): T {
  const bound = new WeakMap<object, unknown>();
  const keys = new Set(Object.keys(overrides));
  const has = (key: PropertyKey): key is string =>
    typeof key === "string" && keys.has(key);
  return new Proxy(target, {
    get(object, key) {
      if (has(key)) {
        return overrides[key];
      }
      const value: unknown = Reflect.get(object, key, object);
      if (typeof value !== "function") {
        return value;
      }
      let method = bound.get(value);
      if (!method) {
        method = value.bind(object);
        bound.set(value, method);
      }
      return method;
    },
    has(object, key) {
      return has(key) || Reflect.has(object, key);
    },
  });
}

interface ContentPart {
  type: string;
  text?: string;
}

/** Extract text from message content (string or array of text/image parts). */
export function extractOpenAIContentText(
  content: string | ContentPart[] | null | undefined
): string {
  if (typeof content === "string") {
    return content;
  }
  if (!Array.isArray(content)) {
    return "";
  }
  return content
    .filter(
      (p): p is ContentPart & { text: string } =>
        p.type === "text" && typeof p.text === "string"
    )
    .map((p) => p.text)
    .join(" ");
}

export function joined(texts: string[]): string {
  return texts.filter(Boolean).join("\n");
}

export const list = (value: unknown): unknown[] =>
  Array.isArray(value) ? value : [];

export function resourceText(resource: unknown): string {
  if (!isRecord(resource)) {
    return "";
  }
  return typeof resource.text === "string"
    ? resource.text
    : decodeTextBlob(resource.blob, resource.mimeType);
}

const words = (list: string): Set<string> => new Set(list.split(" "));

const RE_TEXT_MEDIA =
  /^(text\/|application\/([\w.-]+\+)?(json|xml|yaml|x-yaml|javascript|x-ndjson|csv|markdown|x-sh|sql|toml)\b)/i;
const RE_TEXT_SUFFIX = /\+(json|xml|yaml|json-seq)$/;

/** `application/` subtypes that hold text or code, without an `x-` prefix. */
const TEXT_SUBTYPES = words(
  "awk bash csh dart diff ecmascript edn geojson graphql hcl httpd-php httpd-php-source iif ini java json5 jsonl jsonlines json-seq jwt latex lua mbox ndjson patch perl php powershell properties python rtf ruby rust sass scala scss sh shellscript sql srt subrip tcl terraform tex toml tsv typescript uri-list vue xhtml yaml"
);

const TEXT_EXTENSIONS = words(
  "adoc asm astro awk bash bat c cc cfg cjs clj cmake conf cpp cs css csv cts cxx dart def dic diff dockerfile edn elm eml env erb ex exs go gql gradle graphql groovy h hcl hh hpp hs htm html ics ifb iif in ini ipynb jade java jl js json json5 jsonl jsx ksh kt kts less liquid list log lua m markdown mdx md mht mhtml mime mjs mts n3 ndjson nim nws org patch php pl pm properties proto ps1 pug py r rb rs rst rtf s sass scala scss sh sol sql srt svelte swift tcl tex text tf toml ts tsv tsx ttl twig txt vbs vcf vue vtt xml xhtml yaml yml zig zsh"
);

const RE_BINARY_MEDIA =
  /^((image|audio|video|font)(\/|$)|application\/(x-)?(pdf|zip|gzip|tar|gtar|7z-compressed|rar|bzip2?|xz|zstd|lz4|compress|msword|wasm|java-archive|java-vm|msdownload|executable|mach-binary|dosexec|sharedlib|iso9660-image|sqlite3?|vnd\.sqlite3|epub\+zip|vnd\.(ms-|openxmlformats-|oasis\.opendocument|apple\.|google-apps\.|rar|adobe\.|android\.package-archive|amazon\.ebook)|ogg|cbor|msgpack|bson|pkcs|x509|font|woff|iwork|vnd\.comicbook))/;

type MediaKind = "text" | "binary" | "unknown";

/** Accepted as source code, but also used for encoded binary messages. */
const AMBIGUOUS_MEDIA = words("application/x-protobuf application/protobuf");

/** The lowercase `type/subtype` of a media type, without parameters. */
function essence(mediaType: unknown): string {
  return typeof mediaType === "string"
    ? mediaType.split(";")[0].trim().toLowerCase()
    : "";
}

function isTextEssence(type: string): boolean {
  if (type === "text" || RE_TEXT_MEDIA.test(type)) {
    return true;
  }
  if (type.startsWith("message/")) {
    return true;
  }
  if (!type.startsWith("application/")) {
    return false;
  }
  const subtype = type.slice("application/".length);
  return (
    RE_TEXT_SUFFIX.test(subtype) ||
    TEXT_SUBTYPES.has(subtype) ||
    (subtype.startsWith("x-") && TEXT_SUBTYPES.has(subtype.slice(2)))
  );
}

/**
 * Whether `mediaType` names text or code, such as `text/csv`, the bare
 * `text`, `application/json`, or `message/rfc822`.
 */
export function isTextMedia(mediaType: unknown): boolean {
  const type = essence(mediaType);
  return isTextEssence(type) || AMBIGUOUS_MEDIA.has(type);
}

function mediaKind(type: string): MediaKind {
  if (isTextEssence(type)) {
    return "text";
  }
  return RE_BINARY_MEDIA.test(type) ? "binary" : "unknown";
}

/** Whether a file name has the extension of a text or code file. */
export function isTextName(filename: unknown): boolean {
  if (typeof filename !== "string") {
    return false;
  }
  const name = filename.trim().toLowerCase();
  const dot = name.lastIndexOf(".");
  return dot !== -1 && TEXT_EXTENSIONS.has(name.slice(dot + 1));
}

/** Whether a file holds text, by its media type or, without one, its name. */
export function isTextFile(mediaType: unknown, filename: unknown): boolean {
  if (isTextEssence(essence(mediaType))) {
    return true;
  }
  const unknownType =
    typeof mediaType !== "string" ||
    !mediaType ||
    mediaType === "application/octet-stream";
  return unknownType && isTextName(filename);
}

/**
 * How to read a file that `types` and `filename` describe. Any text type
 * wins. A file of unknown type is read when its content turns out to be
 * text.
 */
function fileKind(types: string[], filename: unknown): MediaKind {
  const kinds = types.map(mediaKind);
  if (kinds.includes("text")) {
    return "text";
  }
  const named = isTextName(filename);
  if (kinds.includes("binary")) {
    // Some systems label CSV files as spreadsheets.
    return named ? "unknown" : "binary";
  }
  return named ? "text" : "unknown";
}

const RE_DASH = /-/g;
const RE_UNDERSCORE = /_/g;
const RE_NOT_BASE64 = /[^A-Za-z0-9+/]/g;
const RE_NOT_BASE64_OR_PAD = /[^A-Za-z0-9+/=]/g;
const RE_PADDING = /=+/;
const RE_URL_SAFE = /[-_]/;
const RE_URL_SAFE_ALL = /[-_]/g;

function fromBinary(binary: string): Uint8Array {
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

const standardAlphabet = (base64: string): string =>
  base64.replace(RE_DASH, "+").replace(RE_UNDERSCORE, "/");

function bytesOf(base64: string): Uint8Array | undefined {
  try {
    return fromBinary(atob(standardAlphabet(base64)));
  } catch {
    return undefined;
  }
}

/** Decodes `clean`, which holds only the standard alphabet. */
function decodeClean(clean: string): string {
  const usable = clean.length % 4 === 1 ? clean.slice(0, -1) : clean;
  return atob(usable);
}

const lenient = (base64: string): string =>
  decodeClean(base64.replace(RE_NOT_BASE64, ""));

/**
 * What lenient decoders make of base64 that `atob` rejects: some stop at
 * the first padding, some skip it, some decode each padded piece, and some
 * drop the URL-safe characters. All skip other characters.
 */
function lenientReadings(base64: string): Uint8Array[] {
  const standard = standardAlphabet(base64);
  const kept = standard.replace(RE_NOT_BASE64_OR_PAD, "");
  const pieces = kept.split(RE_PADDING);
  const readings = [lenient(standard)];
  if (pieces.length > 1) {
    readings.push(decodeClean(pieces[0]), pieces.map(decodeClean).join(""));
  }
  if (RE_URL_SAFE.test(base64)) {
    readings.push(lenient(base64.replace(RE_URL_SAFE_ALL, "")));
  }
  return [...new Set(readings)].filter(Boolean).map(fromBinary);
}

/** The bytes of `base64`: one reading when it is well formed. */
function base64Readings(base64: string): Uint8Array[] {
  const strict = bytesOf(base64);
  return strict ? [strict] : lenientReadings(base64);
}

let utf8: TextDecoder | undefined;
const decodeBytes = (bytes: Uint8Array): string => {
  utf8 ??= new TextDecoder();
  return utf8.decode(bytes);
};

function decodeAs(charset: string, bytes: Uint8Array): string {
  try {
    return new TextDecoder(charset).decode(bytes);
  } catch {
    return "";
  }
}

const RE_CHARSET = /;\s*charset\s*=\s*(?:"([^"]+)"|([^;\s,]+))/i;
const UTF8_NAMES = words("utf-8 utf8 unicode-1-1-utf-8 us-ascii ascii");

function charsetOf(mediaType: unknown): string | undefined {
  if (typeof mediaType !== "string") {
    return;
  }
  const match = RE_CHARSET.exec(mediaType);
  const charset = (match?.[1] ?? match?.[2])?.trim().toLowerCase();
  return charset && !UTF8_NAMES.has(charset) ? charset : undefined;
}

/** The UTF-16 encoding `bytes` appear to use, by byte order mark or layout. */
function utf16Of(bytes: Uint8Array): string | undefined {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) {
    return "utf-16le";
  }
  if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    return "utf-16be";
  }
  const sample =
    Math.min(bytes.length, 512) - (Math.min(bytes.length, 512) % 2);
  if (sample < 8) {
    return;
  }
  let even = 0;
  let odd = 0;
  for (let i = 0; i < sample; i += 2) {
    even += bytes[i] === 0 ? 1 : 0;
    odd += bytes[i + 1] === 0 ? 1 : 0;
  }
  const most = sample * 0.3;
  if (odd > most && even === 0) {
    return "utf-16le";
  }
  return even > most && odd === 0 ? "utf-16be" : undefined;
}

/** Bytes that start common binary formats, some of them plain ASCII. */
const BINARY_MAGIC = [
  "%PDF-",
  "PK\u0003\u0004",
  "GIF87a",
  "GIF89a",
  "\u0089PNG",
  "\u00ff\u00d8\u00ff",
  "\u001f\u008b",
  "\u00d0\u00cf\u0011\u00e0",
  "\u007fELF",
  "\u0000asm",
  "Rar!\u001a\u0007",
  "7z\u00bc\u00af",
];

function hasBinaryMagic(bytes: Uint8Array): boolean {
  const head = String.fromCharCode(...bytes.subarray(0, 8));
  return BINARY_MAGIC.some((magic) => head.startsWith(magic));
}

/** Control characters found in ordinary text: whitespace and ANSI escapes. */
const TEXT_CONTROLS = new Set([0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1b]);

function isNoise(code: number): boolean {
  if (code < 0x20) {
    return !TEXT_CONTROLS.has(code);
  }
  return code === 0xff_fd || (code >= 0x7f && code < 0xa0);
}

/** How much of a file is examined before all of it is decoded. */
const SNIFF_BYTES = 4096;
/** A few stray bytes must not hide a text file. */
const MAX_NOISE = 0.1;

function looksLikeText(text: string): boolean {
  if (!text) {
    return false;
  }
  const allowed = Math.floor(text.length * MAX_NOISE);
  let noise = 0;
  for (let i = 0; i < text.length; i++) {
    if (isNoise(text.charCodeAt(i)) && ++noise > allowed) {
      return false;
    }
  }
  return true;
}

function sniffedAs(bytes: Uint8Array, encoding: string | undefined): string {
  const read = (part: Uint8Array): string =>
    (encoding && decodeAs(encoding, part)) || decodeBytes(part);
  if (bytes.length > SNIFF_BYTES) {
    // The cut may split a character.
    const head = read(bytes.subarray(0, SNIFF_BYTES)).slice(0, -2);
    if (!looksLikeText(head)) {
      return "";
    }
  }
  const text = read(bytes);
  return looksLikeText(text) ? text : "";
}

/** The text in `bytes` when they read as text, else empty. */
function sniffed(bytes: Uint8Array, charset?: string): string {
  if (bytes.length === 0 || hasBinaryMagic(bytes)) {
    return "";
  }
  return (
    (charset && sniffedAs(bytes, charset)) || sniffedAs(bytes, utf16Of(bytes))
  );
}

/** Distinct readings joined, leaving out those another one contains. */
function mergeReadings(readings: string[]): string {
  const kept: string[] = [];
  for (const reading of readings) {
    if (!reading || kept.some((k) => k.includes(reading))) {
      continue;
    }
    const inner = kept.findIndex((k) => reading.includes(k));
    if (inner === -1) {
      kept.push(reading);
    } else {
      kept[inner] = reading;
    }
  }
  return kept.join("\n");
}

interface Reading {
  kind: MediaKind;
  charset?: string;
}

/** The text of a declared text file, in UTF-8 and any other likely encoding. */
function declaredText(bytes: Uint8Array, charset?: string): string[] {
  const texts = [decodeBytes(bytes)];
  for (const other of new Set([charset, utf16Of(bytes)])) {
    if (other) {
      texts.push(decodeAs(other, bytes));
    }
  }
  return texts;
}

function readBytes(bytes: Uint8Array, { kind, charset }: Reading): string[] {
  if (kind === "binary") {
    return [];
  }
  return kind === "text"
    ? declaredText(bytes, charset)
    : [sniffed(bytes, charset)];
}

/** Enough base64 to decode the bytes `sniffed` examines first. */
const SNIFF_CHARS = Math.ceil((SNIFF_BYTES * 4) / 3 / 4) * 4 + 8;

/** Whether the start of `base64` may hold text, without decoding it all. */
function mayHoldText(base64: string, charset?: string): boolean {
  if (base64.length <= SNIFF_CHARS * 2) {
    return true;
  }
  const head = base64.slice(0, SNIFF_CHARS);
  const bytes = bytesOf(head) ?? fromBinary(lenient(standardAlphabet(head)));
  return sniffed(bytes, charset) !== "";
}

const worthReading = (base64: string, { kind, charset }: Reading): boolean =>
  kind === "text" || (kind === "unknown" && mayHoldText(base64, charset));

function readBase64(base64: string, reading: Reading): string[] {
  if (!worthReading(base64, reading)) {
    return [];
  }
  return base64Readings(base64).flatMap((bytes) => readBytes(bytes, reading));
}

/**
 * The text of base64 `data` with a text MIME type, such as `text/*`,
 * `application/json`, or `application/xml`. Empty for any other data.
 */
export function decodeTextBlob(data: unknown, mimeType: unknown): string {
  if (!(typeof data === "string" && isTextMedia(mimeType))) {
    return "";
  }
  return mergeReadings(
    readBase64(data, {
      kind: mediaKind(essence(mimeType)),
      charset: charsetOf(mimeType),
    })
  );
}

interface DataUrl {
  type: string;
  header: string;
  base64: boolean;
  /** Whether some consumer reads the body as percent-encoded text. */
  plain: boolean;
  body: string;
}

const RE_URL_BREAKS = /[\t\n\r]/g;
const SCHEME = "data:";

/** Where `data:` ends in `url`, read as leniently as a URL parser does. */
function schemeEnd(url: string): number {
  let i = 0;
  while (i < url.length && (url.charCodeAt(i) <= 0x20 || !url[i].trim())) {
    i++;
  }
  for (const expected of SCHEME) {
    while (url[i] === "\t" || url[i] === "\n" || url[i] === "\r") {
      i++;
    }
    if (url[i]?.toLowerCase() !== expected) {
      return -1;
    }
    i++;
  }
  return i;
}

function parseDataUrl(url: unknown): DataUrl | undefined {
  if (typeof url !== "string") {
    return;
  }
  const start = schemeEnd(url);
  const comma = start === -1 ? -1 : url.indexOf(",", start);
  if (comma === -1) {
    return;
  }
  const header = url.slice(start, comma).replace(RE_URL_BREAKS, "");
  const [type, ...params] = header
    .split(";")
    .map((p) => p.trim().toLowerCase());
  const base64 = params.some((p) => p === "base64" || p.endsWith(" base64"));
  return {
    type,
    header,
    base64,
    // `fetch` decodes base64 only when the marker comes last.
    plain: params.pop() !== "base64",
    body: url.slice(comma + 1),
  };
}

function hexValue(code: number): number {
  if (code >= 48 && code <= 57) {
    return code - 48;
  }
  if (code >= 65 && code <= 70) {
    return code - 55;
  }
  return code >= 97 && code <= 102 ? code - 87 : -1;
}

/** The bytes a percent-encoded body stands for. Malformed escapes stay. */
function percentBytes(body: string): Uint8Array {
  const input = new TextEncoder().encode(body);
  let length = 0;
  for (let i = 0; i < input.length; i++) {
    const high = input[i] === 37 ? hexValue(input[i + 1]) : -1;
    const low = high === -1 ? -1 : hexValue(input[i + 2]);
    if (low === -1) {
      input[length++] = input[i];
    } else {
      input[length++] = high * 16 + low;
      i += 2;
    }
  }
  return input.subarray(0, length);
}

/** Percent-decodes `body`, keeping malformed escapes as they are. */
function percentDecode(body: string): string {
  if (!body.includes("%")) {
    return body;
  }
  try {
    return decodeURIComponent(body);
  } catch {
    return decodeBytes(percentBytes(body));
  }
}

/** The body up to a second comma, which is all the AI SDK reads. */
function firstSegment(body: string): string {
  const comma = body.indexOf(",");
  return comma === -1 ? body : body.slice(0, comma);
}

function markedReadings(body: string, reading: Reading): string[] {
  if (!worthReading(percentDecode(body.slice(0, SNIFF_CHARS * 3)), reading)) {
    return [];
  }
  const decoded = percentDecode(body);
  const strict = bytesOf(decoded);
  if (strict) {
    return readBytes(strict, reading);
  }
  const forms = new Set([firstSegment(body), decoded, body]);
  const readings = [...forms].flatMap((form) => readBase64(form, reading));
  // A body that was never encoded is read as it is.
  if (
    reading.kind === "text" &&
    !readings.some((text) => looksLikeText(text)) &&
    looksLikeText(decoded)
  ) {
    readings.push(decoded);
  }
  return readings;
}

/** Shorter guesses at base64 are mostly chance. */
const MIN_GUESSED_BYTES = 6;

/** The text of a body that doesn't say it is base64 but may be. */
function guessedReadings(body: string, charset?: string): string[] {
  const segment = firstSegment(body);
  if (!mayHoldText(segment, charset)) {
    return [];
  }
  return base64Readings(segment)
    .filter((bytes) => bytes.length >= MIN_GUESSED_BYTES)
    .map((bytes) => sniffed(bytes, charset));
}

function plainReadings(body: string, { kind, charset }: Reading): string[] {
  if (charset) {
    return readBytes(percentBytes(body), { kind, charset });
  }
  const text = percentDecode(body);
  return kind === "text" || looksLikeText(text) ? [text] : [];
}

function dataUrlReadings(
  url: DataUrl,
  mediaType: unknown,
  filename: unknown,
  declared = false
): string {
  // The AI SDK reads the type only up to a second colon.
  const types = [url.type, url.type.split(":")[0].trim(), essence(mediaType)];
  const kind = declared ? "text" : fileKind(types, filename);
  if (kind === "binary") {
    return "";
  }
  const reading = {
    kind,
    charset: charsetOf(url.header) ?? charsetOf(mediaType),
  };
  const { body } = url;
  if (!url.base64) {
    return mergeReadings([
      ...plainReadings(body, reading),
      ...guessedReadings(body, reading.charset),
    ]);
  }
  return mergeReadings([
    ...markedReadings(body, reading),
    ...(url.plain ? plainReadings(body, reading) : []),
  ]);
}

/**
 * The text in a `data:` URL. Empty for anything else and for files that
 * aren't text. Consumers parse these URLs differently, so every plausible
 * reading is included. `mediaType` is the type given beside the URL.
 */
export function dataUrlText(
  url: unknown,
  filename?: unknown,
  mediaType?: unknown
): string {
  const parsed = parseDataUrl(url);
  return parsed ? dataUrlReadings(parsed, mediaType, filename) : "";
}

function rawBytes(data: unknown): Uint8Array | undefined {
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  return ArrayBuffer.isView(data)
    ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    : undefined;
}

/**
 * The text of an inline file: a `data:` URL, base64, or bytes. Empty for
 * files that aren't text.
 */
export function fileText(
  data: unknown,
  mediaType?: unknown,
  filename?: unknown
): string {
  const url = parseDataUrl(data);
  if (url) {
    // A text file name beside a URL of another type still counts.
    return dataUrlReadings(
      url,
      mediaType,
      filename,
      isTextFile(mediaType, filename)
    );
  }
  const reading = {
    kind: fileKind([essence(mediaType)], filename),
    charset: charsetOf(mediaType),
  };
  if (reading.kind === "binary") {
    return "";
  }
  if (typeof data === "string") {
    return mergeReadings(readBase64(data, reading));
  }
  const bytes = rawBytes(data);
  return bytes ? mergeReadings(readBytes(bytes, reading)) : "";
}

export const str = (value: unknown): string | undefined =>
  typeof value === "string" && value ? value : undefined;
