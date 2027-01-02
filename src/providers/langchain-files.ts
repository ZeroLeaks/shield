/**
 * Reads inline file content for the LangChain and Agents integrations, on
 * top of the shared decoders.
 */

import {
  dataUrlText,
  fileText,
  isTextFile,
  isTextMedia,
  isTextName,
  joined,
  str,
} from "./shared";

const RE_DATA_SCHEME = /^data:/i;
const RE_SCHEME_NOISE = /[\t\n\r]/g;
const RE_QUERY = /[?#]/;
const RE_BASE64_PARAM = /;\s*base64\s*$/i;
const RE_BINARY_MEDIA = /^(image|audio|video)\//i;
const RE_MEDIA_EXTENSION =
  /\.(png|jpe?g|gif|webp|bmp|ico|tiff?|avif|heic|svg|mp3|wav|ogg|oga|flac|aac|m4a|opus|mp4|m4v|mov|webm|mkv|avi|mpe?g)$/i;
const RE_DOCUMENT_EXTENSION =
  /\.(pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf|epub)$/i;
const RE_UNREADABLE = /\uFFFD/;
const RE_BASE64 = /^[A-Za-z0-9+/_-]{8,}={0,2}$/;

/** `value` without the whitespace URL parsers drop around a `data:` scheme. */
function normalizedUrl(value: string): string {
  const trimmed = value.trim();
  const colon = trimmed.indexOf(":");
  return colon > 0 && colon < 16
    ? trimmed.slice(0, colon).replace(RE_SCHEME_NOISE, "") +
        trimmed.slice(colon)
    : trimmed;
}

export function isDataUrl(value: unknown): boolean {
  return typeof value === "string" && RE_DATA_SCHEME.test(normalizedUrl(value));
}

/** The media type a `data:` URL declares. */
export function dataUrlMedia(value: unknown): string | undefined {
  if (typeof value !== "string" || !isDataUrl(value)) {
    return;
  }
  const url = normalizedUrl(value);
  const comma = url.indexOf(",");
  const header = url.slice(5, comma === -1 ? undefined : comma);
  return str(header.split(";")[0].trim().toLowerCase());
}

/** The last path segment of a URL, without query or fragment. */
export function urlName(url: unknown): string | undefined {
  if (typeof url !== "string" || isDataUrl(url)) {
    return;
  }
  const path = url.split(RE_QUERY)[0];
  return str(path.slice(path.lastIndexOf("/") + 1));
}

/** Whether a URL's path names a document. */
export function namesDocument(url: unknown): boolean {
  const name = urlName(url);
  return (
    name !== undefined && (isTextName(name) || RE_DOCUMENT_EXTENSION.test(name))
  );
}

/** Whether a file is an image, audio, or video, by media type or name. */
export function isBinaryMedia(mediaType: unknown, name?: unknown): boolean {
  const type = str(mediaType)?.trim();
  if (type) {
    return RE_BINARY_MEDIA.test(type);
  }
  return typeof name === "string" && RE_MEDIA_EXTENSION.test(name);
}

/** The first of `names` that marks a text file, else the first given. */
export function pickName(...names: unknown[]): string | undefined {
  const given = names.filter((n): n is string => str(n) !== undefined);
  return given.find(isTextName) ?? given[0];
}

/** The distinct non-empty `texts`, joined. */
export function distinctText(texts: string[]): string {
  return joined([...new Set(texts)]);
}

/**
 * What converters that split a `data:` URL on commas read from it: the
 * segment after the first comma, taken as base64.
 */
function splitReading(url: string, mediaType: unknown, name: unknown): string {
  const [header, body, ...rest] = url.split(",");
  if (!(body && RE_BASE64.test(body))) {
    return "";
  }
  if (rest.length === 0 && RE_BASE64_PARAM.test(header)) {
    return "";
  }
  const text =
    fileText(body, dataUrlMedia(url), name) ||
    (mediaType ? fileText(body, mediaType, name) : "");
  return RE_UNREADABLE.test(text) ? "" : text;
}

/** The text in a `data:` URL. Empty for other URLs and non-text data. */
export function inlineUrlText(
  url: unknown,
  mediaType?: unknown,
  name?: unknown
): string {
  if (typeof url !== "string" || !isDataUrl(url)) {
    return "";
  }
  const clean = normalizedUrl(url);
  return (
    fileText(clean, mediaType, name) ||
    dataUrlText(url, name) ||
    splitReading(clean, mediaType, name)
  );
}

function holdsText(mediaType: unknown, name: unknown): boolean {
  return isTextMedia(mediaType) || isTextFile(mediaType, name);
}

/**
 * The text of inline file data. With `rawFallback`, a string that is not
 * base64 is read as it is, since some converters pass it on unchanged.
 */
export function inlineDataText(
  data: unknown,
  mediaType?: unknown,
  name?: unknown,
  rawFallback = false
): string {
  if (isDataUrl(data)) {
    return inlineUrlText(data, mediaType, name);
  }
  const decoded = fileText(data, mediaType, name);
  if (
    rawFallback &&
    typeof data === "string" &&
    (!decoded || RE_UNREADABLE.test(decoded)) &&
    holdsText(mediaType, name)
  ) {
    return joined([decoded, data]);
  }
  return decoded;
}

/** Whether `data` is something a file block can hold inline. */
export function isInlineData(data: unknown): boolean {
  return (
    typeof data === "string" ||
    data instanceof ArrayBuffer ||
    ArrayBuffer.isView(data)
  );
}
