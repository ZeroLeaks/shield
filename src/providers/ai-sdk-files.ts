/** Reads the file parts of every AI SDK version. */

import { isJsonObject, isRecord } from "../type-guards";
import {
  bytesOf,
  dataUrlReadings,
  distinct,
  inlineText,
  isDataUrl,
  isTextFile,
  isTextType,
  isUrl,
  mayBeTextDataUrl,
  parseUrl,
} from "./ai-sdk-decode";
import type { ShieldFileReference } from "./input-scan";
import { dataUrlText, fileText, str } from "./shared";

type Fields = Record<string, unknown>;

/** What a file part holds: inline text, or references `loadFileText` may read. */
export interface FileContent {
  text: string;
  files: ShieldFileReference[];
}

interface Context {
  mediaTypes: string[];
  filename?: string;
  file: ShieldFileReference;
  /** Set for image parts without a text type, read only by their data URL. */
  image?: boolean;
}

/** What the shared decoders read, for media types and encodings known there. */
function sharedText(value: unknown, context: Context): string[] {
  const { mediaTypes, filename, image } = context;
  if (image) {
    return [];
  }
  const types = mediaTypes.length > 0 ? mediaTypes : [undefined];
  return types.map((type) => fileText(value, type, filename));
}

const none = (context: Context, text = ""): FileContent => ({
  text,
  files: text ? [context.file] : [],
});

function fromUrl(value: unknown, context: Context): FileContent {
  const url = isUrl(value) ? value.href : str(value);
  if (!url) {
    return none(context);
  }
  const { mediaTypes, filename, file, image } = context;
  const text = distinct([
    dataUrlReadings(isUrl(value) ? value : url, mediaTypes, filename),
    image ? "" : dataUrlText(url, filename),
    ...(isDataUrl(url) ? sharedText(url, context) : []),
  ]);
  return { text, files: [{ ...file, url }] };
}

function fromInline(value: unknown, context: Context): FileContent {
  const { mediaTypes, filename } = context;
  let own = "";
  if (typeof value === "string" && isDataUrl(value)) {
    own = dataUrlReadings(value, mediaTypes, filename);
  } else if (isTextFile(mediaTypes, filename)) {
    own = inlineText(value);
  }
  return none(context, distinct([own, ...sharedText(value, context)]));
}

/** `data` of a `file` part: a URL, a string holding one, or inline data. */
function fromData(value: unknown, context: Context): FileContent {
  if (isUrl(value)) {
    return fromUrl(value, context);
  }
  const url = typeof value === "string" ? parseUrl(value) : undefined;
  return url && url.protocol !== "data:"
    ? fromUrl(value, context)
    : fromInline(value, context);
}

/** One reference per ID: each provider reads its own entry of the map. */
function fromReference(value: unknown, context: Context): FileContent {
  const ids = isRecord(value) ? Object.values(value) : [value];
  const unique = [...new Set(ids.flatMap((id) => str(id) ?? []))];
  return {
    text: "",
    files: unique.map((fileId) => ({ ...context.file, fileId })),
  };
}

/** `data` of a `file` part in any version's shape. */
function fromFileData(data: unknown, context: Context): FileContent {
  if (!isJsonObject(data) || isUrl(data) || bytesOf(data)) {
    return fromData(data, context);
  }
  // AI SDK 7 tags the kind of data. Other maps are provider references.
  switch (data.type) {
    case "text":
      return none(context, str(data.text) ?? "");
    case "url":
      return fromUrl(data.url, context);
    case "reference":
      return fromReference(data.reference, context);
    case "data":
      return fromInline(data.data, context);
    default:
      return "type" in data
        ? fromInline(data.data, context)
        : fromReference(data, context);
  }
}

function contextOf(part: Fields, mediaTypes: string[]): Context {
  const filename = str(part.filename);
  return {
    mediaTypes,
    filename,
    file: { mediaType: mediaTypes[0], filename, part },
  };
}

const mediaTypesOf = (part: Fields): string[] =>
  [...new Set([part.mediaType, part.mimeType])].flatMap(
    (type) => str(type) ?? []
  );

const READERS = new Map<
  string,
  (part: Fields, context: Context) => FileContent
>([
  ["file", (part, c) => fromFileData(part.data, c)],
  ["file-data", (part, c) => fromInline(part.data, c)],
  ["media", (part, c) => fromInline(part.data, c)],
  ["file-url", (part, c) => fromUrl(part.url, c)],
  ["file-id", (part, c) => fromReference(part.fileId, c)],
  ["file-reference", (part, c) => fromReference(part.providerReference, c)],
]);

/** Image parts, which AI SDK 5 and later forward as files of any type. */
const IMAGE_READERS = new Map<
  string,
  (part: Fields, context: Context) => FileContent
>([
  [
    "image",
    (part, c) =>
      "image" in part ? fromFileData(part.image, c) : fromInline(part.data, c),
  ],
  ["image-data", (part, c) => fromInline(part.data, c)],
  ["image-url", (part, c) => fromUrl(part.url, c)],
]);

function readImage(
  read: (part: Fields, context: Context) => FileContent,
  part: Fields
): FileContent | undefined {
  const mediaTypes = mediaTypesOf(part).filter(isTextType);
  const source = part.image ?? part.data ?? part.url;
  const inner = isRecord(source) && !isUrl(source) ? source : {};
  if (
    mediaTypes.length === 0 &&
    inner.type !== "text" &&
    !mayBeTextDataUrl(source) &&
    !mayBeTextDataUrl(inner.url ?? inner.data)
  ) {
    return;
  }
  // Without a text type of its own, only the data URL's type counts.
  const content = read(part, {
    mediaTypes: mediaTypes.length > 0 ? mediaTypes : ["image/*"],
    file: { mediaType: mediaTypes[0], part },
    image: mediaTypes.length === 0,
  });
  return content.text || mediaTypes.length > 0 ? content : undefined;
}

/** The text or references of a file part. `undefined` for other parts. */
export function readFile(part: Fields): FileContent | undefined {
  const type = String(part.type);
  const read = READERS.get(type);
  if (read) {
    return read(part, contextOf(part, mediaTypesOf(part)));
  }
  const image = IMAGE_READERS.get(type);
  return image && readImage(image, part);
}

/**
 * The content of a non-text part in a user message. AI SDK 7 reads any
 * such part as a file.
 */
export function readUserFile(part: Fields): FileContent | undefined {
  const read = readFile(part);
  if (read || part.type === "text" || IMAGE_READERS.has(String(part.type))) {
    return read;
  }
  return part.data === undefined
    ? undefined
    : fromFileData(part.data, contextOf(part, mediaTypesOf(part)));
}

/** The content of an AI SDK 4 `experimental_attachments` entry. */
export function readAttachment(attachment: Fields): FileContent {
  const type = str(attachment.contentType);
  const mediaTypes = type ? [type] : [];
  const filename = str(attachment.name);
  const context: Context = {
    mediaTypes,
    filename,
    file: { mediaType: mediaTypes[0], filename, part: attachment },
  };
  return fromData(attachment.url, context);
}
