import { type HardenOptions, harden } from "../harden";
import { isRecord } from "../type-guards";

const TEXT_MIME = /^(text\/|application\/(json|xml)\b)/i;

/**
 * The text of base64 `data` with a `text/*`, `application/json`, or
 * `application/xml` MIME type. Empty for any other data.
 */
export function decodeTextBlob(data: unknown, mimeType: unknown): string {
  if (
    !(
      typeof data === "string" &&
      typeof mimeType === "string" &&
      TEXT_MIME.test(mimeType)
    )
  ) {
    return "";
  }
  let binary: string;
  try {
    binary = atob(data);
  } catch {
    // Not base64: the provider rejects it anyway.
    return "";
  }
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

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
