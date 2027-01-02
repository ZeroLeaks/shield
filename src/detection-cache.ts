import { sha256 } from "./sha256";

/** The longest text whose detection result is cached. */
export const MAX_CACHED_TEXT = 64 * 1024;
/** The longest a hosted verdict may be reused. */
export const MAX_CACHE_TTL_MS = 300_000;
const CACHE_ENTRIES = 256;
/** Keys up to this length are kept as they are; longer ones are hashed. */
const MAX_PLAIN_KEY = 128;
const MAX_CLONE_DEPTH = 16;

/** Milliseconds on a clock that never goes backward. */
export function monotonicNow(): number {
  return typeof performance !== "undefined" &&
    typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

/** A fixed-size key for `text` under `scope`, which must not contain ":". */
export function digestKey(scope: string, text: string): string {
  return `${scope}:${text.length}:${sha256(text)}`;
}

/** `key` itself when short, otherwise its digest. */
export function compactKey(key: string): string {
  return key.length <= MAX_PLAIN_KEY ? `=${key}` : digestKey("#", key);
}

export interface DetectionCache<V> {
  readonly size: number;
  clear(): void;
  delete(key: string): void;
  get(key: string): V | undefined;
  set(key: string, value: V): void;
}

interface Entry<V> {
  value: V;
  expires: number;
}

/**
 * A least-recently-used cache. With `ttlMs`, entries expire that long after
 * they were written; reading one never extends it.
 */
export function createDetectionCache<V>(
  ttlMs = Number.POSITIVE_INFINITY,
  now: () => number = monotonicNow
): DetectionCache<V> {
  const map = new Map<string, Entry<V>>();
  const expiring = Number.isFinite(ttlMs);
  let sweep: ReturnType<typeof setTimeout> | undefined;

  const sweepExpired = (): void => {
    const time = now();
    for (const [key, entry] of map) {
      if (entry.expires <= time) {
        map.delete(key);
      }
    }
  };

  /** Drops idle entries even when nothing reads the cache again. */
  const schedule = (): void => {
    if (!expiring || sweep !== undefined || map.size === 0) {
      return;
    }
    sweep = setTimeout(() => {
      sweep = undefined;
      sweepExpired();
      schedule();
    }, ttlMs);
    (sweep as { unref?: () => void }).unref?.();
  };

  return {
    get size() {
      return map.size;
    },
    clear() {
      map.clear();
      if (sweep !== undefined) {
        clearTimeout(sweep);
        sweep = undefined;
      }
    },
    delete: (key) => {
      map.delete(key);
    },
    get(key) {
      const entry = map.get(key);
      if (entry === undefined) {
        return;
      }
      map.delete(key);
      if (entry.expires <= now()) {
        return;
      }
      map.set(key, entry);
      return entry.value;
    },
    set(key, value) {
      map.delete(key);
      if (expiring && map.size >= CACHE_ENTRIES) {
        sweepExpired();
      }
      map.set(key, { value, expires: now() + ttlMs });
      if (map.size > CACHE_ENTRIES) {
        const oldest = map.keys().next();
        if (!oldest.done) {
          map.delete(oldest.value);
        }
      }
      schedule();
    },
  };
}

function isPlain(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function copy(value: unknown, depth: number): unknown {
  if (value === null || typeof value !== "object" || depth > MAX_CLONE_DEPTH) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => copy(item, depth + 1));
  }
  if (!isPlain(value)) {
    return value;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    Object.defineProperty(out, key, {
      value: copy((value as Record<string, unknown>)[key], depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

/** A deep copy of the plain objects and arrays in a detection result. */
export function cloneResult<T>(result: T): T {
  return copy(result, 0) as T;
}
