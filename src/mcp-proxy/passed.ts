/** The host requests the proxy passed on and whose answers it still expects. */

import { idKey, type JsonRpcId } from "./jsonrpc";

/** The most passed-on requests that may wait for an answer at once. */
export const MAX_PASSED = 4096;

export interface PassedRequests {
  /** Whether a request that wasn't cancelled waits under `key`. */
  has(key: string): boolean;
  /** Remembers a request. When too many wait, the oldest is forgotten. */
  add(id: JsonRpcId): void;
  /** The id of the request `key` names, forgotten from now on. */
  take(key: string): JsonRpcId | undefined;
  /** Marks a request cancelled: its answer may still come, but it gives way first. */
  cancel(key: string): void;
  clear(): void;
}

export function createPassedRequests(limit = MAX_PASSED): PassedRequests {
  const open = new Map<string, JsonRpcId>();
  const cancelled = new Map<string, JsonRpcId>();

  const makeRoom = (): void => {
    if (open.size + cancelled.size < limit) {
      return;
    }
    const from = cancelled.size > 0 ? cancelled : open;
    const oldest = from.keys().next();
    if (!oldest.done) {
      from.delete(oldest.value);
    }
  };

  return {
    has: (key) => open.has(key),
    add(id) {
      const key = idKey(id);
      cancelled.delete(key);
      makeRoom();
      open.set(key, id);
    },
    take(key) {
      const from = open.has(key) ? open : cancelled;
      const id = from.get(key);
      from.delete(key);
      return id;
    },
    cancel(key) {
      const id = open.get(key);
      if (id !== undefined) {
        open.delete(key);
        cancelled.set(key, id);
      }
    },
    clear() {
      open.clear();
      cancelled.clear();
    },
  };
}
