/** Concurrency limits for hosted requests. */

import { monotonicNow } from "./detection-cache";
import { abortedError } from "./hosted-protocol";
import { sha256 } from "./sha256";

/** How long past its deadline a slot is held before others reclaim it. */
const LEASE_GRACE_MS = 1000;

/**
 * Runs `task` once a slot is free. The slot is given back when `task`
 * settles, when `signal` aborts, or `leaseMs` after it was taken.
 */
export type Limiter = <T>(
  signal: AbortSignal,
  task: () => Promise<T>,
  leaseMs?: number
) => Promise<T>;

interface Holder {
  expires: number;
}

interface Waiter {
  limit: number;
  grant(): void;
}

interface Pool {
  run<T>(
    limit: number,
    signal: AbortSignal,
    task: () => Promise<T>,
    leaseMs: number
  ): Promise<T>;
}

/**
 * Whether this runtime drops unfinished work when a request ends and
 * forbids sharing I/O between requests, as Cloudflare Workers does.
 */
export function isolatesRequests(): boolean {
  const scope = globalThis as {
    navigator?: { userAgent?: unknown };
    WebSocketPair?: unknown;
  };
  const agent = scope.navigator?.userAgent;
  if (typeof agent === "string") {
    return agent === "Cloudflare-Workers";
  }
  // Workers on compatibility dates before `navigator` existed.
  return typeof scope.WebSocketPair === "function";
}

function createPool(onIdle: () => void = () => undefined): Pool {
  const holders = new Set<Holder>();
  const queue: Waiter[] = [];

  const grant = (): void => {
    while (queue.length > 0 && holders.size < queue[0].limit) {
      queue.shift()?.grant();
    }
  };

  const dispatch = (): void => {
    grant();
    if (holders.size === 0 && queue.length === 0) {
      onIdle();
    }
  };

  /** Frees slots whose holders outlived their deadline. */
  const reclaim = (): void => {
    const now = monotonicNow();
    for (const holder of holders) {
      if (holder.expires <= now) {
        holders.delete(holder);
      }
    }
  };

  const take = (leaseMs: number): Holder => {
    const holder = { expires: monotonicNow() + leaseMs + LEASE_GRACE_MS };
    holders.add(holder);
    return holder;
  };

  const wait = (limit: number, signal: AbortSignal, leaseMs: number) =>
    new Promise<Holder>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const leave = (): void => {
        clearTimeout(timer);
        signal.removeEventListener("abort", abort);
      };
      const waiter: Waiter = {
        limit,
        grant: () => {
          leave();
          resolve(take(leaseMs));
        },
      };
      const abort = (): void => {
        leave();
        const at = queue.indexOf(waiter);
        if (at !== -1) {
          queue.splice(at, 1);
        }
        reject(abortedError());
        // A waiter behind this one may have a higher limit.
        dispatch();
      };
      // The waiter's own timer, in case a holder's deadline never fires.
      const watch = (): void => {
        let soonest = Number.POSITIVE_INFINITY;
        for (const holder of holders) {
          soonest = Math.min(soonest, holder.expires);
        }
        if (Number.isFinite(soonest)) {
          timer = setTimeout(
            () => {
              reclaim();
              dispatch();
              if (queue.includes(waiter)) {
                watch();
              }
            },
            Math.min(Math.max(1, soonest - monotonicNow()), 2_147_483_647)
          );
        }
      };
      queue.push(waiter);
      signal.addEventListener("abort", abort, { once: true });
      watch();
    });

  return {
    async run(limit, signal, task, leaseMs) {
      if (signal.aborted) {
        throw abortedError();
      }
      if (holders.size >= limit) {
        reclaim();
        grant();
      }
      const holder =
        holders.size < limit && queue.length === 0
          ? take(leaseMs)
          : await wait(limit, signal, leaseMs);
      const release = (): void => {
        signal.removeEventListener("abort", release);
        holders.delete(holder);
        dispatch();
      };
      // A task that ignores cancellation must not keep its slot.
      signal.addEventListener("abort", release, { once: true });
      try {
        return await task();
      } finally {
        release();
      }
    },
  };
}

/** Runs at most `limit` tasks at once, in arrival order. */
export function createLimiter(limit: number): Limiter {
  const pool = createPool();
  return (signal, task, leaseMs = Number.POSITIVE_INFINITY) =>
    pool.run(limit, signal, task, leaseMs);
}

/** Pools in use, by endpoint, credential, and class of model. */
const sharedPools = new Map<string, Pool>();

/** How many shared pools are in use. */
export function sharedPoolCount(): number {
  return sharedPools.size;
}

/**
 * A limiter shared by every caller in this process with the same endpoint,
 * key, and lane. Its state exists only while requests are under way.
 */
export function sharedLimiter(
  url: string,
  key: string | undefined,
  lane: string,
  limit: number
): Limiter {
  const id = `${lane} ${sha256(key ?? "")} ${url}`;
  return (signal, task, leaseMs = Number.POSITIVE_INFINITY) => {
    if (signal.aborted) {
      return Promise.reject(abortedError());
    }
    let pool = sharedPools.get(id);
    if (!pool) {
      const created = createPool(() => {
        if (sharedPools.get(id) === created) {
          sharedPools.delete(id);
        }
      });
      pool = created;
      sharedPools.set(id, pool);
    }
    return pool.run(limit, signal, task, leaseMs);
  };
}
