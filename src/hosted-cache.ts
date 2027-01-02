/**
 * Opt-in reuse of hosted verdicts for one detector: one endpoint, one
 * credential, one model, and one coverage policy.
 */

import type { ShieldChannel } from "./channels";
import {
  cloneResult,
  createDetectionCache,
  digestKey,
  MAX_CACHED_TEXT,
} from "./detection-cache";
import { abortedError } from "./hosted-protocol";
import type { HostedFields } from "./hosted-result";
import { deferred } from "./hosted-run";
import { createScope, type Exchange, untilAborted } from "./hosted-transport";

/** When a request started, relative to every other request of the detector. */
export interface Ticket {
  seq: number;
  generation: number;
  supported: boolean;
}

interface Entry {
  seq: number;
  result: HostedFields;
}

interface Flight {
  promise: Promise<HostedFields>;
  /** Called once nobody waits for this flight any more. */
  abandon(): void;
  /** Called when a caller other than the one that started it joins. */
  joined(): void;
  waiters: number;
  seq: number;
}

export function cacheKey(
  text: string,
  channel: ShieldChannel,
  spans: boolean
): string | undefined {
  return text.length > MAX_CACHED_TEXT
    ? undefined
    : digestKey(`${channel}/${spans ? "s" : "n"}`, text);
}

function cacheable(result: HostedFields): boolean {
  return !(result.shield.coverage?.truncated || result.shield.span_error);
}

/**
 * With `share` false, concurrent misses for one key are not coalesced
 * across calls.
 */
export function createHostedCache(ttlMs: number, share = true) {
  const cache = createDetectionCache<Entry>(ttlMs);
  const flights = new Map<string, Flight>();
  /** The newest request answered for each key still being fetched. */
  const newest = new Map<string, number>();
  let open = 0;
  let seq = 0;
  let generation = 0;
  /** Requests started at or before this were overtaken by a hard reset. */
  let floor = 0;
  let revision: string | undefined;
  /** The newest request that confirmed `revision`. */
  let confirmed = 0;

  const invalidate = (): void => {
    generation++;
    cache.clear();
    flights.clear();
  };

  /** Drops everything, including answers to requests already under way. */
  const reset = (): void => {
    invalidate();
    floor = seq;
  };

  /** Whether an answer from `ticket` describes the current model. */
  const admit = (ticket: Ticket, answer: Exchange): boolean => {
    const observed = answer.results[0]?.model_revision;
    // The request that caused a downgrade was answered after it.
    const current =
      (ticket.supported && !answer.supported) ||
      (ticket.seq > floor && ticket.generation === generation);
    if (!current) {
      return false;
    }
    if (observed !== revision) {
      // A late answer from an older request can't bring back its revision.
      if (ticket.seq < confirmed) {
        return false;
      }
      if (confirmed > 0) {
        invalidate();
      }
      revision = observed;
    }
    confirmed = Math.max(confirmed, ticket.seq);
    return true;
  };

  const close = (): void => {
    open--;
    if (open === 0) {
      newest.clear();
    }
  };

  const store = (key: string, at: number, result: HostedFields): void => {
    const latest = Math.max(newest.get(key) ?? 0, cache.get(key)?.seq ?? 0);
    if (latest > at) {
      return;
    }
    newest.set(key, at);
    if (cacheable(result)) {
      cache.set(key, { seq: at, result: cloneResult(result) });
    } else {
      cache.delete(key);
    }
    // Waiters arriving now must not join an older request.
    const flight = flights.get(key);
    if (flight && flight.seq < at) {
      flights.delete(key);
    }
  };

  return {
    reset,
    begin(supported: boolean): Ticket {
      seq++;
      open++;
      return { seq, generation, supported };
    },
    fail: close,
    /** Records the answers to `ticket`. `keys` align with its results. */
    settle(
      ticket: Ticket,
      answer: Exchange,
      keys: readonly (string | undefined)[]
    ): void {
      if (admit(ticket, answer)) {
        for (const [i, key] of keys.entries()) {
          if (key !== undefined) {
            store(key, ticket.seq, answer.results[i]);
          }
        }
      }
      close();
    },
    get(key: string): HostedFields | undefined {
      const entry = cache.get(key);
      return entry ? cloneResult(entry.result) : undefined;
    },
    flight(key: string): Flight | undefined {
      return flights.get(key);
    },
    /** Offers `promise` to later callers for `key` until it settles. */
    offer(
      key: string,
      promise: Promise<HostedFields>,
      abandon: () => void,
      joined: () => void
    ): Flight {
      const flight: Flight = { promise, abandon, joined, waiters: 0, seq };
      if (share) {
        flights.set(key, flight);
        const done = (): void => {
          if (flights.get(key) === flight) {
            flights.delete(key);
          }
        };
        promise.then(done, done);
      }
      return flight;
    },
    /** Waits for `flight`. It is abandoned only when every waiter canceled. */
    async join(
      key: string,
      flight: Flight,
      signal: AbortSignal | undefined
    ): Promise<HostedFields> {
      flight.waiters++;
      try {
        return cloneResult(await untilAborted(flight.promise, signal));
      } catch (error) {
        flight.waiters--;
        if (signal?.aborted && flight.waiters === 0) {
          if (flights.get(key) === flight) {
            flights.delete(key);
          }
          flight.abandon();
        }
        throw error;
      }
    },
  };
}

export type HostedCache = ReturnType<typeof createHostedCache>;

/**
 * Starts fetching the inputs at `indexes`, one promise for each. `shared`
 * tells whether another caller has joined the load since.
 */
export type Load = (
  indexes: number[],
  signal: AbortSignal,
  shared: () => boolean
) => Promise<HostedFields>[];

const noop = (): void => undefined;

/** One load whose inputs are wanted by any number of callers. */
function startLoad(
  cache: HostedCache,
  keys: readonly (string | undefined)[],
  indexes: number[],
  load: Load
): Flight[] {
  const shared = new AbortController();
  let wanted = indexes.length;
  let joined = false;
  const onJoin = (): void => {
    joined = true;
  };
  const pending = load(indexes, shared.signal, () => joined);
  return indexes.map((i, position) => {
    const promise = pending[position];
    let left = false;
    // Each input counts once, however many of its waiters leave.
    const abandon = (): void => {
      if (left) {
        return;
      }
      left = true;
      wanted--;
      if (wanted === 0) {
        shared.abort();
      }
    };
    // An answered input no longer keeps the load alive.
    promise.then(abandon, abandon);
    const key = keys[i];
    return key === undefined
      ? { promise, abandon, joined: onJoin, waiters: 0, seq: 0 }
      : cache.offer(key, promise, abandon, onJoin);
  });
}

/**
 * Verdicts for several inputs: cached ones, ones already being fetched,
 * and the rest through one call to `load`. Each settles on its own. The
 * shared load outlives this caller's cancellation only while another
 * caller waits for part of it.
 */
export function coalesced(
  cache: HostedCache,
  keys: readonly (string | undefined)[],
  known: readonly (HostedFields | undefined)[],
  signal: AbortSignal | undefined,
  load: Load
): Promise<HostedFields>[] {
  const results = keys.map(
    (key, i) => known[i] ?? (key === undefined ? undefined : cache.get(key))
  );
  const missing: number[] = [];
  const own = new Map<string, Flight>();
  const foreign = new Map<number, Flight>();
  const queued = new Set<string>();
  for (const [i, key] of keys.entries()) {
    if (results[i]) {
      continue;
    }
    const flight = key === undefined ? undefined : cache.flight(key);
    if (flight) {
      foreign.set(i, flight);
    } else if (key === undefined || !queued.has(key)) {
      missing.push(i);
      if (key !== undefined) {
        queued.add(key);
      }
    }
  }

  const started =
    missing.length > 0 ? startLoad(cache, keys, missing, load) : [];
  const mine = new Map<number, Flight>();
  for (const [position, i] of missing.entries()) {
    mine.set(i, started[position]);
    const key = keys[i];
    if (key !== undefined) {
      own.set(key, started[position]);
    }
  }
  const retry = retrier(cache, keys, signal, load);

  return keys.map((key, i) => {
    const hit = results[i];
    if (hit) {
      return Promise.resolve(hit);
    }
    const other = foreign.get(i);
    if (other) {
      other.joined();
      return cache.join(key as string, other, signal).catch((error) => {
        if (signal?.aborted) {
          throw error;
        }
        // Another caller's load may have failed for reasons of its own.
        return retry(i);
      });
    }
    const flight = (mine.get(i) ?? own.get(key as string)) as Flight;
    return key === undefined
      ? waitAlone(flight, signal)
      : cache.join(key, flight, signal);
  });
}

async function waitAlone(
  flight: Flight,
  signal: AbortSignal | undefined
): Promise<HostedFields> {
  try {
    return await untilAborted(flight.promise, signal);
  } catch (error) {
    if (signal?.aborted) {
      flight.abandon();
    }
    throw error;
  }
}

/**
 * Fetches inputs again after a load this caller only joined failed. Inputs
 * that failed together are fetched together, once.
 */
function retrier(
  cache: HostedCache,
  keys: readonly (string | undefined)[],
  signal: AbortSignal | undefined,
  load: Load
): (index: number) => Promise<HostedFields> {
  const retried = new Map<string, Promise<HostedFields>>();
  let batch: {
    index: number;
    out: ReturnType<typeof deferred<HostedFields>>;
  }[] = [];

  const flush = (): void => {
    const due = batch;
    batch = [];
    if (signal?.aborted) {
      for (const { out } of due) {
        out.reject(abortedError());
      }
      return;
    }
    const missing: typeof due = [];
    for (const entry of due) {
      const key = keys[entry.index] as string;
      const hit = cache.get(key);
      const flight = cache.flight(key);
      if (hit) {
        entry.out.resolve(hit);
      } else if (flight) {
        flight.joined();
        cache
          .join(key, flight, signal)
          .then(entry.out.resolve, entry.out.reject);
      } else {
        missing.push(entry);
      }
    }
    if (missing.length === 0) {
      return;
    }
    try {
      const flights = startLoad(
        cache,
        keys,
        missing.map((entry) => entry.index),
        load
      );
      for (const [n, { index, out }] of missing.entries()) {
        cache
          .join(keys[index] as string, flights[n], signal)
          .then(out.resolve, out.reject);
      }
    } catch (error) {
      for (const { out } of missing) {
        out.reject(error);
      }
    }
  };

  return (index) => {
    const key = keys[index] as string;
    let pending = retried.get(key);
    if (!pending) {
      const out = deferred<HostedFields>();
      if (batch.length === 0) {
        Promise.resolve().then(flush, noop);
      }
      batch.push({ index, out });
      pending = out.promise;
      retried.set(key, pending);
    }
    return pending.then(cloneResult);
  };
}

/**
 * Every verdict of `coalesced`, or the first failure. On failure this
 * caller stops waiting for the rest.
 */
export async function coalescedAll(
  cache: HostedCache,
  keys: readonly (string | undefined)[],
  known: readonly (HostedFields | undefined)[],
  signal: AbortSignal | undefined,
  load: Load
): Promise<HostedFields[]> {
  const scope = createScope([signal]);
  try {
    if (scope.signal.aborted) {
      throw abortedError();
    }
    return await Promise.all(coalesced(cache, keys, known, scope.signal, load));
  } catch (error) {
    scope.abort();
    throw error;
  } finally {
    scope.release();
  }
}
