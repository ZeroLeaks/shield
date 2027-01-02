/** Sends the requests of one call, each under its own deadline. */

import { mergeDetectResults } from "./detect";
import { type BatchPlan, chunk, groupCost } from "./hosted-batch";
import { abortedError, type SentItem } from "./hosted-protocol";
import type { HostedFields } from "./hosted-result";
import {
  createScope,
  type Deadline,
  type Recovery,
  recoveryOf,
  withDeadline,
} from "./hosted-transport";

/** Splits one call may make after requests ran out of time. */
const MAX_SPLITS = 4;
/** Of those, splits after the client's own deadline expired. */
const MAX_TIMEOUT_SPLITS = 1;
/**
 * Estimated work one call keeps in flight, in full requests. The server
 * runs few heavy requests at once, and more would only wait in its queue
 * while their deadlines run.
 */
const IN_FLIGHT_BUDGETS = 2;

export interface Piece extends SentItem {
  owner: number;
  start: number;
  /** Set when the rest of the input was left out. */
  cut?: boolean;
}

/** `result` marked as covering only part of its input. */
function partial(result: HostedFields): HostedFields {
  const coverage = result.shield.coverage ?? { windows: 1, max_windows: 1 };
  return {
    ...result,
    shield: { ...result.shield, coverage: { ...coverage, truncated: true } },
  };
}

export interface Deferred<T> {
  promise: Promise<T>;
  resolve(value: T): void;
  reject(error: unknown): void;
}

const noop = (): void => undefined;

/** A promise settled from outside. An unobserved rejection is ignored. */
export function deferred<T>(): Deferred<T> {
  let resolve: (value: T) => void = noop;
  let reject: (error: unknown) => void = noop;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  promise.catch(noop);
  return { promise, resolve, reject };
}

export interface RunOptions {
  timeoutMs: number;
  concurrency: number;
  /**
   * Asked after a request failed: whether to go on with the others.
   * Without it the first failure stops them.
   */
  keepGoing?(): boolean;
  /** Hold back heavy requests while others of this call are in flight. */
  paced: boolean;
  plan: BatchPlan;
  /** Send the batch shape even for one item. */
  batch: boolean;
  /** Whether the server accepts batches. Cleared once it refused one. */
  batches: { supported: boolean };
  signals: (AbortSignal | undefined)[];
  post(
    pieces: Piece[],
    batch: boolean,
    deadline: Deadline
  ): Promise<HostedFields[]>;
  /** The verdict for an input with nothing to send. */
  blank(): HostedFields;
}

export interface Run {
  /** One promise per input, settled as soon as its pieces are answered. */
  results: Promise<HostedFields>[];
  /** Stops every request still under way. */
  cancel(): void;
}

function shifted(result: HostedFields, start: number): HostedFields {
  if (start === 0 || !result.shield.spans?.length) {
    return result;
  }
  return {
    ...result,
    shield: {
      ...result.shield,
      spans: result.shield.spans.map((span) => ({
        ...span,
        start: span.start + start,
        end: span.end + start,
      })),
    },
  };
}

interface Owner {
  out: Deferred<HostedFields>;
  pieces: Piece[];
  answers: Map<Piece, HostedFields>;
  done: boolean;
}

/** Collects the answers for pieces into one verdict per input. */
function collector(count: number, pieces: Piece[], blank: () => HostedFields) {
  const owners: Owner[] = Array.from({ length: count }, () => ({
    out: deferred<HostedFields>(),
    pieces: [],
    answers: new Map(),
    done: false,
  }));
  for (const piece of pieces) {
    owners[piece.owner].pieces.push(piece);
  }
  const fail = (owner: Owner, error: unknown): void => {
    if (!owner.done) {
      owner.done = true;
      owner.out.reject(error);
    }
  };
  return {
    results: owners.map((owner) => owner.out.promise),
    settleBlank(): void {
      for (const owner of owners) {
        if (owner.pieces.length === 0) {
          owner.done = true;
          owner.out.resolve(blank());
        }
      }
    },
    answer(group: Piece[], answers: HostedFields[]): void {
      for (const [i, piece] of group.entries()) {
        const owner = owners[piece.owner];
        const answer = shifted(answers[i], piece.start);
        owner.answers.set(piece, piece.cut ? partial(answer) : answer);
        if (!owner.done && owner.answers.size === owner.pieces.length) {
          owner.done = true;
          owner.out.resolve(
            mergeDetectResults(
              owner.pieces.map((p) => owner.answers.get(p) as HostedFields)
            ) as HostedFields
          );
        }
      }
    },
    fail(group: Piece[], error: unknown): void {
      for (const piece of group) {
        fail(owners[piece.owner], error);
      }
    },
    failAll(error: unknown): void {
      for (const owner of owners) {
        fail(owner, error);
      }
    },
  };
}

type Collector = ReturnType<typeof collector>;

function groupsOf(pieces: Piece[], size: number): Piece[][] {
  const groups: Piece[][] = [];
  for (let i = 0; i < pieces.length; i += size) {
    groups.push(pieces.slice(i, i + size));
  }
  return groups;
}

/** Sends groups of pieces, recovering from failures smaller groups avoid. */
function sender(options: RunOptions, signal: AbortSignal, into: Collector) {
  let splits = MAX_SPLITS;
  let timeoutSplits = MAX_TIMEOUT_SPLITS;
  /** After a split, later requests of this call are no larger. */
  let cap = Number.POSITIVE_INFINITY;

  const mayRecover = (recovery: Recovery | undefined): boolean => {
    if (signal.aborted || recovery === undefined) {
      return false;
    }
    if (recovery === "singly") {
      return true;
    }
    if (splits === 0 || (recovery !== "split" && timeoutSplits === 0)) {
      return false;
    }
    splits--;
    if (recovery !== "split") {
      timeoutSplits--;
    }
    return true;
  };

  const post = (group: Piece[], batch: boolean): Promise<HostedFields[]> =>
    withDeadline(options.timeoutMs, [signal], (deadline) =>
      options.post(group, batch, deadline)
    );

  /** Sends `groups` in turn. A failure ends the ones after it. */
  const inTurn = async (groups: Piece[][]): Promise<void> => {
    for (const [i, group] of groups.entries()) {
      try {
        await send(group);
      } catch (error) {
        into.fail(groups.slice(i).flat(), error);
        throw error;
      }
    }
  };

  const singly = async (group: Piece[]): Promise<void> => {
    const [first, ...rest] = group;
    into.answer([first], await post([first], false));
    // Stop batching only once a single input succeeded.
    options.batches.supported = false;
    await inTurn(rest.map((piece) => [piece]));
  };

  const send = async (group: Piece[]): Promise<void> => {
    if (!options.batches.supported && group.length > 1) {
      return await inTurn(group.map((piece) => [piece]));
    }
    if (group.length > cap) {
      return await inTurn(groupsOf(group, cap));
    }
    let answers: HostedFields[];
    try {
      answers = await post(
        group,
        options.batches.supported && (options.batch || group.length > 1)
      );
    } catch (error) {
      const recovery = recoveryOf(error);
      const divisible = recovery === "singly" || group.length > 1;
      if (!(divisible && mayRecover(recovery))) {
        throw error;
      }
      if (recovery === "singly") {
        return await singly(group);
      }
      const half = Math.ceil(group.length / 2);
      cap = Math.min(cap, half);
      return await inTurn([group.slice(0, half), group.slice(half)]);
    }
    into.answer(group, answers);
  };

  /** Sends `group`. Resolves to whether it succeeded. */
  return async (group: Piece[]): Promise<boolean> => {
    try {
      await send(group);
      return true;
    } catch (error) {
      into.fail(group, error);
      return false;
    }
  };
}

/**
 * Fetches verdicts for `count` inputs. Each request's deadline starts when
 * it leaves this call's own queue, so waiting behind sibling requests
 * costs nothing. A failed request fails the inputs it carried.
 */
export function run(count: number, pieces: Piece[], options: RunOptions): Run {
  const scope = createScope(options.signals);
  const into = collector(count, pieces, options.blank);
  const result = { results: into.results, cancel: scope.abort };
  if (scope.signal.aborted) {
    scope.release();
    into.failAll(abortedError());
    return result;
  }
  into.settleBlank();
  const plan = options.batches.supported
    ? options.plan
    : { ...options.plan, maxItems: 1 };
  const groups = chunk(pieces, plan);
  if (groups.length === 0) {
    scope.release();
    return result;
  }
  const send = sender(options, scope.signal, into);
  const room = options.paced
    ? options.plan.budget * IN_FLIGHT_BUDGETS
    : Number.POSITIVE_INFINITY;
  let next = 0;
  let active = 0;
  let load = 0;
  const finished = (): void => {
    scope.release();
    into.failAll(abortedError());
  };
  const pump = (): void => {
    while (next < groups.length && active < options.concurrency) {
      if (scope.signal.aborted) {
        next = groups.length;
        break;
      }
      const group = groups[next];
      const cost = groupCost(group, options.plan);
      if (active > 0 && load + cost > room) {
        break;
      }
      next++;
      active++;
      load += cost;
      const done = (): void => {
        active--;
        load = active === 0 ? 0 : load - cost;
        pump();
      };
      send(group).then((sent) => {
        if (!(sent || options.keepGoing?.())) {
          scope.abort();
        }
        done();
      }, done);
    }
    if (active === 0) {
      finished();
    }
  };
  pump();
  return result;
}

/** Every result of `started`, or the first failure, which stops the rest. */
export async function allOf(started: Run): Promise<HostedFields[]> {
  try {
    return await Promise.all(started.results);
  } catch (error) {
    started.cancel();
    throw error;
  }
}
