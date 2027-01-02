/**
 * The MCP proxy's message logic, without the processes around it. It sits
 * between an MCP host and a stdio MCP server and reads every JSON-RPC
 * message in both directions. Five requests from the host are answered
 * through `shieldMcpClient`, so the checks are the SDK wrapper's own:
 * `initialize` (or `server/discover`), `tools/list`, `tools/call`,
 * `resources/read`, and `prompts/get`. Other messages are passed on with
 * their content unchanged. An answer from the server is passed on once, and
 * only for a request that is waiting for it.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import type { ShieldChannel } from "../channels";
import type { DetectOptions, DetectResult } from "../detect";
import { hostedHooks } from "../detector-hooks";
import {
  InjectionDetectedError,
  OutputBlockedError,
  ShieldError,
  ToolPolicyError,
} from "../errors";
import type { ToolPolicy } from "../policy";
import { createShield, jsonText } from "../providers/guard";
import { shieldMcpClient } from "../providers/mcp";
import { shownName } from "../shown-name";
import type { ToolPins, ToolScanResult } from "../tools";
import { isJsonObject, isRecord } from "../type-guards";
import type { OnDetection, OnFlaggedTools, OnIncompleteCoverage } from "./args";
import {
  ensureFullCoverage,
  flaggedIncomplete,
  INCOMPLETE,
  incompleteError,
  isIncomplete,
  isIncompleteError,
  onlyIncomplete,
  type Settle,
  settleVerdicts,
} from "./coverage";
import { type Decision, type DecisionLog, loggedName } from "./decision-log";
import {
  borrowedEnvelope,
  isModern,
  isTaskResult,
  pageParams,
  withoutClientTasks,
  withoutTasks,
} from "./envelope";
import { failureIds, failureOf, failureText } from "./failure";
import {
  callLine,
  ERROR_CODE,
  errorLine,
  errorOf,
  idKey,
  isJsonRpcId,
  type JsonRpcError,
  type JsonRpcId,
  requestLine,
  resultLine,
  type ServerMessage,
  serverMessageOf,
} from "./jsonrpc";
import { createPassedRequests } from "./passed";

export interface ProxyIo {
  /** Sends one message line to the MCP host. */
  toHost(line: string): void;
  /** Sends one message line to the wrapped server. */
  toServer(line: string): void;
  /** One line for whoever runs the proxy. Never the host's protocol channel. */
  diagnostic(message: string): void;
}

export interface McpProxyOptions {
  io: ProxyIo;
  /** Detection options, such as a hosted detector's `options()`. Default: local detection. */
  detect?: DetectOptions;
  /** What happens to a tool result, resource, prompt, or server instructions with an injection. Default `"block"`. */
  onDetection?: OnDetection;
  /** What happens to a tool `tools/list` flags. Default `"drop"`. */
  onFlaggedTools?: OnFlaggedTools;
  /** What happens to content a hosted check covered only in part. Default `"block"`. */
  onIncompleteCoverage?: OnIncompleteCoverage;
  /** The session's tool policy. */
  policy?: ToolPolicy;
  /** Pins to start from. New tools are added to this object. */
  pins?: ToolPins;
  log?: Pick<DecisionLog, "write">;
  /** Called after each checked `tools/list`, when tools may have been pinned. */
  onToolsListed?: () => void;
}

export interface McpProxy {
  /** Takes one line the host wrote. */
  fromHost(line: string): void;
  /** Takes one line the server wrote to its stdout. */
  fromServer(line: string): void;
  /** Fails every request still waiting for the server. Call once it has exited. */
  serverClosed(): void;
  /** Resolves once every host request being checked has been answered. */
  idle(): Promise<void>;
}

/** A JSON-RPC error to answer the host with: the server's own, or the proxy's refusal. */
class RpcError extends Error {
  readonly error: JsonRpcError;

  constructor(error: JsonRpcError) {
    super(error.message);
    this.name = "RpcError";
    this.error = error;
  }
}

/** The proxy's refusal of a request that has no tool result to carry it. */
class BlockedError extends RpcError {
  constructor(message: string, detection?: InjectionDetectedError) {
    super({
      code: ERROR_CODE.shieldBlocked,
      message: `${REFUSAL_PREFIX}: ${message}`,
      data: detection
        ? {
            reason: "injection",
            risk: detection.risk,
            categories: detection.categories,
          }
        : undefined,
    });
    this.name = "BlockedError";
  }
}

/** An error the server answered a checked request with. */
class ServerError extends RpcError {}

function incompleteText(subject: string): string {
  return `${subject} was withheld: it could not be checked in full.`;
}

function incompleteRefusal(subject: string): RpcError {
  return new RpcError({
    code: ERROR_CODE.shieldBlocked,
    message: `${REFUSAL_PREFIX}: ${incompleteText(subject)}`,
    data: { reason: INCOMPLETE },
  });
}

function invalidAnswer(): RpcError {
  return new RpcError({
    code: ERROR_CODE.internalError,
    message: "zeroleaks-shield: the MCP server sent an invalid response.",
  });
}

/** The host cancelled the request; MCP says a cancelled request gets no answer. */
class CancelledError extends Error {}

/** The server exited before it answered. */
class ClosedError extends Error {}

/** What the proxy knows about one request it is answering. */
interface RequestContext {
  /** The id the request reaches the server with: the host's own, so its cancellations and progress still match. */
  id: JsonRpcId;
  /** Whether the request was sent to the server. */
  forwarded: boolean;
  cancelled: boolean;
  /** Aborted when the host cancels, to stop a detection in progress. */
  abort: AbortController;
  /** The latest injection detection reported while the request was handled. */
  detection?: DetectResult;
  /** How many checks covered only part of their text and were let through. */
  incomplete: number;
  /** Runs once, just before the request is sent to the server. */
  onForward?: () => void;
}

type Names = Pick<Decision, "tool" | "prompt">;

/** What a checked request is about, for the log and for checking its errors. */
interface Subject {
  kind: Decision["kind"];
  names: Names;
  /** Set when the text of a server error is checked too. */
  channel?: ShieldChannel;
}

type Handler = (params: unknown, context: RequestContext) => Promise<unknown>;

interface Pending {
  resolve(result: unknown): void;
  reject(error: Error): void;
}

interface Refusal {
  decision: Decision;
  /** A sentence for the model, with names and identifiers only. */
  message: string;
}

const REFUSAL_PREFIX = "Blocked by ZeroLeaks Shield";
const TASKS_REFUSED = `${REFUSAL_PREFIX}: tool calls that run as tasks are not supported through the proxy.`;
/** Ids of requests the proxy makes itself. Hosts may not use them. */
const OWN_ID_PREFIX = "zeroleaks-shield-";
/** Requests that fetch the outcome of a task. */
const TASK_RESULTS = new Set(["tasks/get", "tasks/result"]);
/** The most pages of tools the proxy lists on its own before a tool call. */
const MAX_OWN_PAGES = 100;
const INVALID = Symbol("invalid JSON");

function parse(line: string): unknown {
  try {
    return JSON.parse(line);
  } catch {
    return INVALID;
  }
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

function categoriesOf(result: DetectResult): string[] {
  return unique(result.matches.map((match) => match.category));
}

function nameOf(params: unknown): string {
  return isRecord(params) && typeof params.name === "string" ? params.name : "";
}

/** Why a tool call was refused before the server saw it, or `undefined` for an error that isn't a refusal. */
function callRefusal(name: string, error: unknown): Refusal | undefined {
  const notSent = "The call was not sent to the server.";
  if (error instanceof InjectionDetectedError) {
    const ids = error.categories;
    return {
      decision: {
        kind: "tool_call",
        action: "blocked",
        reason: "flagged_tool",
        tool: name,
        ids,
        risk: onlyIncomplete(ids) ? undefined : error.risk,
      },
      message: `tool ${shownName(name)} was flagged when the server listed it (${ids.join(", ")}). ${notSent}`,
    };
  }
  if (error instanceof OutputBlockedError) {
    const ids = unique(error.findings.map((f) => `${f.type}:${f.kind}`));
    return {
      decision: {
        kind: "tool_call",
        action: "blocked",
        reason: "arguments",
        tool: name,
        ids,
      },
      message: `the arguments for tool ${shownName(name)} carry ${ids.join(", ")}. ${notSent}`,
    };
  }
  if (error instanceof ToolPolicyError) {
    return {
      decision: {
        kind: "tool_call",
        action: "blocked",
        reason: error.reason,
        tool: name,
        ids: error.violations.map((v) => `${v.path}:${v.keyword}`),
      },
      message: `${error.message} ${notSent}`,
    };
  }
}

/** Why a tool's result was withheld, or `undefined` for an error that isn't a detection. */
function resultRefusal(name: string, error: unknown): Refusal | undefined {
  if (!(error instanceof InjectionDetectedError)) {
    return;
  }
  return {
    decision: {
      kind: "tool_result",
      action: "blocked",
      reason: "injection",
      tool: name,
      ids: error.categories,
      risk: error.risk,
    },
    message: `tool ${shownName(name)} ran, but its result was withheld: it looks like a prompt injection (${error.risk} risk: ${error.categories.join(", ")}).`,
  };
}

/**
 * A refused tool call, as the host sees it. It is a tool result with
 * `isError`, not a JSON-RPC error, because MCP has hosts hand `isError`
 * results to the model as the tool's output, so the model reads why the call
 * was refused and can go on without it. Hosts treat a JSON-RPC error on
 * `tools/call` as a broken server, and many show the model nothing of it.
 */
function refusalResult(message: string, params: unknown): unknown {
  return {
    ...(isModern(params) ? { resultType: "complete" } : {}),
    content: [{ type: "text", text: `${REFUSAL_PREFIX}: ${message}` }],
    isError: true,
  };
}

function subjectOf(method: string, params: unknown): Subject {
  switch (method) {
    case "tools/list":
      return { kind: "tool_list", names: {} };
    case "tools/call":
      return {
        kind: "tool_result",
        names: { tool: nameOf(params) },
        channel: "tool_result",
      };
    case "resources/read":
      return { kind: "resource", names: {}, channel: "tool_result" };
    case "prompts/get":
      return {
        kind: "prompt",
        names: { prompt: nameOf(params) },
        channel: "unspecified",
      };
    default:
      return { kind: "instructions", names: {} };
  }
}

/** The line `build` writes, or `undefined` for a value nested too deep to write. */
function lineOf(build: () => string): string | undefined {
  try {
    return build();
  } catch {
    return undefined;
  }
}

function describe(decision: Decision): string {
  const name = decision.tool ?? decision.prompt;
  const subject =
    name === undefined ? "" : ` ${JSON.stringify(loggedName(name))}`;
  const ids = decision.ids?.length ? ` (${decision.ids.join(", ")})` : "";
  return `${decision.kind} ${decision.action}${subject}: ${decision.reason}${ids}`;
}

/**
 * Creates the proxy's message logic over `io`. Feed it the lines each side
 * writes with `fromHost()` and `fromServer()`.
 */
export function createMcpProxy(options: McpProxyOptions): McpProxy {
  const { io, policy, log } = options;
  const mode = options.onFlaggedTools ?? "drop";
  const onDetection = options.onDetection ?? "block";
  const blocking = onDetection === "block";
  const storage = new AsyncLocalStorage<RequestContext>();
  /** Requests sent to the server whose answers the proxy reads, by id. */
  const pending = new Map<string, Pending>();
  /** Host requests being answered, by id, for cancellation. */
  const active = new Map<string, RequestContext>();
  /** Host requests passed on unchecked, whose answers may come back. */
  const passed = createPassedRequests();
  const inflight = new Set<Promise<void>>();
  /** Failed checks already logged. One failed listing fails every call waiting for it. */
  const recorded = new WeakSet<object>();
  const coverage = options.onIncompleteCoverage ?? "block";
  const hosted =
    options.detect && hostedHooks(options.detect)
      ? ensureFullCoverage(options.detect, coverage === "block")
      : undefined;

  const letThrough = (): void => {
    const context = storage.getStore();
    if (context) {
      context.incomplete += 1;
    }
  };
  const enforcing = (refuse: Settle): DetectOptions | undefined =>
    hosted
      ? settleVerdicts(hosted, (result) => {
          if (!isIncomplete(result)) {
            return result;
          }
          if (coverage === "block") {
            return refuse(result);
          }
          letThrough();
          return result;
        })
      : options.detect;
  const refuseIncomplete: Settle = () => {
    throw incompleteError();
  };
  const detect = enforcing(refuseIncomplete);
  // A partly checked tool is left out like a flagged one. Where flagged
  // tools are kept, the whole list is refused.
  const toolDetect = enforcing(
    mode === "warn" ? refuseIncomplete : flaggedIncomplete
  );
  // Coverage is enforced above, apart from `onDetection`.
  const { input } = createShield({
    onDetection,
    detect,
    onIncompleteCoverage: "allow",
  });
  // The built-in classifier misreads short error messages, so local checks
  // of a server's errors use the pattern rules alone.
  const errors = detect
    ? input
    : createShield({ onDetection, detect: { classifier: false } }).input;
  let ownIds = 0;
  let closed = false;
  /** Whether the server's tools have been listed, and so checked, at least once. */
  let listed = false;
  /** The proxy's own listing of every page, while it runs. */
  let listing: Promise<void> | undefined;
  /** The host's `tools/list` requests in flight. */
  const hostListings = new Set<Promise<void>>();

  const decide = (decision: Decision): void => {
    log?.write(decision);
    if (decision.action !== "allowed") {
      io.diagnostic(describe(decision));
    }
  };

  const newContext = (id: JsonRpcId): RequestContext => ({
    id,
    forwarded: false,
    cancelled: false,
    abort: new AbortController(),
    incomplete: 0,
  });

  const incompleteAction = coverage === "warn" ? "flagged" : "allowed";

  /** The decision for content that came back and was not blocked: clean, partly checked, or flagged in warn mode. */
  const contentDecision = (
    kind: Decision["kind"],
    context: RequestContext,
    names: Names
  ): Decision => {
    const { detection } = context;
    if (detection) {
      return {
        kind,
        action: "flagged",
        reason: "injection",
        ids: categoriesOf(detection),
        risk: detection.risk,
        ...names,
      };
    }
    return context.incomplete > 0
      ? { kind, action: incompleteAction, reason: INCOMPLETE, ...names }
      : { kind, action: "allowed", reason: "clean", ...names };
  };

  const callOptions = (context: RequestContext) => ({
    signal: context.abort.signal,
  });

  /** Sends the current request to the server and waits for its answer. */
  const request = (method: string, params: unknown): Promise<unknown> => {
    const context = storage.getStore();
    if (!context) {
      return Promise.reject(new Error("request outside a request context"));
    }
    if (context.cancelled) {
      return Promise.reject(new CancelledError());
    }
    if (closed) {
      return Promise.reject(new ClosedError());
    }
    const line = requestLine(context.id, method, withoutClientTasks(params));
    context.forwarded = true;
    context.onForward?.();
    return new Promise((resolve, reject) => {
      pending.set(idKey(context.id), { resolve, reject });
      io.toServer(line);
    });
  };

  /** `request` for content: a task handle in its place is refused. */
  const contentRequest = async (
    method: string,
    params: unknown
  ): Promise<unknown> => {
    const result = await request(method, params);
    if (isJsonObject(result) && isTaskResult(result)) {
      const { kind, names } = subjectOf(method, params);
      decide({ kind, action: "blocked", reason: "task_unsupported", ...names });
      throw new RpcError({
        code: ERROR_CODE.invalidParams,
        message: TASKS_REFUSED,
      });
    }
    return result;
  };

  /** The wrapped server, as the `Client` methods `shieldMcpClient` replaces. */
  const server = shieldMcpClient(
    {
      async listTools(params?: unknown, _options?: unknown): Promise<unknown> {
        return await request("tools/list", params);
      },
      callTool: (params?: unknown, _options?: unknown) =>
        contentRequest("tools/call", params),
      readResource: (params?: unknown, _options?: unknown) =>
        contentRequest("resources/read", params),
      getPrompt: (params?: unknown, _options?: unknown) =>
        contentRequest("prompts/get", params),
    },
    {
      detect,
      onIncompleteCoverage: "allow",
      ...(hosted && toolDetect
        ? { scanTools: { ...toolDetect, channel: undefined } }
        : {}),
      onDetection,
      onFlaggedTools: mode,
      policy,
      pins: options.pins,
      onInjectionDetected: (result) => {
        const context = storage.getStore();
        if (context) {
          context.detection = result;
        }
      },
      onToolFlagged: (_tool, scan: ToolScanResult) => {
        const actions = {
          drop: "dropped",
          throw: "blocked",
          warn: "flagged",
        } as const;
        const categories = categoriesOf(scan.result);
        const partial = scan.result.detected && onlyIncomplete(categories);
        let reason: string = scan.issues[0] ?? "flagged";
        if (scan.result.detected) {
          reason = partial ? INCOMPLETE : "injection";
        }
        decide({
          kind: "tool_list",
          action: actions[mode],
          reason,
          tool: scan.name,
          ids: [...categories, ...scan.issues],
          risk: scan.result.detected && !partial ? scan.result.risk : undefined,
        });
      },
    }
  );

  /**
   * Passes on the server's answer to `initialize` or `server/discover`,
   * less what the proxy can't check. `instructions` is text the server
   * wrote for the host's model, so it is checked as `mcp_description`. Task
   * support is removed: a tool call run as a task returns its result
   * through `tasks/result` or `tasks/get`, which the proxy doesn't read.
   */
  const handshake =
    (method: string): Handler =>
    async (params, context) => {
      const result = (await request(method, params)) as Record<string, unknown>;
      const capabilities = withoutTasks(result.capabilities);
      const answer =
        capabilities === result.capabilities
          ? result
          : { ...result, capabilities };
      try {
        return await checkedInstructions(answer, context);
      } catch (error) {
        if (!isIncompleteError(error)) {
          throw error;
        }
        decide({ kind: "instructions", action: "blocked", reason: INCOMPLETE });
        const { instructions: _instructions, ...rest } = answer;
        return rest;
      }
    };

  const checkedInstructions = async (
    answer: Record<string, unknown>,
    context: RequestContext
  ): Promise<unknown> => {
    const text = jsonText(answer.instructions);
    if (text === "") {
      return answer;
    }
    const inspected = await input.inspectUnit(
      {
        source: "tool",
        kind: "tool_result",
        fixedChannel: "mcp_description",
        parts: [{ text, partType: "instructions" }],
      },
      detect ? context.abort.signal : undefined
    );
    const detection = inspected?.result;
    if (!detection?.detected) {
      decide(contentDecision("instructions", context, {}));
      return answer;
    }
    policy?.recordUntrusted("instructions");
    decide({
      kind: "instructions",
      action: blocking ? "blocked" : "flagged",
      reason: "injection",
      ids: categoriesOf(detection),
      risk: detection.risk,
    });
    if (!blocking) {
      return answer;
    }
    const { instructions: _instructions, ...withoutInstructions } = answer;
    return withoutInstructions;
  };

  const listTools: Handler = async (params, context) => {
    try {
      const result = await server.listTools(params, callOptions(context));
      listed = true;
      if (context.incomplete > 0) {
        decide({
          kind: "tool_list",
          action: incompleteAction,
          reason: INCOMPLETE,
          count: context.incomplete,
        });
      }
      decide({
        kind: "tool_list",
        action: "allowed",
        reason: "listed",
        count:
          isRecord(result) && Array.isArray(result.tools)
            ? result.tools.length
            : 0,
      });
      return result;
    } catch (error) {
      if (error instanceof InjectionDetectedError) {
        listed = true;
        throw new BlockedError(
          `the server's tool list has flagged tools (${error.categories.join(", ")}).`,
          error
        );
      }
      if (isIncompleteError(error)) {
        decide({ kind: "tool_list", action: "blocked", reason: INCOMPLETE });
        throw incompleteRefusal("the server's tool list");
      }
      recordFailure(error, context, { kind: "tool_list", names: {} });
      throw error;
    } finally {
      options.onToolsListed?.();
    }
  };

  /** Lists every page of the server's tools as a request of the proxy's own. */
  const listEveryPage = async (
    envelope: Record<string, unknown> | undefined
  ): Promise<void> => {
    let cursor: string | undefined;
    for (let page = 0; page < MAX_OWN_PAGES; page++) {
      ownIds += 1;
      const context = newContext(`${OWN_ID_PREFIX}${ownIds}`);
      const params = pageParams(envelope, cursor);
      let result: unknown;
      try {
        result = await storage.run(context, () => listTools(params, context));
      } catch (error) {
        if (error instanceof BlockedError) {
          // `--on-flagged-tools throw`: the list was refused, but its flagged tools are known now.
          return;
        }
        throw error;
      }
      cursor =
        isRecord(result) && typeof result.nextCursor === "string"
          ? result.nextCursor
          : undefined;
      if (cursor === undefined) {
        return;
      }
    }
  };

  /**
   * Makes sure the server's tools were checked before a tool is called. A
   * host that calls a tool without listing first, from a cached list or a
   * name an injection gave it, would otherwise reach a poisoned tool, and a
   * policy would have no declared tools to check the call against.
   */
  const toolsChecked = async (params: unknown): Promise<void> => {
    if (!(listed || listing)) {
      // A list the host already asked for does the job; wait for it rather than list twice.
      await Promise.all([...hostListings]);
    }
    if (listing) {
      await listing;
      return;
    }
    if (listed) {
      return;
    }
    const run = listEveryPage(borrowedEnvelope(params)).finally(() => {
      listing = undefined;
    });
    listing = run;
    await run;
  };

  /** `tools/list` from the host, tracked so a tool call that arrives with it waits for it. */
  const hostListTools: Handler = (params, context) => {
    const result = listTools(params, context);
    const settled = result.then(
      () => undefined,
      () => undefined
    );
    hostListings.add(settled);
    settled.finally(() => hostListings.delete(settled));
    return result;
  };

  const callTool: Handler = async (params, context) => {
    const name = nameOf(params);
    if (isRecord(params) && params.task !== undefined) {
      decide({
        kind: "tool_call",
        action: "blocked",
        reason: "task_unsupported",
        tool: name,
      });
      throw new RpcError({
        code: ERROR_CODE.invalidParams,
        message: TASKS_REFUSED,
      });
    }
    await toolsChecked(params);
    context.onForward = () => {
      decide({
        kind: "tool_call",
        action: "allowed",
        reason: "allowed",
        tool: name,
      });
    };
    let result: unknown;
    try {
      result = await server.callTool(params, callOptions(context));
    } catch (error) {
      const refusal = context.forwarded
        ? resultRefusal(name, error)
        : callRefusal(name, error);
      if (!refusal) {
        throw error;
      }
      decide(refusal.decision);
      return refusalResult(refusal.message, params);
    }
    decide(contentDecision("tool_result", context, { tool: name }));
    return result;
  };

  /** A handler for content the server returns with no `isError` to carry a refusal: a block is a JSON-RPC error. */
  const content =
    (
      kind: "resource" | "prompt",
      read: (params: unknown, context: RequestContext) => unknown,
      names: (params: unknown) => Names
    ): Handler =>
    async (params, context) => {
      try {
        const result = await read(params, context);
        decide(contentDecision(kind, context, names(params)));
        return result;
      } catch (error) {
        if (!(error instanceof InjectionDetectedError)) {
          throw error;
        }
        decide({
          kind,
          action: "blocked",
          reason: "injection",
          ids: error.categories,
          risk: error.risk,
          ...names(params),
        });
        throw new BlockedError(
          `the ${kind} was withheld: it looks like a prompt injection (${error.risk} risk: ${error.categories.join(", ")}).`,
          error
        );
      }
    };

  const refuseTask: Handler = () =>
    Promise.reject(
      new RpcError({ code: ERROR_CODE.invalidParams, message: TASKS_REFUSED })
    );

  const handlers = new Map<string, Handler>([
    ["initialize", handshake("initialize")],
    ["server/discover", handshake("server/discover")],
    ...[...TASK_RESULTS].map((method): [string, Handler] => [
      method,
      refuseTask,
    ]),
    ["tools/list", hostListTools],
    ["tools/call", callTool],
    [
      "resources/read",
      content(
        "resource",
        (params, context) => server.readResource(params, callOptions(context)),
        () => ({})
      ),
    ],
    [
      "prompts/get",
      content(
        "prompt",
        (params, context) => server.getPrompt(params, callOptions(context)),
        (params) => ({ prompt: nameOf(params) })
      ),
    ],
  ]);

  /** Logs a failed check, once. */
  const recordFailure = (
    error: unknown,
    context: RequestContext,
    { kind, names }: Subject
  ): void => {
    if (
      !(detect && error instanceof ShieldError) ||
      context.cancelled ||
      recorded.has(error)
    ) {
      return;
    }
    recorded.add(error);
    decide({
      kind: kind === "tool_result" && !context.forwarded ? "tool_call" : kind,
      action: "blocked",
      reason: "detection_failed",
      ...names,
      ids: failureIds(failureOf(error)),
    });
  };

  const answerError = (id: JsonRpcId, error: unknown): void => {
    if (error instanceof CancelledError) {
      return;
    }
    if (error instanceof RpcError) {
      io.toHost(errorLine(id, error.error));
      return;
    }
    if (error instanceof ClosedError) {
      io.toHost(
        errorLine(id, {
          code: ERROR_CODE.connectionClosed,
          message: "Connection closed: the MCP server exited.",
        })
      );
      return;
    }
    if (detect && error instanceof ShieldError) {
      // A hosted check failed. Only its codes are told, never its message.
      const failure = failureOf(error);
      io.toHost(
        errorLine(id, {
          code: ERROR_CODE.internalError,
          message: `${REFUSAL_PREFIX}: the response could not be checked (${failureText(failure)}).`,
          data: { reason: "detection_failed", ...failure },
        })
      );
      return;
    }
    // Anything else is a fault in the proxy. The request fails; it is never passed on unchecked.
    const detail = error instanceof Error ? error.message : String(error);
    io.diagnostic(
      detect
        ? "internal error, request refused"
        : `internal error, request refused: ${detail}`
    );
    io.toHost(
      errorLine(id, {
        code: ERROR_CODE.internalError,
        message: "zeroleaks-shield: internal error, the request was refused.",
      })
    );
  };

  /**
   * The server's error as the host gets it. Hosts often show a failed tool
   * call's error to the model, so its text is checked like a result's.
   */
  const checkedError = async (
    error: JsonRpcError,
    { kind, names, channel }: Subject,
    context: RequestContext
  ): Promise<JsonRpcError> => {
    const text = [error.message, jsonText(error.data)]
      .filter(Boolean)
      .join("\n");
    if (!(channel && text)) {
      return error;
    }
    const inspected = await errors.inspectUnit(
      {
        source: "tool",
        kind: "tool_result",
        fixedChannel: channel,
        parts: [{ text, partType: "error" }],
      },
      detect ? context.abort.signal : undefined
    );
    const detection = inspected?.result;
    if (!detection?.detected) {
      if (context.incomplete > 0) {
        decide(contentDecision(kind, context, names));
      }
      return error;
    }
    const ids = categoriesOf(detection);
    policy?.recordUntrusted(names.tool || kind);
    decide({
      kind,
      action: blocking ? "blocked" : "flagged",
      reason: "injection",
      ids,
      risk: detection.risk,
      ...names,
    });
    if (!blocking) {
      return error;
    }
    return {
      code: error.code,
      message: `${REFUSAL_PREFIX}: the server's error was withheld: it looks like a prompt injection (${detection.risk} risk: ${ids.join(", ")}).`,
      data: { reason: "injection", risk: detection.risk, categories: ids },
    };
  };

  /** The line that answers a request whose handler failed. */
  const failureLine = async (
    error: unknown,
    subject: Subject,
    params: unknown,
    context: RequestContext
  ): Promise<string> => {
    let failure = error;
    try {
      if (failure instanceof ServerError) {
        return errorLine(
          context.id,
          await checkedError(failure.error, subject, context)
        );
      }
    } catch (thrown) {
      failure = thrown;
    }
    if (isIncompleteError(failure)) {
      const { kind, names } = subject;
      decide({ kind, action: "blocked", reason: INCOMPLETE, ...names });
      if (kind === "tool_result") {
        return resultLine(
          context.id,
          refusalResult(
            incompleteText(
              `tool ${shownName(names.tool ?? "")} ran, but its result`
            ),
            params
          )
        );
      }
      failure = incompleteRefusal(`the ${kind}`);
    }
    recordFailure(failure, context, subject);
    throw failure;
  };

  const answer = async (
    method: string,
    handler: Handler,
    params: unknown,
    context: RequestContext
  ): Promise<string> => {
    let result: unknown;
    try {
      result = await handler(params, context);
    } catch (error) {
      return await failureLine(
        error,
        subjectOf(method, params),
        params,
        context
      );
    }
    return resultLine(context.id, result);
  };

  /** Answers a host request with a handler instead of passing it on. */
  const serve = (
    id: JsonRpcId,
    method: string,
    handler: Handler,
    params: unknown
  ): void => {
    const context = newContext(id);
    const key = idKey(id);
    active.set(key, context);
    const answered = storage
      .run(context, async () => {
        try {
          const line = await answer(method, handler, params, context);
          if (!context.cancelled) {
            io.toHost(line);
          }
        } catch (error) {
          if (!context.cancelled) {
            answerError(id, error);
          }
        }
      })
      .catch((error: unknown) => {
        const detail = error instanceof Error ? error.message : String(error);
        io.diagnostic(`could not answer a request: ${detail}`);
      })
      .finally(() => {
        if (active.get(key) === context) {
          active.delete(key);
        }
        inflight.delete(answered);
      });
    inflight.add(answered);
  };

  /** Stops waiting for a request the host cancelled. The notification itself still goes to the server. */
  const cancel = (params: unknown): void => {
    const id = isRecord(params) ? params.requestId : undefined;
    if (!isJsonRpcId(id)) {
      return;
    }
    const key = idKey(id);
    const context = active.get(key);
    if (!context) {
      passed.cancel(key);
      return;
    }
    context.cancelled = true;
    context.abort.abort();
    const waiting = pending.get(key);
    if (waiting) {
      pending.delete(key);
      waiting.reject(new CancelledError());
    }
  };

  const refuseRequest = (id: JsonRpcId, message: string): void => {
    io.diagnostic(`request refused: ${message}`);
    io.toHost(errorLine(id, { code: ERROR_CODE.invalidRequest, message }));
  };

  /** Why a host request can't use `id`, if it can't. */
  const idProblem = (id: JsonRpcId): string | undefined => {
    if (typeof id === "string" && id.startsWith(OWN_ID_PREFIX)) {
      return "zeroleaks-shield: this request id is reserved.";
    }
    const key = idKey(id);
    return active.has(key) || passed.has(key)
      ? "zeroleaks-shield: a request with this id is still in progress."
      : undefined;
  };

  const hostRequest = (
    id: JsonRpcId,
    method: string,
    params: unknown,
    raw: string
  ): void => {
    const problem = idProblem(id);
    if (problem) {
      refuseRequest(id, problem);
      return;
    }
    // Forget a cancelled request that used this id.
    passed.take(idKey(id));
    const handler = handlers.get(method);
    if (handler) {
      serve(id, method, handler, params);
      return;
    }
    passed.add(id);
    io.toServer(raw);
  };

  const hostMessage = (message: unknown, raw: string): void => {
    if (isJsonObject(message) && typeof message.method === "string") {
      const { id, method, params } = message;
      if (isJsonRpcId(id)) {
        hostRequest(id, method, params, raw);
        return;
      }
      if (handlers.has(method)) {
        // Without an id its answer could not be matched, and so not checked.
        io.diagnostic(
          "the host sent a request without a usable id; it was not passed on"
        );
        return;
      }
      if (method === "notifications/cancelled") {
        cancel(params);
      }
    }
    io.toServer(raw);
  };

  const drop = (what: string): void => {
    io.diagnostic(`the server sent ${what}; it was not passed on`);
  };

  const forward = (build: () => string): void => {
    const line = lineOf(build);
    if (line === undefined) {
      drop("a message nested too deeply");
      return;
    }
    io.toHost(line);
  };

  /** Hands a server's answer to the checked request waiting for it. */
  const settle = (waiting: Pending, message: ServerMessage): void => {
    if (message.kind === "result" && isJsonObject(message.result)) {
      waiting.resolve(message.result);
      return;
    }
    const error = message.kind === "error" ? errorOf(message.error) : undefined;
    if (error) {
      waiting.reject(new ServerError(error));
      return;
    }
    io.diagnostic("the server sent an invalid response; the request failed");
    waiting.reject(invalidAnswer());
  };

  const passAnswer = (id: JsonRpcId, message: ServerMessage): void => {
    if (message.kind === "result") {
      forward(() => resultLine(id, message.result));
    } else if (message.kind === "error") {
      forward(() => errorLine(id, message.error as JsonRpcError));
    } else {
      io.diagnostic("the server sent an invalid response; the request failed");
      io.toHost(errorLine(id, invalidAnswer().error));
    }
  };

  const serverMessage = (value: unknown): void => {
    const message = serverMessageOf(value);
    if (message.kind === "call") {
      forward(() => callLine(message));
      return;
    }
    if (message.id === undefined) {
      drop("a message that is not valid JSON-RPC");
      return;
    }
    const key = idKey(message.id);
    const waiting = pending.get(key);
    if (waiting) {
      pending.delete(key);
      settle(waiting, message);
      return;
    }
    const id = passed.take(key);
    if (id === undefined) {
      drop("a response to no open request");
      return;
    }
    passAnswer(id, message);
  };

  /** Hands each message of a line to `handle`: a line holds one message, or a batch of them in an array. */
  const each = (
    parsed: unknown,
    line: string,
    handle: (message: unknown, raw: string) => void
  ): void => {
    if (!Array.isArray(parsed)) {
      handle(parsed, line);
      return;
    }
    for (const message of parsed) {
      handle(message, JSON.stringify(message));
    }
  };

  return {
    fromHost(line) {
      const parsed = parse(line);
      if (parsed === INVALID) {
        io.toHost(
          errorLine(null, {
            code: ERROR_CODE.parseError,
            message: "Parse error",
          })
        );
        return;
      }
      each(parsed, line, hostMessage);
    },
    fromServer(line) {
      const parsed = parse(line);
      if (parsed === INVALID) {
        // Passing it on would corrupt the host's protocol stream.
        io.diagnostic(
          "the server wrote a line to stdout that is not JSON; it was not passed on"
        );
        return;
      }
      each(parsed, line, serverMessage);
    },
    serverClosed() {
      closed = true;
      const waiting = [...pending.values()];
      pending.clear();
      passed.clear();
      for (const request of waiting) {
        request.reject(new ClosedError());
      }
    },
    async idle() {
      while (inflight.size > 0) {
        await Promise.all([...inflight]);
      }
    },
  };
}
