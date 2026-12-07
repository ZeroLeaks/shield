/**
 * The MCP proxy's message logic, without the processes around it. It sits
 * between an MCP host and a stdio MCP server and reads every JSON-RPC
 * message in both directions. Five requests from the host are answered
 * through `shieldMcpClient`, so the checks are the SDK wrapper's own:
 * `initialize`, `tools/list`, `tools/call`, `resources/read`, and
 * `prompts/get`. Every other message is passed on as the line it arrived as.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import type { DetectResult } from "../detect";
import {
  InjectionDetectedError,
  OutputBlockedError,
  ToolPolicyError,
} from "../errors";
import type { ToolPolicy } from "../policy";
import { createShield } from "../providers/guard";
import { shieldMcpClient } from "../providers/mcp";
import type { ToolPins, ToolScanResult } from "../tools";
import { isRecord } from "../type-guards";
import type { OnDetection, OnFlaggedTools } from "./args";
import { type Decision, type DecisionLog, loggedName } from "./decision-log";
import {
  ERROR_CODE,
  errorLine,
  idKey,
  isJsonRpcId,
  type JsonRpcError,
  type JsonRpcId,
  requestLine,
  resultLine,
} from "./jsonrpc";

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
  /** What happens to a tool result, resource, prompt, or server instructions with an injection. Default `"block"`. */
  onDetection?: OnDetection;
  /** What happens to a tool `tools/list` flags. Default `"drop"`. */
  onFlaggedTools?: OnFlaggedTools;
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
  /** The latest injection detection reported while the request was handled. */
  detection?: DetectResult;
  /** Runs once, just before the request is sent to the server. */
  onForward?: () => void;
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
/** Ids of requests the proxy makes itself, which no host uses. */
const OWN_ID_PREFIX = "zeroleaks-shield-";
/** The most pages of tools the proxy lists on its own before a tool call. */
const MAX_OWN_PAGES = 100;
const MAX_NAME_IN_MESSAGE = 64;
const INVALID = Symbol("invalid JSON");

function parse(line: string): unknown {
  try {
    return JSON.parse(line);
  } catch {
    return INVALID;
  }
}

/** A name in a sentence for the model: quoted, and cut at 64 characters. */
function shown(name: string): string {
  return JSON.stringify(
    name.length > MAX_NAME_IN_MESSAGE
      ? `${name.slice(0, MAX_NAME_IN_MESSAGE)}...`
      : name
  );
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
        risk: error.risk,
      },
      message: `tool ${shown(name)} was flagged when the server listed it (${ids.join(", ")}). ${notSent}`,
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
      message: `the arguments for tool ${shown(name)} carry ${ids.join(", ")}. ${notSent}`,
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
    message: `tool ${shown(name)} ran, but its result was withheld: it looks like a prompt injection (${error.risk} risk: ${error.categories.join(", ")}).`,
  };
}

/**
 * A refused tool call, as the host sees it. It is a tool result with
 * `isError`, not a JSON-RPC error, because MCP has hosts hand `isError`
 * results to the model as the tool's output, so the model reads why the call
 * was refused and can go on without it. Hosts treat a JSON-RPC error on
 * `tools/call` as a broken server, and many show the model nothing of it.
 */
function refusalResult(message: string): unknown {
  return {
    content: [{ type: "text", text: `${REFUSAL_PREFIX}: ${message}` }],
    isError: true,
  };
}

/** The decision for content that came back and was not blocked: clean, or flagged in warn mode. */
function contentDecision(
  kind: Decision["kind"],
  context: RequestContext,
  names: Pick<Decision, "tool" | "prompt">
): Decision {
  const { detection } = context;
  return detection
    ? {
        kind,
        action: "flagged",
        reason: "injection",
        ids: categoriesOf(detection),
        risk: detection.risk,
        ...names,
      }
    : { kind, action: "allowed", reason: "clean", ...names };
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
  const inflight = new Set<Promise<void>>();
  const { input } = createShield({ onDetection });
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
    context.forwarded = true;
    context.onForward?.();
    return new Promise((resolve, reject) => {
      pending.set(idKey(context.id), { resolve, reject });
      io.toServer(requestLine(context.id, method, params));
    });
  };

  /** The wrapped server, as the `Client` methods `shieldMcpClient` replaces. */
  const server = shieldMcpClient(
    {
      async listTools(params?: unknown): Promise<unknown> {
        const result = await request("tools/list", params);
        listed = true;
        return result;
      },
      callTool: (params?: unknown) => request("tools/call", params),
      readResource: (params?: unknown) => request("resources/read", params),
      getPrompt: (params?: unknown) => request("prompts/get", params),
    },
    {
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
        decide({
          kind: "tool_list",
          action: actions[mode],
          reason: scan.result.detected
            ? "injection"
            : (scan.issues[0] ?? "flagged"),
          tool: scan.name,
          ids: [...categoriesOf(scan.result), ...scan.issues],
          risk: scan.result.detected ? scan.result.risk : undefined,
        });
      },
    }
  );

  /**
   * Passes on the server's answer to `initialize`, less what the proxy
   * can't check. `instructions` is text the server wrote for the host's
   * model, so it is checked like a tool result. The `tasks` capability is
   * removed: a tool call run as a task returns its result through
   * `tasks/result`, which the proxy doesn't read.
   */
  const initialize: Handler = async (params) => {
    const result = await request("initialize", params);
    if (!isRecord(result)) {
      return result;
    }
    let answer: Record<string, unknown> = result;
    if (isRecord(result.capabilities) && "tasks" in result.capabilities) {
      const { tasks: _tasks, ...capabilities } = result.capabilities;
      answer = { ...answer, capabilities };
    }
    if (typeof result.instructions !== "string" || result.instructions === "") {
      return answer;
    }
    const detection = await input.inspect(result.instructions, "tool");
    if (!detection?.detected) {
      decide({ kind: "instructions", action: "allowed", reason: "clean" });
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

  const listTools: Handler = async (params) => {
    try {
      const result = await server.listTools(params);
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
        throw new BlockedError(
          `the server's tool list has flagged tools (${error.categories.join(", ")}).`,
          error
        );
      }
      throw error;
    } finally {
      options.onToolsListed?.();
    }
  };

  /** Lists every page of the server's tools as a request of the proxy's own. */
  const listEveryPage = async (): Promise<void> => {
    let cursor: string | undefined;
    for (let page = 0; page < MAX_OWN_PAGES; page++) {
      ownIds += 1;
      const context = newContext(`${OWN_ID_PREFIX}${ownIds}`);
      const params = cursor === undefined ? undefined : { cursor };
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
  const toolsChecked = async (): Promise<void> => {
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
    const run = listEveryPage().finally(() => {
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
        message: `${REFUSAL_PREFIX}: tool calls that run as tasks are not supported through the proxy.`,
      });
    }
    await toolsChecked();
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
      result = await server.callTool(params);
    } catch (error) {
      const refusal = context.forwarded
        ? resultRefusal(name, error)
        : callRefusal(name, error);
      if (!refusal) {
        throw error;
      }
      decide(refusal.decision);
      return refusalResult(refusal.message);
    }
    decide(contentDecision("tool_result", context, { tool: name }));
    return result;
  };

  /** A handler for content the server returns with no `isError` to carry a refusal: a block is a JSON-RPC error. */
  const content =
    (
      kind: "resource" | "prompt",
      read: (params: unknown) => unknown,
      names: (params: unknown) => Pick<Decision, "prompt">
    ): Handler =>
    async (params, context) => {
      try {
        const result = await read(params);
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

  const handlers = new Map<string, Handler>([
    ["initialize", initialize],
    ["tools/list", hostListTools],
    ["tools/call", callTool],
    [
      "resources/read",
      content(
        "resource",
        (params) => server.readResource(params),
        () => ({})
      ),
    ],
    [
      "prompts/get",
      content(
        "prompt",
        (params) => server.getPrompt(params),
        (params) => ({ prompt: nameOf(params) })
      ),
    ],
  ]);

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
    // Anything else is a fault in the proxy. The request fails; it is never passed on unchecked.
    const detail = error instanceof Error ? error.message : String(error);
    io.diagnostic(`internal error, request refused: ${detail}`);
    io.toHost(
      errorLine(id, {
        code: ERROR_CODE.internalError,
        message: "zeroleaks-shield: internal error, the request was refused.",
      })
    );
  };

  /** Answers a host request with a handler instead of passing it on. */
  const serve = (id: JsonRpcId, handler: Handler, params: unknown): void => {
    const context = newContext(id);
    const key = idKey(id);
    active.set(key, context);
    const answered = storage
      .run(context, async () => {
        try {
          io.toHost(resultLine(id, await handler(params, context)));
        } catch (error) {
          answerError(id, error);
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
      return;
    }
    context.cancelled = true;
    const waiting = pending.get(key);
    if (waiting) {
      pending.delete(key);
      waiting.reject(new CancelledError());
    }
  };

  const hostMessage = (message: unknown, raw: string): void => {
    if (isRecord(message) && typeof message.method === "string") {
      const handler = handlers.get(message.method);
      if (handler && isJsonRpcId(message.id)) {
        serve(message.id, handler, message.params);
        return;
      }
      if (message.method === "notifications/cancelled") {
        cancel(message.params);
      }
    }
    io.toServer(raw);
  };

  const serverMessage = (message: unknown, raw: string): void => {
    const isResponse =
      isRecord(message) &&
      typeof message.method !== "string" &&
      isJsonRpcId(message.id);
    if (!isResponse) {
      io.toHost(raw);
      return;
    }
    const id = message.id as JsonRpcId;
    const key = idKey(id);
    const waiting = pending.get(key);
    if (waiting) {
      pending.delete(key);
      if (isRecord(message.error)) {
        // The server's own error reaches the host as the server sent it.
        waiting.reject(new RpcError(message.error as unknown as JsonRpcError));
      } else {
        waiting.resolve(message.result);
      }
      return;
    }
    const own = typeof id === "string" && id.startsWith(OWN_ID_PREFIX);
    if (!own) {
      io.toHost(raw);
    }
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
