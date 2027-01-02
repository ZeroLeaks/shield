/**
 * Wraps an MCP client (`@modelcontextprotocol/sdk`): the tools a server
 * lists are checked for tool poisoning, what its tools, resources, and
 * prompts return is checked for injection before it reaches a model, and
 * with a tool policy, each tool call is checked against it first.
 */

import type { ShieldChannel } from "../channels";
import { type DetectResult, RISK_ORDER } from "../detect";
import { cloneResult } from "../detection-cache";
import { detectorChannel } from "../detector-hooks";
import {
  InjectionDetectedError,
  OutputBlockedError,
  ToolPolicyError,
} from "../errors";
import { isHostedResult } from "../hosted-result";
import { type ScanOutputOptions, scanOutputText } from "../output/scan";
import { atLeast } from "../output/util";
import type { ToolPolicy } from "../policy";
import {
  changedSincePinned,
  pinTools,
  type ScanToolsOptions,
  scanToolsAsync,
  type ToolDefinition,
  type ToolPins,
  type ToolScanResult,
} from "../tools";
import {
  asRecord,
  isJsonObject,
  isNonEmptyString,
  isRecord,
} from "../type-guards";
import { createShield, jsonText, type ShieldProviderOptions } from "./guard";
import { injectionError, refuseRedaction } from "./input-guard";
import { requestSignal, type ShieldContentKind } from "./input-scan";
import {
  decodeTextBlob,
  fileText,
  joined,
  list,
  str,
  withOverrides,
} from "./shared";

export interface ShieldMcpOptions
  extends Pick<
    ShieldProviderOptions,
    | "detect"
    | "scanToolResults"
    | "onDetection"
    | "onInjectionDetected"
    | "resolveChannel"
    | "toolChannels"
    | "contentChannels"
    | "onIncompleteCoverage"
    | "onCoverageWarning"
  > {
  /**
   * Options for checking the tools `listTools` returns with `scanTools`, or
   * `false` to leave them unchecked. Default: the detect options tool
   * results use.
   */
  scanTools?: ScanToolsOptions | false;
  /**
   * What happens to a tool `scanTools` flags: `"drop"` (default) leaves it
   * out of the list, `"throw"` throws `InjectionDetectedError` with source
   * `"tool"`, and `"warn"` keeps it.
   */
  onFlaggedTools?: "drop" | "throw" | "warn";
  /** Called with each flagged tool and its scan result, in every mode. */
  onToolFlagged?: (tool: ToolDefinition, result: ToolScanResult) => void;
  /**
   * Pins each tool's definition the first time `listTools` returns it
   * unflagged, and flags the tool as `changed_since_pinned` when a later
   * list returns a different definition (a "rug pull"). Pass an object to
   * keep pins across sessions: the client adds new tools to it, so save it
   * with `JSON.stringify` and pass it back next time. To accept a changed
   * tool, delete its entry. `false` turns pinning off. Default: pins kept
   * for the life of the wrapped client.
   */
  pins?: ToolPins | false;
  /**
   * Refuse `callTool` for a tool the latest `listTools` flagged, with
   * `InjectionDetectedError`, before the server is called. Dropping a tool
   * only hides it from the list; this stops a call to it by name. Default
   * `true`, except with `onFlaggedTools: "warn"`.
   */
  blockFlaggedToolCalls?: boolean;
  /**
   * Checks the arguments of every `callTool` with `scanOutputText()` before
   * the server is called, and throws `OutputBlockedError` for any high or
   * critical finding, such as a credential or a link that carries data out.
   * `false` turns it off. Default: the `scanOutputText()` defaults, secrets
   * and exfiltration links.
   */
  scanArguments?: ScanOutputOptions | false;
  /**
   * A tool policy from `createToolPolicy()`, for one session. The tools
   * `listTools` returns are declared to it, as this client's own, `callTool`
   * runs `policy.checkAsync()` before the server is called and throws
   * `ToolPolicyError` when the policy refuses the call, and each tool result
   * is recorded with `policy.recordResult()`, flagged when detection found an
   * injection in it. A resource or prompt with an injection is recorded
   * with `policy.recordUntrusted()`. Default: none.
   */
  policy?: ToolPolicy;
}

/** Text of tool call arguments for the output detectors. */
function argumentText(args: unknown): string {
  if (typeof args === "string") {
    return args;
  }
  try {
    return JSON.stringify(args) ?? "";
  } catch {
    return "";
  }
}

/** A text field, or the strings inside a value that should have been one. */
function fieldText(value: unknown): string {
  return typeof value === "string" ? value : jsonText(value);
}

/** The entries of a list field. A lone value in its place counts as one. */
function entries(value: unknown): unknown[] {
  return value === undefined || value === null || Array.isArray(value)
    ? list(value)
    : [value];
}

const RE_URI_SUFFIX = /[?#].*$/;

function blobText(resource: Record<string, unknown>): string {
  const { blob, mimeType, uri } = resource;
  if (typeof blob !== "string") {
    return fieldText(blob);
  }
  const known = decodeTextBlob(blob, mimeType);
  if (known) {
    return known;
  }
  const name = typeof uri === "string" ? uri.replace(RE_URI_SUFFIX, "") : "";
  return fileText(blob, mimeType, name);
}

/**
 * Text of a resource's contents. Both `text` and `blob` are read when both
 * are there, since clients differ in which one they take.
 */
function contentsText(resource: unknown): string {
  if (!isJsonObject(resource)) {
    return jsonText(resource);
  }
  return joined([fieldText(resource.text), blobText(resource)]);
}

/** Text a model reads from a content block: text, an embedded resource, or a resource link's title and description. */
function blockText(block: unknown): string {
  if (!isJsonObject(block)) {
    return jsonText(block);
  }
  switch (block.type) {
    case "text":
      return fieldText(block.text);
    case "resource":
      return contentsText(block.resource);
    case "resource_link":
      return [block.title, block.description]
        .filter(isNonEmptyString)
        .join("\n");
    case "image":
    case "audio":
      return "";
    default: {
      // A block MCP doesn't define may still be shown by a lenient host.
      const { type: _type, _meta, annotations: _a, ...rest } = block;
      return jsonText(rest);
    }
  }
}

/**
 * Text of a tool call result: its content blocks, the strings in its
 * structured content, and a legacy `toolResult`.
 */
function toolResultText(result: unknown): string {
  if (!isRecord(result)) {
    return "";
  }
  const texts = entries(result.content).map(blockText);
  if (result.structuredContent !== undefined) {
    texts.push(jsonText(result.structuredContent));
  }
  if (result.toolResult !== undefined) {
    texts.push(jsonText(result.toolResult));
  }
  return joined(texts);
}

function resourcesText(result: unknown): string {
  return isRecord(result)
    ? joined(entries(result.contents).map(contentsText))
    : "";
}

/** Text of a prompt: its description and every message's content. */
function promptText(result: unknown): string {
  if (!isRecord(result)) {
    return "";
  }
  const texts = entries(result.messages).map((message) =>
    isJsonObject(message)
      ? joined(entries(message.content).map(blockText))
      : jsonText(message)
  );
  return joined([fieldText(result.description), ...texts]);
}

function isFlagged(scan: ToolScanResult): boolean {
  return scan.result.detected || scan.issues.length > 0;
}

/**
 * One error for every flagged tool: the highest risk found, or `"low"` when
 * the tools were flagged only for issues, and every category and issue.
 */
function flaggedToolsError(
  flagged: ToolScanResult[],
  channel: ShieldChannel
): InjectionDetectedError {
  let risk = 1;
  const scores = flagged.flatMap((scan) =>
    scan.result.score === undefined ? [] : [scan.result.score]
  );
  const [first] = flagged;
  const applied =
    first && isHostedResult(first.result)
      ? first.result.shield.channel
      : undefined;
  const categories = new Set<string>();
  for (const scan of flagged) {
    if (scan.result.detected) {
      risk = Math.max(risk, RISK_ORDER.indexOf(scan.result.risk));
    }
    for (const match of scan.result.matches) {
      categories.add(match.category);
    }
    for (const issue of scan.issues) {
      categories.add(issue);
    }
  }
  return new InjectionDetectedError(RISK_ORDER[risk], [...categories], "tool", {
    channel: applied ?? channel,
    score: scores.length > 0 ? Math.max(...scores) : undefined,
  });
}

function toolScanOptions(options: ShieldMcpOptions): ScanToolsOptions | null {
  if (options.scanTools === false) {
    return null;
  }
  if (options.scanTools) {
    return options.scanTools;
  }
  // Borrowed options keep their detectors but not their channel: a tool
  // list is read as `mcp_description`.
  const borrowed =
    typeof options.scanToolResults === "object"
      ? options.scanToolResults
      : options.detect || {};
  const { channel: _channel, ...rest } = borrowed;
  return rest;
}

/**
 * The channel a method's results are checked with: the `scanToolResults`
 * channel the caller set, or the one set on the hosted detector in use,
 * else the method's own. A `detect` channel describes user messages and
 * never applies here.
 */
function resultChannel(
  options: ShieldMcpOptions,
  methodDefault: ShieldChannel
): ShieldChannel {
  const explicit =
    typeof options.scanToolResults === "object"
      ? options.scanToolResults.channel
      : detectorChannel(options.detect || {});
  return explicit ?? methodDefault;
}

/**
 * The definition an MCP client reads from `tool`: its own fields. A
 * `function` object beside them is not part of MCP and is left out.
 */
function mcpDefinition(tool: unknown): ToolDefinition {
  if (isJsonObject(tool) && asRecord(tool.function) && "name" in tool) {
    const { function: _nested, ...own } = tool;
    return own;
  }
  return tool as ToolDefinition;
}

/** `scan`, flagged too when an overlapping list pinned another definition meanwhile. */
function repinned(
  scan: ToolScanResult,
  tool: ToolDefinition,
  pins: ToolPins | null
): ToolScanResult {
  if (
    !pins ||
    scan.issues.includes("changed_since_pinned") ||
    !changedSincePinned(tool, pins)
  ) {
    return scan;
  }
  return { ...scan, issues: [...scan.issues, "changed_since_pinned"] };
}

interface Page {
  order: number;
  tools: ToolDefinition[];
}

/**
 * Keeps what overlapping `listTools` calls leave behind the same as if they
 * had finished in the order they were made. Calls are numbered when made.
 */
function createListOrder() {
  let made = 0;
  const running = new Set<number>();
  /** The call that last decided each tool. Kept only while calls overlap. */
  const decided = new Map<string, number>();
  /** The latest call without a cursor that was applied. */
  let base = 0;
  let pages: Page[] = [];

  return {
    begin(): number {
      made += 1;
      running.add(made);
      return made;
    },
    end(order: number): void {
      running.delete(order);
      if (running.size === 0) {
        decided.clear();
      }
    },
    /** Whether call `order` may decide `name`: no later call has. */
    claim(name: string, order: number): boolean {
      if ((decided.get(name) ?? 0) > order) {
        return false;
      }
      if (running.size > 1) {
        decided.set(name, order);
      }
      return true;
    },
    /**
     * Every tool to declare once call `order` adds its page, or `undefined`
     * when a later call already started a new list.
     */
    declare(
      tools: ToolDefinition[],
      order: number,
      nextPage: boolean
    ): ToolDefinition[] | undefined {
      if (order < base) {
        return;
      }
      if (!nextPage) {
        base = order;
        pages = pages.filter((page) => page.order > order);
      }
      pages = [...pages, { order, tools }].sort((a, b) => a.order - b.order);
      return pages.length === 1 ? tools : pages.flatMap((page) => page.tools);
    },
  };
}

type Method = (...args: unknown[]) => Promise<unknown>;

/** Tells apart the tools each wrapped client declares to a shared policy. */
let policySources = 0;

interface McpClient {
  listTools(...args: unknown[]): unknown;
  callTool(...args: unknown[]): unknown;
  readResource(...args: unknown[]): unknown;
  getPrompt(...args: unknown[]): unknown;
}

/**
 * Wraps an MCP `Client` so tool lists are checked for tool poisoning and
 * flagged tools are dropped, and tool results, resources, and prompts are
 * checked for injection like tool results in the other wrappers. With
 * `policy`, every tool call must pass a tool policy from
 * `createToolPolicy()` before the server is called.
 *
 * @example
 * ```ts
 * import { Client } from "@modelcontextprotocol/sdk/client/index.js";
 * import { shieldMcpClient } from "@zeroleaks/shield/mcp";
 *
 * const client = shieldMcpClient(new Client({ name: "agent", version: "1.0.0" }));
 * await client.connect(transport);
 * const { tools } = await client.listTools(); // flagged tools left out
 * ```
 */
export function shieldMcpClient<
  // Method syntax makes the parameter check bivariant, so the SDK's
  // `Client`, whose methods take specific param types, satisfies it.
  T extends McpClient,
>(client: T, options: ShieldMcpOptions = {}): T {
  refuseRedaction(options, "shieldMcpClient");
  const { input } = createShield(options);
  const scanOptions = toolScanOptions(options);
  const definitionChannel = scanOptions?.channel ?? "mcp_description";
  const mode = options.onFlaggedTools ?? "drop";
  const pins: ToolPins | null =
    options.pins === false ? null : (options.pins ?? Object.create(null));
  const blockCalls =
    scanOptions !== null && (options.blockFlaggedToolCalls ?? mode !== "warn");
  const argumentOptions =
    options.scanArguments === false ? null : (options.scanArguments ?? {});
  /** Tools the latest list flagged, by name, with their scan results. */
  const flaggedByName = new Map<string, ToolScanResult>();
  const { policy } = options;
  policySources += 1;
  const policySource = `mcp:${policySources}`;
  const lists = createListOrder();
  const blocking = (options.onDetection ?? "block") === "block";

  /** Declares the tools a list returned; a page fetched with a cursor adds to the pages before it. */
  const declare = (tools: unknown[], args: unknown[], order: number): void => {
    if (!policy) {
      return;
    }
    const page = tools.filter(isRecord).map(mcpDefinition);
    const nextPage = isRecord(args[0]) && typeof args[0].cursor === "string";
    const declared = lists.declare(page, order, nextPage);
    if (declared) {
      policy.declareTools(declared, policySource);
    }
  };

  /** Adds the pins `pinTools` made for `tools` to `pins` itself, which the caller may have passed in. */
  const pinNew = (tools: ToolDefinition[]): void => {
    if (!pins) {
      return;
    }
    const added = pinTools(tools, pins);
    for (const name of Object.keys(added)) {
      if (Object.getOwnPropertyDescriptor(pins, name) === undefined) {
        Object.defineProperty(pins, name, {
          value: added[name],
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
  };

  /** Checks the text of a result, reporting to `onInjectionDetected`. */
  const inspect = async (
    result: unknown,
    textOf: (result: unknown) => string,
    channel: ShieldChannel,
    where: { kind: ShieldContentKind; method: string; toolName?: string },
    args: unknown[]
  ) => {
    const text = input.tool ? textOf(result) : "";
    return text
      ? await input.inspectUnit(
          {
            source: "tool",
            kind: where.kind,
            toolName: where.toolName,
            fixedChannel: channel,
            parts: [{ text, part: result, partType: where.method }],
          },
          requestSignal(...args.slice(1))
        )
      : undefined;
  };

  const throwIfBlocking = (
    found: { result: DetectResult; channel: ShieldChannel } | undefined
  ): void => {
    if (found?.result.detected && blocking) {
      throw injectionError(found.result, "tool", found.channel);
    }
  };

  /** Calls `method` and checks the text `textOf` finds in its result as a tool result. */
  const checked =
    (
      method: Method,
      textOf: (result: unknown) => string,
      source: string,
      kind: ShieldContentKind,
      channel: ShieldChannel
    ): Method =>
    async (...args) => {
      const result = await method(...args);
      const found = await inspect(
        result,
        textOf,
        channel,
        {
          kind,
          method: source,
          toolName: isRecord(args[0]) ? str(args[0].name) : undefined,
        },
        args
      );
      if (found?.result.detected) {
        policy?.recordUntrusted(source);
      }
      throwIfBlocking(found);
      return result;
    };

  const remember = (scan: ToolScanResult, order: number): void => {
    if (!lists.claim(scan.name, order)) {
      return;
    }
    if (isFlagged(scan)) {
      flaggedByName.set(scan.name, scan);
    } else {
      flaggedByName.delete(scan.name);
    }
  };

  const listInOrder = async (
    order: number,
    args: unknown[]
  ): Promise<unknown> => {
    const result = await client.listTools(...args);
    if (!(isRecord(result) && Array.isArray(result.tools))) {
      return result;
    }
    const tools: unknown[] = result.tools;
    if (!scanOptions) {
      declare(tools, args, order);
      return result;
    }
    const definitions = tools.map(mcpDefinition);
    const scans = (
      await scanToolsAsync(definitions, {
        ...scanOptions,
        pins: pins ?? undefined,
        ...(requestSignal(...args.slice(1))
          ? { signal: requestSignal(...args.slice(1)) }
          : {}),
      })
    ).tools.map((scan, i) => ({
      ...repinned(scan, definitions[i], pins),
      result: input.enforceCoverage(scan.result, "tool"),
    }));
    const flagged = new Set<number>();
    const clean: ToolDefinition[] = [];
    for (const [i, scan] of scans.entries()) {
      remember(scan, order);
      if (isFlagged(scan)) {
        flagged.add(i);
        options.onToolFlagged?.(tools[i] as ToolDefinition, cloneResult(scan));
      } else {
        clean.push(definitions[i]);
      }
    }
    pinNew(clean);
    declare(mode === "warn" ? tools : clean, args, order);
    if (flagged.size === 0 || mode === "warn") {
      return result;
    }
    if (mode === "throw") {
      throw flaggedToolsError(
        scans.filter((_, i) => flagged.has(i)),
        definitionChannel
      );
    }
    return { ...result, tools: tools.filter((_, i) => !flagged.has(i)) };
  };

  const listTools: Method = async (...args) => {
    const order = lists.begin();
    try {
      return await listInOrder(order, args);
    } finally {
      lists.end(order);
    }
  };

  const callTool: Method = async (...args) => {
    const params = isRecord(args[0]) ? args[0] : undefined;
    const name = typeof params?.name === "string" ? params.name : "";
    const flaggedScan = blockCalls ? flaggedByName.get(name) : undefined;
    if (flaggedScan) {
      throw flaggedToolsError([flaggedScan], definitionChannel);
    }
    if (argumentOptions && params && params.arguments !== undefined) {
      const scan = scanOutputText(
        argumentText(params.arguments),
        argumentOptions
      );
      const high = scan.findings.filter((f) => atLeast(f.severity, "high"));
      if (high.length > 0) {
        throw new OutputBlockedError(high);
      }
    }
    if (policy) {
      const decision = await policy.checkAsync({
        name,
        arguments: params?.arguments,
        source: policySource,
      });
      if (!decision.allowed) {
        throw new ToolPolicyError(decision);
      }
    }
    const result = await client.callTool(...args);
    const found = await inspect(
      result,
      toolResultText,
      resultChannel(options, "tool_result"),
      { kind: "tool_result", method: "callTool", toolName: name || undefined },
      args
    );
    policy?.recordResult(name, { flagged: Boolean(found?.result.detected) });
    throwIfBlocking(found);
    return result;
  };

  return withOverrides(client, {
    listTools,
    callTool,
    readResource: checked(
      async (...args) => await client.readResource(...args),
      resourcesText,
      "readResource",
      "document",
      resultChannel(options, "tool_result")
    ),
    getPrompt: checked(
      async (...args) => await client.getPrompt(...args),
      promptText,
      "getPrompt",
      "message",
      // A server's prompt template has no channel of its own yet.
      resultChannel(options, "unspecified")
    ),
  });
}
