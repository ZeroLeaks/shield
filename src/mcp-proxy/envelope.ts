/**
 * The parts of MCP's per-request envelope (protocol 2026-07-28) and of its
 * task support that the proxy reads or rewrites.
 */

import { hasOwn, isJsonObject } from "../type-guards";

type Fields = Record<string, unknown>;

const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
const CLIENT_KEY = "io.modelcontextprotocol/clientInfo";
const CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities";
const TASKS_EXTENSION = "io.modelcontextprotocol/tasks";

/** `capabilities` without task support, or itself when it declares none. */
export function withoutTasks(capabilities: unknown): unknown {
  if (!isJsonObject(capabilities)) {
    return capabilities;
  }
  const { extensions } = capabilities;
  const extended =
    isJsonObject(extensions) && hasOwn(extensions, TASKS_EXTENSION);
  if (!(extended || hasOwn(capabilities, "tasks"))) {
    return capabilities;
  }
  const { tasks: _tasks, ...rest } = capabilities;
  if (!extended) {
    return rest;
  }
  const { [TASKS_EXTENSION]: _extension, ...others } = extensions;
  return { ...rest, extensions: others };
}

/** The `_meta` of a request that carries its own protocol version. */
function envelopeOf(params: unknown): Fields | undefined {
  const meta = isJsonObject(params) ? params._meta : undefined;
  return isJsonObject(meta) && typeof meta[VERSION_KEY] === "string"
    ? meta
    : undefined;
}

/** Whether the request follows the protocol in which every result states its `resultType`. */
export function isModern(params: unknown): boolean {
  return envelopeOf(params) !== undefined;
}

/** Request params whose client capabilities no longer offer tasks. */
export function withoutClientTasks(params: unknown): unknown {
  const meta = envelopeOf(params);
  if (!(meta && isJsonObject(params))) {
    return params;
  }
  const capabilities = withoutTasks(meta[CAPABILITIES_KEY]);
  return capabilities === meta[CAPABILITIES_KEY]
    ? params
    : { ...params, _meta: { ...meta, [CAPABILITIES_KEY]: capabilities } };
}

/** The envelope a request of the proxy's own needs on behalf of `params`. */
export function borrowedEnvelope(params: unknown): Fields | undefined {
  const meta = envelopeOf(withoutClientTasks(params));
  if (!meta) {
    return;
  }
  const borrowed: Fields = {};
  for (const key of [VERSION_KEY, CLIENT_KEY, CAPABILITIES_KEY]) {
    if (hasOwn(meta, key)) {
      borrowed[key] = meta[key];
    }
  }
  return borrowed;
}

/** Params for one page of a list the proxy asks for itself. */
export function pageParams(
  envelope: Fields | undefined,
  cursor: string | undefined
): Fields | undefined {
  if (cursor === undefined && !envelope) {
    return;
  }
  return {
    ...(envelope ? { _meta: envelope } : {}),
    ...(cursor === undefined ? {} : { cursor }),
  };
}

/** Whether a result hands out a task whose outcome would come later. */
export function isTaskResult(result: Fields): boolean {
  return result.resultType === "task";
}
