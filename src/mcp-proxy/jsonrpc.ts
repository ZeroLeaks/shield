/**
 * The little of JSON-RPC 2.0 and MCP's stdio framing the proxy needs: one
 * JSON message per line, UTF-8, no embedded newlines.
 */

import { compactKey } from "../detection-cache";
import { hasOwn, isJsonObject } from "../type-guards";

export type JsonRpcId = string | number;

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

/** JSON-RPC's own codes, and the one the proxy answers a blocked request with. */
export const ERROR_CODE = {
  parseError: -32_700,
  invalidRequest: -32_600,
  invalidParams: -32_602,
  internalError: -32_603,
  connectionClosed: -32_000,
  /**
   * In the range JSON-RPC leaves to implementations, clear of the codes MCP
   * and its SDKs use (-32000 to -32002, -32042).
   */
  shieldBlocked: -32_050,
} as const;

export function isJsonRpcId(value: unknown): value is JsonRpcId {
  return typeof value === "string" || typeof value === "number";
}

/**
 * A map key for an id, of bounded length. The MCP SDKs read `"1"` as `1`,
 * so the two share a key here: an answer is matched to the request its
 * host would match it to.
 */
export function idKey(id: JsonRpcId): string {
  if (typeof id === "number") {
    return `n:${id}`;
  }
  const numeric = Number(id);
  return Number.isSafeInteger(numeric) && String(numeric) === id
    ? `n:${numeric}`
    : compactKey(`s:${id}`);
}

export function resultLine(id: JsonRpcId, result: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", id, result });
}

export function errorLine(id: JsonRpcId | null, error: JsonRpcError): string {
  return JSON.stringify({ jsonrpc: "2.0", id, error });
}

export function requestLine(
  id: JsonRpcId,
  method: string,
  params: unknown
): string {
  return JSON.stringify(
    params === undefined
      ? { jsonrpc: "2.0", id, method }
      : { jsonrpc: "2.0", id, method, params }
  );
}

/** What a server may send: one kind of message, with that kind's fields only. */
export type ServerMessage =
  | { kind: "call"; id?: JsonRpcId; method: string; params?: unknown }
  | { kind: "result"; id: JsonRpcId; result: unknown }
  | { kind: "error"; id: JsonRpcId; error: unknown }
  /** A message that mixes kinds, or answers with nothing. `id` when it names one. */
  | { kind: "invalid"; id?: JsonRpcId };

/** A field's value. Some servers write `null` for a field they leave out. */
function field(message: Record<string, unknown>, name: string): unknown {
  const value = hasOwn(message, name) ? message[name] : undefined;
  return value === null ? undefined : value;
}

function callOf(
  message: Record<string, unknown>,
  id: JsonRpcId | undefined
): ServerMessage {
  const { method } = message;
  const mixed =
    field(message, "result") !== undefined ||
    field(message, "error") !== undefined;
  if (typeof method !== "string" || mixed) {
    return { kind: "invalid", id };
  }
  return {
    kind: "call",
    id,
    method,
    params: hasOwn(message, "params") ? message.params : undefined,
  };
}

function answerOf(
  message: Record<string, unknown>,
  id: JsonRpcId
): ServerMessage {
  const result = field(message, "result");
  const error = field(message, "error");
  if (error !== undefined) {
    return result === undefined
      ? { kind: "error", id, error }
      : { kind: "invalid", id };
  }
  // `result: null` alone is still an answer.
  return hasOwn(message, "result")
    ? { kind: "result", id, result: message.result }
    : { kind: "invalid", id };
}

/**
 * Reads one message from the server. Clients disagree on what a message
 * that fits two kinds is, so such a message is `invalid`.
 */
export function serverMessageOf(message: unknown): ServerMessage {
  if (!isJsonObject(message)) {
    return { kind: "invalid" };
  }
  const raw = field(message, "id");
  const id = isJsonRpcId(raw) ? raw : undefined;
  if (raw !== undefined && id === undefined) {
    return { kind: "invalid" };
  }
  if (field(message, "method") !== undefined) {
    return callOf(message, id);
  }
  return id === undefined ? { kind: "invalid" } : answerOf(message, id);
}

/** The line for a request or notification from the server. */
export function callLine(call: {
  id?: JsonRpcId;
  method: string;
  params?: unknown;
}): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id: call.id,
    method: call.method,
    params: call.params,
  });
}

/** A server's error with the fields JSON-RPC defines, or `undefined` when it isn't one. */
export function errorOf(value: unknown): JsonRpcError | undefined {
  if (!isJsonObject(value)) {
    return;
  }
  const { code, message, data } = value;
  if (!(Number.isSafeInteger(code) && typeof message === "string")) {
    return;
  }
  return data === undefined
    ? { code: code as number, message }
    : { code: code as number, message, data };
}

const NEWLINE = 0x0a;
const CARRIAGE_RETURN = 0x0d;

export interface LineReader {
  /** Takes the next bytes of the stream and reports every line they complete. */
  push(chunk: Buffer): void;
}

/**
 * Splits a byte stream into lines without copying a long line once per
 * chunk. Blank lines are skipped. A line longer than `maxBytes` calls
 * `onOverflow` once, and nothing is read after that.
 */
export function createLineReader(
  maxBytes: number,
  onLine: (line: string) => void,
  onOverflow: () => void
): LineReader {
  let parts: Buffer[] = [];
  let size = 0;
  let overflowed = false;

  const emit = (last: Buffer): void => {
    let line = parts.length === 0 ? last : Buffer.concat([...parts, last]);
    parts = [];
    size = 0;
    const end = line.length - 1;
    if (end >= 0 && line[end] === CARRIAGE_RETURN) {
      line = line.subarray(0, end);
    }
    if (line.length > 0) {
      onLine(line.toString("utf8"));
    }
  };

  return {
    push(chunk) {
      let rest = chunk;
      while (!overflowed) {
        const end = rest.indexOf(NEWLINE);
        const piece = end === -1 ? rest : rest.subarray(0, end);
        if (size + piece.length > maxBytes) {
          overflowed = true;
          parts = [];
          onOverflow();
          return;
        }
        if (end === -1) {
          if (piece.length > 0) {
            parts.push(piece);
            size += piece.length;
          }
          return;
        }
        emit(piece);
        rest = rest.subarray(end + 1);
      }
    },
  };
}
