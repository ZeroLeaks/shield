/**
 * The little of JSON-RPC 2.0 and MCP's stdio framing the proxy needs: one
 * JSON message per line, UTF-8, no embedded newlines.
 */

export type JsonRpcId = string | number;

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

/** JSON-RPC's own codes, and the one the proxy answers a blocked request with. */
export const ERROR_CODE = {
  parseError: -32_700,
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

/** A map key for an id: JSON-RPC tells `1` from `"1"`. */
export function idKey(id: JsonRpcId): string {
  return typeof id === "number" ? `n:${id}` : `s:${id}`;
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
