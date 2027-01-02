/**
 * The proxy's decision log: one JSON line per decision. An entry names what
 * was decided and why, with identifiers only. It has no field for arguments,
 * results, resource URIs, or matched text, so none can be written.
 */

import { closeSync, openSync, writeSync } from "node:fs";

export type DecisionKind =
  | "instructions"
  | "tool_list"
  | "tool_call"
  | "tool_result"
  | "resource"
  | "prompt";

export type DecisionAction = "allowed" | "blocked" | "flagged" | "dropped";

export interface Decision {
  kind: DecisionKind;
  action: DecisionAction;
  /** Why, as an identifier: `clean`, `injection`, `denied_tool`, ... */
  reason: string;
  /** The tool's name, for tool decisions. */
  tool?: string;
  /** The prompt's name, for prompt decisions. */
  prompt?: string;
  /**
   * What matched: detection categories, tool issues, finding kinds, or
   * schema violations by path and keyword. With `detection_failed`: the
   * error code, `http:<status>`, and the API's own code.
   */
  ids?: string[];
  /** The risk detection gave an injection. */
  risk?: string;
  /**
   * With an allowed `tool_list`: how many tools the host was given. With
   * `incomplete_coverage` on a list: how many tools were partly checked.
   */
  count?: number;
}

export interface DecisionLog {
  write(decision: Decision): void;
  close(): void;
}

const MAX_NAME = 128;
const MAX_IDS = 16;
// biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what this removes, so a logged name stays on one line.
const RE_CONTROL = /[\u0000-\u001f\u007f]/g;

/** A name as logged: one line, at most 128 characters. Names come from the host and the server. */
export function loggedName(name: string): string {
  const flat = name.replace(RE_CONTROL, " ");
  return flat.length > MAX_NAME ? `${flat.slice(0, MAX_NAME)}...` : flat;
}

/** The log line for a decision, without its newline. */
export function decisionLine(decision: Decision, time: Date): string {
  return JSON.stringify({
    time: time.toISOString(),
    kind: decision.kind,
    action: decision.action,
    reason: decision.reason,
    tool: decision.tool === undefined ? undefined : loggedName(decision.tool),
    prompt:
      decision.prompt === undefined ? undefined : loggedName(decision.prompt),
    ids: decision.ids?.length
      ? decision.ids.slice(0, MAX_IDS).map(loggedName)
      : undefined,
    risk: decision.risk,
    count: decision.count,
  });
}

/**
 * Opens `file` for appending, creating it readable by its owner only, and
 * throws when it can't be opened. Lines are written synchronously, so a
 * decision is on disk before the proxy acts on it. `onError` is called once
 * if a later write fails; the proxy keeps running.
 */
export function openDecisionLog(
  file: string,
  onError: (error: unknown) => void
): DecisionLog {
  const fd = openSync(file, "a", 0o600);
  let failed = false;
  let closed = false;
  return {
    write(decision) {
      if (closed) {
        return;
      }
      try {
        writeSync(fd, `${decisionLine(decision, new Date())}\n`);
      } catch (error) {
        if (!failed) {
          failed = true;
          onError(error);
        }
      }
    },
    close() {
      if (closed) {
        return;
      }
      closed = true;
      try {
        closeSync(fd);
      } catch {
        // Nothing left to do with a log that won't close.
      }
    },
  };
}
