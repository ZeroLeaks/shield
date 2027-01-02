/** What the proxy tells about a failed detection: identifiers only. */

import type { ShieldError } from "../errors";

const RE_IDENTIFIER = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
/** ZeroLeaks keys are shaped like identifiers too. */
const RE_KEY = /^zl_/i;

export interface Failure {
  code: string;
  status?: number;
  serverCode?: string;
}

function identifier(value: unknown): string | undefined {
  return typeof value === "string" &&
    RE_IDENTIFIER.test(value) &&
    !RE_KEY.test(value)
    ? value
    : undefined;
}

function httpStatus(value: unknown): number | undefined {
  return typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 100 &&
    value <= 599
    ? value
    : undefined;
}

/** The code, HTTP status, and API code of a failed check. Never its message. */
export function failureOf(error: ShieldError): Failure {
  const fields = error as ShieldError & {
    status?: unknown;
    serverCode?: unknown;
  };
  const status = httpStatus(fields.status);
  const serverCode = identifier(fields.serverCode);
  return {
    code: identifier(error.code) ?? "SHIELD_ERROR",
    ...(status === undefined ? {} : { status }),
    ...(serverCode === undefined ? {} : { serverCode }),
  };
}

/** A failure as the `ids` of a decision. */
export function failureIds({ code, status, serverCode }: Failure): string[] {
  return [
    code,
    ...(status === undefined ? [] : [`http:${status}`]),
    ...(serverCode === undefined ? [] : [serverCode]),
  ];
}

/** A failure for a sentence: `SHIELD_HTTP_ERROR, HTTP 500, internal`. */
export function failureText({ code, status, serverCode }: Failure): string {
  return [
    code,
    ...(status === undefined ? [] : [`HTTP ${status}`]),
    ...(serverCode === undefined ? [] : [serverCode]),
  ].join(", ");
}
