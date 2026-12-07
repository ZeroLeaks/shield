/**
 * The `--policy` file: `createToolPolicy()` options as JSON. A policy file
 * is a security control, so nothing in it is ignored: an unknown key, a
 * wrong type, or an option JSON can't express is an error.
 */

import type { ToolLabel, ToolPolicyOptions, ToolPolicyRule } from "../policy";
import { hasOwn, isJsonObject } from "../type-guards";

/** Everything wrong with a policy file, one problem per entry. */
export class PolicyFileError extends Error {
  readonly problems: string[];

  constructor(problems: string[]) {
    super(problems.join("; "));
    this.name = "PolicyFileError";
    this.problems = problems;
  }
}

const LABELS: readonly ToolLabel[] = ["untrusted", "private", "sink"];
const TOP_LEVEL_KEYS = [
  "allow",
  "deny",
  "rules",
  "maxTotalCalls",
  "flow",
  "guessLabels",
  "validateArguments",
];
const RULE_KEYS = ["labels", "maxCalls", "destinations"];
const DESTINATION_KEYS = ["arguments", "allow"];

/** `createToolPolicy()` options a file can't hold, with why. */
const UNSUPPORTED: Record<string, string> = {
  approve:
    "is a function and can't be set in a policy file: a call the flow rule refuses stays refused",
  tools:
    "can't be set in a policy file: the proxy declares the tools the server lists",
  state:
    "can't be set in a policy file: each run of the proxy starts a new session",
};

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isLabel(value: unknown): value is ToolLabel {
  return LABELS.some((label) => label === value);
}

/** Reports keys of `record` that aren't in `allowed`. */
function unknownKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  at: string,
  problems: string[]
): void {
  for (const key of Object.keys(record)) {
    if (allowed.includes(key)) {
      continue;
    }
    const path = at ? `${at}.${key}` : key;
    const unsupported =
      at === "" && hasOwn(UNSUPPORTED, key) ? UNSUPPORTED[key] : undefined;
    problems.push(
      unsupported
        ? `${path} ${unsupported}`
        : `${path} is not a known key (known keys${at ? ` of ${at}` : ""}: ${allowed.join(", ")})`
    );
  }
}

/** A list of non-empty strings at `path`, or `undefined` with the problem reported. */
function strings(
  value: unknown,
  path: string,
  problems: string[]
): string[] | undefined {
  if (
    !(
      Array.isArray(value) &&
      value.every((item) => typeof item === "string" && item !== "")
    )
  ) {
    problems.push(`${path} must be a list of non-empty strings`);
    return;
  }
  return value as string[];
}

function count(
  value: unknown,
  path: string,
  problems: string[]
): number | undefined {
  if (!isCount(value)) {
    problems.push(`${path} must be a whole number, 0 or more`);
    return;
  }
  return value;
}

function bool(
  value: unknown,
  path: string,
  problems: string[]
): boolean | undefined {
  if (typeof value !== "boolean") {
    problems.push(`${path} must be true or false`);
    return;
  }
  return value;
}

function labels(
  value: unknown,
  path: string,
  problems: string[]
): ToolLabel[] | undefined {
  if (!(Array.isArray(value) && value.every(isLabel))) {
    problems.push(
      `${path} must be a list of labels (${LABELS.map((label) => JSON.stringify(label)).join(", ")})`
    );
    return;
  }
  return value;
}

function destinations(
  value: unknown,
  path: string,
  problems: string[]
): ToolPolicyRule["destinations"] {
  if (!isJsonObject(value)) {
    problems.push(
      `${path} must be an object with "arguments" and "allow" lists`
    );
    return;
  }
  unknownKeys(value, DESTINATION_KEYS, path, problems);
  const args = strings(value.arguments, `${path}.arguments`, problems);
  const allow = strings(value.allow, `${path}.allow`, problems);
  return args && allow ? { arguments: args, allow } : undefined;
}

function rule(
  value: unknown,
  path: string,
  problems: string[]
): ToolPolicyRule {
  const out: ToolPolicyRule = {};
  if (!isJsonObject(value)) {
    problems.push(`${path} must be an object`);
    return out;
  }
  unknownKeys(value, RULE_KEYS, path, problems);
  if (value.labels !== undefined) {
    out.labels = labels(value.labels, `${path}.labels`, problems);
  }
  if (value.maxCalls !== undefined) {
    out.maxCalls = count(value.maxCalls, `${path}.maxCalls`, problems);
  }
  if (value.destinations !== undefined) {
    out.destinations = destinations(
      value.destinations,
      `${path}.destinations`,
      problems
    );
  }
  return out;
}

function rules(
  value: unknown,
  problems: string[]
): Record<string, ToolPolicyRule> | undefined {
  if (!isJsonObject(value)) {
    problems.push("rules must be an object from tool names or globs to rules");
    return;
  }
  // JSON.parse makes "__proto__" an own key; a null prototype keeps it one here.
  const out: Record<string, ToolPolicyRule> = Object.create(null);
  for (const pattern of Object.keys(value)) {
    const path = `rules[${JSON.stringify(pattern)}]`;
    if (pattern === "") {
      problems.push(`${path}: a rule needs a tool name or glob`);
      continue;
    }
    out[pattern] = rule(value[pattern], path, problems);
  }
  return out;
}

function flow(value: unknown, problems: string[]): ToolPolicyOptions["flow"] {
  if (value === "untrusted" || value === "trifecta" || value === false) {
    return value;
  }
  problems.push('flow must be "untrusted", "trifecta", or false');
}

/**
 * Reads a policy file's text into `createToolPolicy()` options. Throws
 * `PolicyFileError` listing every problem when the text isn't JSON, isn't an
 * object, or holds a key or value the policy wouldn't apply as written.
 */
export function parsePolicyFile(text: string): ToolPolicyOptions {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new PolicyFileError([`not valid JSON: ${detail}`]);
  }
  if (!isJsonObject(parsed)) {
    throw new PolicyFileError(["the policy must be a JSON object"]);
  }
  const problems: string[] = [];
  const options: ToolPolicyOptions = {};
  unknownKeys(parsed, TOP_LEVEL_KEYS, "", problems);
  if (parsed.allow !== undefined) {
    options.allow = strings(parsed.allow, "allow", problems);
  }
  if (parsed.deny !== undefined) {
    options.deny = strings(parsed.deny, "deny", problems);
  }
  if (parsed.rules !== undefined) {
    options.rules = rules(parsed.rules, problems);
  }
  if (parsed.maxTotalCalls !== undefined) {
    options.maxTotalCalls = count(
      parsed.maxTotalCalls,
      "maxTotalCalls",
      problems
    );
  }
  if (parsed.flow !== undefined) {
    options.flow = flow(parsed.flow, problems);
  }
  if (parsed.guessLabels !== undefined) {
    options.guessLabels = bool(parsed.guessLabels, "guessLabels", problems);
  }
  if (parsed.validateArguments !== undefined) {
    options.validateArguments = bool(
      parsed.validateArguments,
      "validateArguments",
      problems
    );
  }
  if (problems.length > 0) {
    throw new PolicyFileError(problems);
  }
  return options;
}
