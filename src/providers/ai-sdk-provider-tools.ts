/**
 * How the results of provider-defined AI SDK tools may be redacted. Some
 * providers send such a result only in the JSON shape the tool defines.
 */

import { isJsonObject, isRecord } from "../type-guards";
import { eachChild, fieldOf, type Holder } from "./content-blocks";
import type { ScanPart } from "./input-scan";
import { str } from "./shared";

type Fields = Record<string, unknown>;

/** Looks up the ID of the provider-defined tool behind a tool name. */
export type ProviderTools = (
  toolName: string | undefined
) => string | undefined;

const isProviderTool = (tool: unknown): tool is Fields =>
  isRecord(tool) &&
  (tool.type === "provider" || tool.type === "provider-defined");

/** The tools of `generateText` params or of a language model call. */
function toolEntries(params: unknown): [unknown, unknown][] {
  if (!isRecord(params)) {
    return [];
  }
  // AI SDK 4 keeps a language model call's tools in `mode`.
  const tools = params.tools ?? (isRecord(params.mode) && params.mode.tools);
  if (Array.isArray(tools)) {
    return tools.map((tool) => [isRecord(tool) ? tool.name : undefined, tool]);
  }
  return isRecord(tools) ? Object.entries(tools) : [];
}

const RE_OPENAI = /^openai\./;

export function providerTools(params: unknown): ProviderTools {
  const ids = new Map<string, string>();
  const aliases = new Map<string, string>();
  for (const [name, tool] of toolEntries(params)) {
    if (typeof name === "string" && isProviderTool(tool)) {
      const id = str(tool.id) ?? "";
      ids.set(name, id);
      if (RE_OPENAI.test(id)) {
        // OpenAI also matches results by the tool's own name.
        aliases.set(id.slice("openai.".length), id);
      }
    }
  }
  return (toolName) =>
    toolName === undefined
      ? undefined
      : (ids.get(toolName) ?? aliases.get(toolName));
}

/** Provider tools whose results travel like those of any function tool. */
const RE_PLAIN_OUTPUT =
  /^(openai\.custom|anthropic\.(bash|computer|computer_toolset|memory|text_editor)_\d+)$/;

export const takesPlainOutput = (id: string): boolean =>
  RE_PLAIN_OUTPUT.test(id);

const onlyKeys = (value: Fields, keys: string[]): boolean =>
  Object.keys(value).every((key) => keys.includes(key));

const isCount = (value: unknown): boolean =>
  value === undefined || typeof value === "number";

function isOutcome(value: unknown): boolean {
  return (
    isJsonObject(value) &&
    onlyKeys(value, ["type", "exitCode"]) &&
    (value.type === "exit" || value.type === "timeout") &&
    isCount(value.exitCode)
  );
}

function isShellEntry(value: unknown): boolean {
  return (
    isJsonObject(value) &&
    onlyKeys(value, ["stdout", "stderr", "outcome"]) &&
    typeof value.stdout === "string" &&
    typeof value.stderr === "string" &&
    isOutcome(value.outcome)
  );
}

const field = (holder: Holder, name: string): ScanPart[] =>
  fieldOf(holder, name, "tool-result");

function shellParts(value: Holder): ScanPart[] | undefined {
  const json = value.get();
  if (
    !(
      onlyKeys(json, ["output", "maxOutputLength"]) &&
      isCount(json.maxOutputLength) &&
      Array.isArray(json.output) &&
      json.output.every(isShellEntry)
    )
  ) {
    return;
  }
  return eachChild(value, "output", (entry) => [
    ...field(entry, "stdout"),
    ...field(entry, "stderr"),
  ]);
}

function localShellParts(value: Holder): ScanPart[] | undefined {
  const json = value.get();
  return onlyKeys(json, ["output"]) && typeof json.output === "string"
    ? field(value, "output")
    : undefined;
}

function patchParts(value: Holder): ScanPart[] | undefined {
  const json = value.get();
  return onlyKeys(json, ["status", "output"]) &&
    (json.status === "completed" || json.status === "failed") &&
    (json.output === undefined || typeof json.output === "string")
    ? field(value, "output")
    : undefined;
}

const SHAPES = new Map<string, (value: Holder) => ScanPart[] | undefined>([
  ["openai.shell", shellParts],
  ["openai.local_shell", localShellParts],
  ["openai.apply_patch", patchParts],
]);

/**
 * The text fields of a known structured result, each replaced in place.
 * `undefined` when the result has any other shape.
 */
export function shapedParts(
  id: string,
  output: Holder
): ScanPart[] | undefined {
  const { type, value } = output.get();
  const shape = SHAPES.get(id);
  if (!(shape && type === "json" && isJsonObject(value))) {
    return;
  }
  return shape({
    get: () => output.get().value as Fields,
    set: (next) => output.set({ ...output.get(), value: next }),
  });
}
