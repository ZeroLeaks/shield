/**
 * Wraps a Google Gen AI SDK client (`@google/genai`): `models.generateContent`,
 * `models.generateContentStream`, and chats created from `chats.create`.
 */

import { type HardenOptions, harden } from "../harden";
import { isRecord } from "../type-guards";
import {
  derivedPart,
  eachChild,
  type Holder,
  holderAt,
} from "./content-blocks";
import {
  callProvider,
  createShield,
  endWhenSettled,
  jsonText,
  type OutputGuard,
  prefetchWhenSettled,
  type ShieldHistoryOptions,
  whenSettled,
} from "./guard";
import type { InputGuard, InputScope } from "./input-guard";
import {
  assistantTurn,
  attachments,
  fileUnit,
  latestTurnStart,
  REDACTED,
  requestSignal,
  type ScanPart,
  type ScanUnit,
  slots,
  stringPart,
  systemUnit,
  type TurnRole,
  userTurn,
} from "./input-scan";
import {
  dataUrlText,
  decodeTextBlob,
  fileText,
  hardenTextItems,
  joined,
  str,
  withOverrides,
} from "./shared";
import {
  chunkedReplay,
  createSlotSanitizer,
  isAsyncIterable,
  rewriteSlots,
  type TextSlot,
} from "./streaming";

export interface ShieldGoogleGenAIOptions extends ShieldHistoryOptions {}

interface Part {
  text?: unknown;
  thought?: unknown;
  functionCall?: unknown;
  functionResponse?: unknown;
  inlineData?: unknown;
  [key: string]: unknown;
}

interface Content {
  role?: string;
  parts?: Part[];
  [key: string]: unknown;
}

interface Candidate {
  index?: number;
  content?: Content;
  logprobsResult?: unknown;
  [key: string]: unknown;
}

interface Response {
  candidates?: Candidate[];
  [key: string]: unknown;
}

interface Config {
  systemInstruction?: unknown;
  tools?: unknown;
  [key: string]: unknown;
}

interface Params {
  contents?: unknown;
  config?: Config;
  [key: string]: unknown;
}

/** A tool the SDK calls itself during automatic function calling. */
interface CallableTool {
  callTool(calls: unknown): Promise<unknown>;
}

function isContent(value: unknown): value is Content {
  return isRecord(value) && Array.isArray(value.parts);
}

/** Whether `part` is answer text: text that is not a thought. */
function isAnswerText(part: unknown): part is Part & { text: string } {
  return (
    isRecord(part) && typeof part.text === "string" && part.thought !== true
  );
}

/** Text of a part the model reads as text. Thoughts are left out. */
function partText(part: unknown): string {
  return isAnswerText(part) ? part.text : "";
}

/** Text of a string or a part, as `contents` and `systemInstruction` allow. */
function itemText(item: unknown): string {
  return typeof item === "string" ? item : partText(item);
}

function toPart(item: unknown): Part {
  if (typeof item === "string") {
    return { text: item };
  }
  return isRecord(item) ? item : {};
}

/**
 * `contents` as a list of contents, the way the SDK reads it: a string, a
 * part, or a list of parts is one user turn.
 */
function toContents(contents: unknown): Content[] {
  if (Array.isArray(contents)) {
    if (contents.length === 0) {
      return [];
    }
    return isContent(contents[0])
      ? contents.filter(isContent)
      : [{ role: "user", parts: contents.map(toPart) }];
  }
  if (isContent(contents)) {
    return [contents];
  }
  return contents === undefined || contents === null
    ? []
    : [{ role: "user", parts: [toPart(contents)] }];
}

function systemText(instruction: unknown): string {
  if (Array.isArray(instruction)) {
    return instruction.map(itemText).filter(Boolean).join("\n");
  }
  if (isContent(instruction)) {
    return systemText(instruction.parts);
  }
  return itemText(instruction);
}

function withItemText(item: unknown, text: string): unknown {
  return isRecord(item) ? { ...item, text } : text;
}

/** Hardens `systemInstruction` in the shape it came in. */
function hardenInstruction(
  instruction: unknown,
  options: HardenOptions
): unknown {
  if (Array.isArray(instruction)) {
    return hardenTextItems(instruction, itemText, withItemText, options);
  }
  if (isContent(instruction)) {
    return {
      ...instruction,
      parts: hardenTextItems(
        instruction.parts ?? [],
        partText,
        (part, text) => ({ ...part, text }),
        options
      ),
    };
  }
  const text = itemText(instruction);
  return text ? withItemText(instruction, harden(text, options)) : instruction;
}

type Fields = Record<string, unknown>;

/**
 * The values of a field the SDK forwards as given. The API accepts both
 * its camelCase and its snake_case name.
 */
function spellings(holder: Fields, camel: string, snake: string): unknown[] {
  return [...new Set([holder[camel], holder[snake]])].filter(
    (value) => value !== undefined && value !== null
  );
}

function strings(holder: Fields, camel: string, snake: string): string[] {
  return spellings(holder, camel, snake).flatMap((value) => str(value) ?? []);
}

/** Types whose inline data earlier versions already checked in full. */
const RE_CHECKED_BEFORE = /^(text\/|application\/(json|xml)\b)/i;

const checkedBefore = (blob: Fields): boolean =>
  typeof blob.mimeType === "string" &&
  typeof blob.data === "string" &&
  RE_CHECKED_BEFORE.test(blob.mimeType);

/** Text of inline data sent as a text document. */
function inlineText(blob: unknown): string {
  if (!isRecord(blob)) {
    return "";
  }
  for (const mediaType of strings(blob, "mimeType", "mime_type")) {
    // `fileText` also reads the URL-safe base64 the API accepts.
    const text =
      fileText(blob.data, mediaType) || decodeTextBlob(blob.data, mediaType);
    if (text) {
      return text;
    }
  }
  return "";
}

interface FileData {
  url?: string;
  filename?: string;
  mediaType?: string;
  /** Text the URI itself carries. */
  inline: string;
}

/** The text in a `data:` URI given as `fileUri`. */
function uriText(uri: string, mediaType: string | undefined): string {
  const text = dataUrlText(uri);
  if (text || !uri.includes(",")) {
    return text;
  }
  try {
    return new URL(uri).protocol === "data:" ? fileText(uri, mediaType) : "";
  } catch {
    return "";
  }
}

function readFileData(file: unknown): FileData[] {
  if (!isRecord(file)) {
    return [];
  }
  const [mediaType] = strings(file, "mimeType", "mime_type");
  const filename = str(joined(strings(file, "displayName", "display_name")));
  const urls: (string | undefined)[] = strings(file, "fileUri", "file_uri");
  return (urls.length > 0 ? urls : [undefined]).map((url, i) => ({
    url,
    filename: i === 0 ? filename : undefined,
    mediaType,
    inline: url ? uriText(url, mediaType) : "",
  }));
}

const redactedPart = (): Part => ({ text: REDACTED });

function redactedBlob(): Fields {
  return { mimeType: "text/plain", data: btoa(REDACTED) };
}

const redactedResponsePart = (): Fields => ({ inlineData: redactedBlob() });

function fileDataUnits(
  file: FileData,
  part: unknown,
  replace: () => void,
  where: Pick<ScanUnit, "index" | "commit" | "history" | "toolName"> & {
    kind?: "tool_result";
  }
): ScanUnit[] {
  const { url, filename, mediaType, inline } = file;
  return fileUnit(inline, { url, filename, mediaType, part }, replace, {
    ...where,
    partType: "fileData",
  });
}

/** The units of a function response: its text, and the files it refers to. */
function responseUnits(
  holder: Holder,
  where: Pick<ScanUnit, "index" | "commit" | "history">
): ScanUnit[] {
  const response = holder.get().functionResponse as Fields;
  const toolName = str(response.name);
  const inner: Holder = {
    get: () => holder.get().functionResponse as Fields,
    set: (next) => holder.set({ ...holder.get(), functionResponse: next }),
  };
  const files: ScanUnit[] = [];
  const nested = (child: Holder): ScanPart[] => {
    const part = child.get();
    const blobs = spellings(part, "inlineData", "inline_data");
    const referenced = spellings(part, "fileData", "file_data").flatMap(
      readFileData
    );
    for (const file of referenced) {
      if (!file.inline) {
        files.push(
          ...fileDataUnits(
            file,
            part,
            () => child.set(redactedResponsePart()),
            { ...where, toolName, kind: "tool_result" }
          )
        );
      }
    }
    return attachments(
      derivedPart(
        child,
        joined([
          ...blobs.map(inlineText),
          ...referenced.map((file) =>
            joined([file.filename ?? "", file.inline])
          ),
        ]),
        redactedResponsePart,
        "functionResponse"
      )
    );
  };
  const parts = [
    ...derivedPart(
      inner,
      jsonText(response.response),
      (current) => ({ ...current, response: { output: REDACTED } }),
      "functionResponse"
    ),
    ...eachChild(inner, "parts", nested),
  ];
  return [
    { ...where, source: "tool", kind: "tool_result", toolName, parts },
    ...files,
  ];
}

/** Text the model reads from outside the conversation: tool results and text documents. */
function externalUnits(
  holder: Holder,
  where: Pick<ScanUnit, "index" | "commit" | "history">
): ScanUnit[] {
  const part = holder.get();
  if (isRecord(part.functionResponse)) {
    return responseUnits(holder, where);
  }
  const replace = (): void => holder.set(redactedPart());
  if (isRecord(part.inlineData)) {
    const blob = part.inlineData;
    return fileUnit(
      inlineText(blob),
      { mediaType: strings(blob, "mimeType", "mime_type")[0], part },
      replace,
      { ...where, partType: "inlineData", full: checkedBefore(blob) }
    );
  }
  return readFileData(part.fileData).flatMap((file) => {
    const units = fileDataUnits(file, part, replace, where);
    if (file.filename && units[0]) {
      units[0].parts = attachments([
        { ...units[0].parts[0], text: joined([file.filename, file.inline]) },
      ]);
    }
    return units;
  });
}

const isUserTurn = (content: Content): boolean =>
  (content.role ?? "user") === "user";

const isFunctionCall = (part: unknown): boolean =>
  isRecord(part) && isRecord(part.functionCall);

function turnRole(content: Content): TurnRole {
  const parts = content.parts ?? [];
  return isUserTurn(content)
    ? userTurn(parts.map(partText).join("\n"))
    : assistantTurn(parts.some(isFunctionCall));
}

/** `contents` in the shape it came in, with the rewritten turns in place. */
function withTurns(contents: unknown, turns: Content[]): unknown {
  if (Array.isArray(contents)) {
    if (!isContent(contents[0])) {
      return turns[0].parts;
    }
    let at = 0;
    return contents.map((c) => (isContent(c) ? turns[at++] : c));
  }
  return isContent(contents) ? turns[0] : turns[0].parts?.[0];
}

/**
 * The units of `contents`. Redactions go to a copy, which `rewritten`
 * returns in place of the original.
 */
function contentUnits(
  contents: unknown,
  tools: boolean
): { units: ScanUnit[]; rewritten: () => unknown } {
  const turns = toContents(contents);
  const turn = latestTurnStart(turns.map(turnRole));
  let copies: Content[] | undefined;
  const units: ScanUnit[] = [];
  for (const [index, content] of turns.entries()) {
    const parts = slots<unknown>(content.parts ?? []);
    const commit = (): void => {
      copies ??= [...turns];
      copies[index] = { ...content, parts: parts.value() as Part[] };
    };
    const holders = parts
      .value()
      .flatMap((part, i) => (isRecord(part) ? [holderAt(parts, i)] : []));
    if (isUserTurn(content)) {
      units.push({
        source: "user",
        kind: "message",
        index,
        history: index < turn,
        commit,
        parts: holders.flatMap((holder) =>
          stringPart(
            partText(holder.get()),
            (text) => holder.set({ ...holder.get(), text }),
            holder.get(),
            "text"
          )
        ),
      });
    }
    if (tools) {
      for (const holder of holders) {
        units.push(...externalUnits(holder, { index, commit, history: true }));
      }
    }
  }
  const rewritten = (): unknown =>
    copies ? withTurns(contents, copies) : contents;
  return { units, rewritten };
}

function isCallableTool(tool: unknown): tool is CallableTool {
  return isRecord(tool) && typeof tool.callTool === "function";
}

/**
 * `tool` with the results of `callTool` checked before the SDK sends them
 * to the model, as it does during automatic function calling.
 */
function guardCallableTool(
  tool: CallableTool,
  input: InputGuard,
  signal?: AbortSignal
): object {
  return withOverrides(tool, {
    callTool: async (calls: unknown) => {
      const parts = await tool.callTool(calls);
      if (!Array.isArray(parts)) {
        return parts;
      }
      const target = slots<unknown>(parts);
      await input
        .begin(signal, true)
        .scan(
          parts.flatMap((part, i) =>
            isRecord(part)
              ? externalUnits(holderAt(target, i), { history: true })
              : []
          )
        );
      return target.value();
    },
  });
}

/**
 * `tool` running the calls the SDK makes during automatic function calling
 * only once every verdict `scope` started is in.
 */
function holdCallableTool(tool: CallableTool, scope: InputScope): object {
  return withOverrides(tool, {
    callTool: async (calls: unknown) => {
      await scope.settle();
      return tool.callTool(calls);
    },
  });
}

const candidateKey = (candidate: Candidate, position: number): string =>
  String(candidate?.index ?? position);

/** Guards the arguments of a function call part, in place. */
function guardFunctionCall(
  part: Part,
  systemPrompt: string | undefined,
  output: OutputGuard
): void {
  const call = part.functionCall;
  if (!isRecord(call)) {
    return;
  }
  if (isRecord(call.args)) {
    call.args = output.value(call.args, systemPrompt);
  }
  if (Array.isArray(call.partialArgs)) {
    call.partialArgs = output.value(call.partialArgs, systemPrompt);
  }
}

/**
 * The answer text parts of every candidate in a response, keyed by
 * candidate. Function call arguments are guarded on the way, in place.
 */
function responseSlots(
  response: unknown,
  systemPrompt: string | undefined,
  output: OutputGuard
): TextSlot[] {
  const candidates = (response as Response | undefined)?.candidates;
  if (!Array.isArray(candidates)) {
    return [];
  }
  const slots: TextSlot[] = [];
  for (const [position, candidate] of candidates.entries()) {
    const parts = candidate?.content?.parts;
    if (!Array.isArray(parts)) {
      continue;
    }
    const key = candidateKey(candidate, position);
    for (const part of parts) {
      if (!isRecord(part)) {
        continue;
      }
      guardFunctionCall(part, systemPrompt, output);
      if (isAnswerText(part)) {
        slots.push({
          key,
          text: part.text,
          set: (text) => {
            part.text = text;
          },
        });
      }
    }
  }
  return slots;
}

/** Log probabilities list the tokens of the original text. */
function dropLogprobs(response: unknown, changed: Set<string>): void {
  const candidates = (response as Response | undefined)?.candidates;
  if (!Array.isArray(candidates) || changed.size === 0) {
    return;
  }
  for (const [position, candidate] of candidates.entries()) {
    if (
      candidate?.logprobsResult !== undefined &&
      changed.has(candidateKey(candidate, position))
    ) {
      candidate.logprobsResult = undefined;
    }
  }
}

/** Guards a response in place, so the SDK's `text` getter reads the guarded text. */
function guardResponse(
  response: unknown,
  systemPrompt: string | undefined,
  output: OutputGuard
): void {
  const changed = rewriteSlots(
    responseSlots(response, systemPrompt, output),
    (text) => output.text(text, systemPrompt)
  );
  dropLogprobs(response, changed);
}

/**
 * Reads the whole stream, guards each candidate's full text and every
 * function call, and replays the chunks with the text rewritten in place.
 * Nothing else in them changes.
 */
async function bufferStream(
  stream: AsyncIterable<Response>,
  systemPrompt: string | undefined,
  output: OutputGuard
): Promise<AsyncGenerator<Response>> {
  const chunks: Response[] = [];
  for await (const chunk of stream) {
    chunks.push(chunk);
  }
  const slots = chunks.flatMap((chunk) =>
    responseSlots(chunk, systemPrompt, output)
  );
  const changed = rewriteSlots(slots, (text) =>
    output.text(text, systemPrompt)
  );
  for (const chunk of chunks) {
    dropLogprobs(chunk, changed);
  }
  return (async function* () {
    yield* chunks;
  })();
}

/** Adds `text` to the answer of candidate `key` in `chunk`. */
function appendText(chunk: Response, key: string, text: string): void {
  chunk.candidates ??= [];
  let candidate = chunk.candidates.find(
    (c, position) => candidateKey(c, position) === key
  );
  if (!candidate) {
    candidate = { index: Number(key) };
    chunk.candidates.push(candidate);
  }
  candidate.content ??= { role: "model" };
  candidate.content.parts ??= [];
  const { parts } = candidate.content;
  for (let i = parts.length - 1; i >= 0; i--) {
    const part = parts[i];
    if (isAnswerText(part)) {
      part.text += text;
      return;
    }
  }
  parts.push({ text });
}

function chunkedStream(
  stream: AsyncIterable<Response>,
  systemPrompt: string | undefined,
  output: OutputGuard,
  options: ShieldGoogleGenAIOptions
): AsyncGenerator<Response> {
  const sanitizer = createSlotSanitizer(systemPrompt ?? "", output, options);
  return chunkedReplay(
    stream,
    sanitizer,
    (chunk) => {
      const slots = responseSlots(chunk, systemPrompt, output);
      const logprobs = new Set(slots.map((slot) => slot.key));
      dropLogprobs(chunk, logprobs);
      return slots;
    },
    appendText
  );
}

type Method = (...args: unknown[]) => Promise<unknown>;

interface Models {
  generateContent(...args: unknown[]): unknown;
  generateContentStream(...args: unknown[]): unknown;
}

export function shieldGoogleGenAI<
  // Method syntax makes the parameter check bivariant, so the SDK's
  // `models`, whose methods take specific param types, satisfy it.
  T extends { models: Models },
>(ai: T, options: ShieldGoogleGenAIOptions = {}): T {
  const shield = createShield(options);
  const { models } = ai;
  const tools = new WeakMap<object, object>();

  const guardTool = (tool: CallableTool, signal?: AbortSignal): object => {
    if (!shield.input.tool) {
      return tool;
    }
    if (signal) {
      // The signal belongs to this request alone.
      return guardCallableTool(tool, shield.input, signal);
    }
    let guarded = tools.get(tool);
    if (!guarded) {
      guarded = guardCallableTool(tool, shield.input);
      tools.set(tool, guarded);
    }
    return guarded;
  };

  /**
   * Callable tools with their results checked, and, while a verdict is
   * pending, their calls held until it is in.
   */
  const guardTools = (
    list: unknown,
    scope: InputScope,
    signal: AbortSignal | undefined
  ): unknown => {
    const hold = scope.pending;
    if (!(Array.isArray(list) && (shield.input.tool || hold))) {
      return list;
    }
    return list.map((tool) => {
      if (!isCallableTool(tool)) {
        return tool;
      }
      const guarded = guardTool(tool, signal);
      return hold ? holdCallableTool(guarded as CallableTool, scope) : guarded;
    });
  };

  /** Copies, hardens, and checks the request. Returns it and its system prompt. */
  const prepare = async (
    request: unknown,
    scope: InputScope
  ): Promise<{ params: Params; systemPrompt: string | undefined }> => {
    const original = (request ?? {}) as Params;
    const config = original.config && { ...original.config };
    const params: Params = config ? { ...original, config } : { ...original };
    const instruction = config?.systemInstruction;
    const systemPrompt =
      options.systemPrompt ?? (systemText(instruction) || undefined);
    if (config && shield.harden && instruction !== undefined) {
      config.systemInstruction = hardenInstruction(instruction, shield.harden);
    }
    const { units, rewritten } = contentUnits(
      params.contents,
      shield.input.tool
    );
    await scope.scan([
      ...(shield.input.system ? systemUnit(systemText(instruction)) : []),
      ...units,
    ]);
    if (rewritten() !== params.contents) {
      params.contents = rewritten();
    }
    if (config?.tools !== undefined) {
      config.tools = guardTools(config.tools, scope, requestSignal(config));
    }
    return { params, systemPrompt };
  };

  const generateContent: Method = async (request, ...rest) => {
    const scope = shield.input.begin(
      requestSignal(isRecord(request) ? request.config : undefined)
    );
    const { params, systemPrompt } = await prepare(request, scope);
    const response = await callProvider(scope, () =>
      models.generateContent(params, ...rest)
    );
    await whenSettled(scope, response);
    if (shield.output.active(systemPrompt)) {
      guardResponse(response, systemPrompt, shield.output);
    }
    return response;
  };

  const generateContentStream: Method = async (request, ...rest) => {
    const scope = shield.input.begin(
      requestSignal(isRecord(request) ? request.config : undefined)
    );
    const { params, systemPrompt } = await prepare(request, scope);
    const stream = await callProvider(scope, () =>
      models.generateContentStream(params, ...rest)
    );
    if (!isAsyncIterable<Response>(stream)) {
      return whenSettled(scope, stream);
    }
    const mode = options.streamingSanitize ?? "buffer";
    const guarded =
      mode !== "passthrough" && shield.output.active(systemPrompt);
    if (guarded && mode !== "chunked") {
      return await bufferStream(
        endWhenSettled(scope, stream),
        systemPrompt,
        shield.output
      );
    }
    // With automatic function calling, the SDK only sends the request when
    // the stream is first read.
    const settled = scope.pending
      ? await prefetchWhenSettled(scope, stream)
      : stream;
    return guarded
      ? chunkedStream(settled, systemPrompt, shield.output, options)
      : settled;
  };

  const wrappedModels = withOverrides(models, {
    generateContent,
    generateContentStream,
  });
  const overrides: Record<string, unknown> = { models: wrappedModels };

  // A chat calls the `models` it was created with.
  const { chats } = ai as { chats?: unknown };
  if (isRecord(chats) && "modelsModule" in chats) {
    overrides.chats = Object.create(chats, {
      modelsModule: { value: wrappedModels },
    });
  }
  return withOverrides(ai, overrides);
}
