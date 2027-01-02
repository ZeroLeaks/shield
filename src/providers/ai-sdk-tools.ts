import { jsonSchema } from "ai";
import {
  isShieldChannel,
  SHIELD_CHANNELS,
  type ShieldChannel,
} from "../channels";
import {
  DEFAULT_MAX_INPUT_LENGTH,
  type DetectOptions,
  type DetectResult,
  detectAsync,
  withExactChannel,
} from "../detect";
import { ShieldError } from "../errors";
import {
  createHostedDetector,
  type ExperimentalModelOptions,
  type HostedCoverage,
  type HostedDetectOptions,
  type HostedDetector,
  type InferredModel,
  ShieldAPIError,
  type ShieldModel,
} from "../hosted";

export const SHIELD_CHECK_SOURCES = [
  "user",
  "tool_result",
  "document",
  "web",
  "email",
  "mcp_tool_description",
] as const;

export type ShieldCheckSource = (typeof SHIELD_CHECK_SOURCES)[number];

/** The channel each source label stands for with `forwardSourceChannel`. */
export const SHIELD_CHECK_CHANNELS: Readonly<
  Record<ShieldCheckSource, ShieldChannel>
> = {
  user: "user",
  tool_result: "tool_result",
  document: "document",
  web: "web_page",
  email: "email",
  mcp_tool_description: "mcp_description",
};

export interface ShieldCheckInput {
  text: string;
  /** Informational label unless `forwardSourceChannel` is on. It never grants trust. */
  source?: ShieldCheckSource;
}

export interface ShieldCheckTool<M extends string = ShieldModel> {
  description: string;
  inputSchema: ReturnType<typeof jsonSchema<ShieldCheckInput>>;
  execute(
    input: ShieldCheckInput,
    options: { abortSignal?: AbortSignal }
  ): Promise<ShieldCheckResult<M>>;
}

interface CheckResult {
  detected: boolean;
  risk: DetectResult["risk"];
  /** Local classifier score, or the hosted effective binary score. */
  score?: number;
  categories: string[];
  source?: ShieldCheckSource;
}

export type ShieldCheckResult<M extends string = ShieldModel> =
  | (CheckResult & { engine: "local" })
  | (CheckResult & {
      engine: "hosted";
      model: M;
      coverage: HostedCoverage;
      /** The channel the server applied, when it states one. */
      channel?: ShieldChannel;
      modelScore: number;
      rules: boolean;
    });

interface CheckOptions {
  description?: string;
  /** The channel for every check. Set by your application; the model can't change it. */
  channel?: ShieldChannel;
  /**
   * Forward the input's `source` as the detection channel. The model
   * chooses `source`, and a channel may relax detection, so enable this
   * only when your application supplies the label. `true` uses
   * `SHIELD_CHECK_CHANNELS`; an object forwards only the labels it maps.
   * Default `false`.
   */
  forwardSourceChannel?:
    | boolean
    | Partial<Record<ShieldCheckSource, ShieldChannel>>;
}

type HostedCheckOptions = Omit<HostedDetectOptions, "requireFullCoverage">;

/** Local by default. Hosted checks always require full coverage. */
export type ShieldCheckOptions = CheckOptions &
  (
    | { detect?: DetectOptions; hosted?: never }
    | {
        detect?: never;
        hosted: HostedCheckOptions | HostedDetector<string>;
      }
  );

type ExperimentalCheckOptions<M extends string> = CheckOptions & {
  detect?: never;
  hosted:
    | Omit<ExperimentalModelOptions<M>, "requireFullCoverage">
    | HostedDetector<M>;
};

function invalidInput(): ShieldError {
  return new ShieldError(
    "Shield check requires nonempty text within its input limit and a supported source label.",
    "SHIELD_INVALID_INPUT"
  );
}

function isSource(value: unknown): value is ShieldCheckSource {
  return SHIELD_CHECK_SOURCES.some((source) => source === value);
}

function validateInput(value: unknown, maxLength: number): ShieldCheckInput {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw invalidInput();
  }
  if (
    !("text" in value) ||
    typeof value.text !== "string" ||
    !value.text.trim() ||
    value.text.length > maxLength ||
    Object.keys(value).some((key) => key !== "text" && key !== "source")
  ) {
    throw invalidInput();
  }
  const source = "source" in value ? value.source : undefined;
  if (source !== undefined && !isSource(source)) {
    throw invalidInput();
  }
  return { text: value.text, ...(source === undefined ? {} : { source }) };
}

function checkAbort(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new ShieldError("Shield check was canceled.", "SHIELD_ABORTED");
  }
}

/** One signal that aborts with either source, and how to let go of them. */
function eitherSignal(
  first: AbortSignal | undefined,
  second: AbortSignal | undefined
): { signal: AbortSignal | undefined; release(): void } {
  const release = (): void => undefined;
  if (!(first && second) || first === second) {
    return { signal: second ?? first, release };
  }
  const sources = [first, second];
  const controller = new AbortController();
  const listeners = sources.map(
    (source) => () => controller.abort((source as { reason?: unknown }).reason)
  );
  for (const [i, source] of sources.entries()) {
    if (source.aborted) {
      listeners[i]();
      break;
    }
  }
  for (const [i, source] of sources.entries()) {
    source.addEventListener("abort", listeners[i], { once: true });
  }
  return {
    signal: controller.signal,
    release: () => {
      for (const [i, source] of sources.entries()) {
        source.removeEventListener("abort", listeners[i]);
      }
    },
  };
}

/** Local detection that stops when either signal aborts. */
async function detectLocally(
  text: string,
  options: DetectOptions,
  channel: ShieldChannel | undefined,
  abortSignal: AbortSignal | undefined
): Promise<DetectResult> {
  const { signal, release } = eitherSignal(options.signal, abortSignal);
  try {
    const scoped = signal ? { ...options, signal } : options;
    const result = await detectAsync(
      text,
      channel === undefined ? scoped : withExactChannel({ ...scoped, channel })
    );
    checkAbort(abortSignal);
    return result;
  } finally {
    release();
  }
}

function summary(result: DetectResult, input: ShieldCheckInput): CheckResult {
  return {
    detected: result.detected,
    risk: result.risk,
    ...(result.score === undefined ? {} : { score: result.score }),
    categories: [...new Set(result.matches.map((match) => match.category))],
    ...(input.source === undefined ? {} : { source: input.source }),
  };
}

function hostedDetector(
  hosted: NonNullable<ShieldCheckOptions["hosted"]>
): HostedDetector<string> {
  return "detect" in hosted
    ? hosted
    : createHostedDetector({ ...hosted, requireFullCoverage: true });
}

function validChannel(value: unknown): ShieldChannel {
  if (!isShieldChannel(value)) {
    throw new ShieldError(
      `Shield check channel must be one of: ${SHIELD_CHANNELS.join(", ")}.`,
      "SHIELD_INVALID_CONFIGURATION"
    );
  }
  return value;
}

function channelPicker(
  options: ShieldCheckOptions
): (source: ShieldCheckSource | undefined) => ShieldChannel | undefined {
  const fixed =
    options.channel === undefined ? undefined : validChannel(options.channel);
  const forward = options.forwardSourceChannel;
  const mapped = new Map<string, ShieldChannel>();
  if (forward) {
    const table = forward === true ? SHIELD_CHECK_CHANNELS : forward;
    for (const [source, channel] of Object.entries(table)) {
      if (!isSource(source)) {
        throw new ShieldError(
          `forwardSourceChannel keys must be one of: ${SHIELD_CHECK_SOURCES.join(", ")}.`,
          "SHIELD_INVALID_CONFIGURATION"
        );
      }
      mapped.set(source, validChannel(channel));
    }
  }
  return (source) =>
    fixed ?? (source === undefined ? undefined : mapped.get(source));
}

/**
 * A model-invoked inspection tool, not an execution gate. Use middleware or
 * application-controlled checks to enforce detection before content is used.
 */
export function shieldCheck<M extends string = never>(
  options: ExperimentalCheckOptions<M>
): ShieldCheckTool<InferredModel<M>>;
export function shieldCheck(options?: ShieldCheckOptions): ShieldCheckTool;
export function shieldCheck(
  options: ShieldCheckOptions = {}
): ShieldCheckTool<string> {
  if (options.hosted !== undefined && options.detect !== undefined) {
    throw new ShieldError(
      "Configure either local detection or hosted detection for Shield check.",
      "SHIELD_INVALID_CONFIGURATION"
    );
  }
  const maxLength = options.detect?.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
  if (!Number.isSafeInteger(maxLength) || maxLength < 1) {
    throw new ShieldError(
      "Shield check maxInputLength must be a positive safe integer.",
      "SHIELD_INVALID_CONFIGURATION"
    );
  }
  const hosted =
    options.hosted === undefined ? undefined : hostedDetector(options.hosted);
  const localOptions = { ...options.detect, maxInputLength: maxLength };
  const channelFor = channelPicker(options);
  return {
    description:
      options.description ??
      "Check the complete supplied text for prompt injection and jailbreaks. Returns detection, risk, and categories without repeating the text. No detection is not a guarantee of safety. This tool does not authorize actions.",
    inputSchema: jsonSchema<ShieldCheckInput>(
      {
        type: "object",
        properties: {
          text: {
            type: "string",
            minLength: 1,
            maxLength,
            description: "The complete, unmodified text to inspect.",
          },
          source: { type: "string", enum: [...SHIELD_CHECK_SOURCES] },
        },
        required: ["text"],
        additionalProperties: false,
      },
      {
        validate(value) {
          try {
            return { success: true, value: validateInput(value, maxLength) };
          } catch {
            return { success: false, error: invalidInput() };
          }
        },
      }
    ),
    async execute(value, { abortSignal }): Promise<ShieldCheckResult<string>> {
      const input = validateInput(value, maxLength);
      checkAbort(abortSignal);
      const channel = channelFor(input.source);
      if (!hosted) {
        const result = await detectLocally(
          input.text,
          localOptions,
          channel,
          abortSignal
        );
        return { ...summary(result, input), engine: "local" };
      }
      const result = await hosted.detect(input.text, {
        signal: abortSignal,
        ...(channel === undefined ? {} : { channel }),
      });
      checkAbort(abortSignal);
      const coverage = result.shield.coverage;
      if (!coverage || coverage.truncated) {
        throw new ShieldAPIError(
          "Shield did not confirm full input coverage.",
          "SHIELD_INCOMPLETE_COVERAGE"
        );
      }
      return {
        ...summary(result, input),
        engine: "hosted",
        model: result.model,
        coverage,
        ...(result.shield.channel === undefined
          ? {}
          : { channel: result.shield.channel }),
        modelScore: result.shield.model_score,
        rules: result.shield.rules,
      };
    },
  };
}
