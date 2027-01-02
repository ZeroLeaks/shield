// biome-ignore-all lint/performance/noBarrelFile: this is the package's public entry point.

export {
  isShieldChannel,
  SHIELD_CHANNELS,
  type ShieldChannel,
} from "./channels";
export { type AsyncDetector, anyOf } from "./combine";
export {
  type ConversationDetectOptions,
  type ConversationDetectResult,
  type ConversationMessage,
  type DetectContext,
  type DetectNormalizationOptions,
  type DetectOptions as LocalDetectOptions,
  type DetectResult as LocalDetectResult,
  detect as detectLocal,
  detectAsync,
  detectConversation,
} from "./detect";
export {
  type BlockedFinding,
  type InjectionDetails,
  InjectionDetectedError,
  type InjectionSource,
  LeakDetectedError,
  OutputBlockedError,
  ShieldError,
  ToolPolicyError,
} from "./errors";
export {
  type HardenOptions,
  harden,
  type SpotlightOptions,
  spotlight,
  spotlightInstruction,
} from "./harden";
export {
  type BatchingHostedDetector,
  createHostedDetector,
  detect,
  detectBatch,
  type ExperimentalModelOptions,
  type HostedBatchInput,
  type HostedCoverage,
  type HostedDetectOptions,
  type HostedDetectOptions as DetectOptions,
  type HostedDetector,
  type HostedDetectResult,
  type HostedDetectResult as DetectResult,
  type HostedRequestOptions,
  MAX_HOSTED_BATCH_SIZE,
  MAX_HOSTED_INPUT_LENGTH,
  SHIELD_API_BASE_URL,
  SHIELD_MODELS,
  ShieldAPIError,
  type ShieldContract,
  type ShieldModel,
} from "./hosted";
export type {
  HostedShieldDetails,
  HostedSpan,
  HostedSpanCoverage,
} from "./hosted-result";
export {
  createLlmDetector,
  LLM_DETECTOR_PROMPT,
  type LlmDetector,
  type LlmDetectorOptions,
} from "./llm";
export {
  type CanaryMatchKind,
  type CanaryOptions,
  canaryInstruction,
  createCanary,
  DEFAULT_PII_KINDS,
  detectExfiltration,
  detectInjection,
  detectPII,
  detectSecrets,
  EXFILTRATION_KINDS,
  type ExfiltrationOptions,
  findCanary,
  INJECTION_KINDS,
  type InjectionOptions,
  ibanChecksumValid,
  isAllowedHost,
  luhnValid,
  type OutputFinding,
  type OutputFindingType,
  PII_KINDS,
  type PIIKind,
  type PIIOptions,
  type RedactOptions,
  redactFindings,
  redactionLabel,
  type ScanOutputOptions,
  type ScanOutputResult,
  SECRET_KINDS,
  type SecretsOptions,
  type Severity,
  scanOutputText,
} from "./output";
export {
  createToolPolicy,
  guessToolLabels,
  type SchemaViolation,
  type ToolLabel,
  type ToolPolicy,
  type ToolPolicyCall,
  type ToolPolicyDecision,
  type ToolPolicyOptions,
  type ToolPolicyReason,
  type ToolPolicyRefusal,
  type ToolPolicyRule,
  type ToolPolicyState,
  type ToolSet,
} from "./policy";
export {
  type ShieldAISdkOptions,
  type ShieldLanguageModelMiddleware,
  shieldLanguageModelMiddleware,
  shieldMiddleware,
} from "./providers/ai-sdk";
export {
  type ShieldAnthropicOptions,
  shieldAnthropic,
} from "./providers/anthropic";
export {
  type ShieldGoogleGenAIOptions,
  shieldGoogleGenAI,
} from "./providers/google";
export { type ShieldGroqOptions, shieldGroq } from "./providers/groq";
export type {
  ShieldHistoryOptions,
  ShieldProviderOptions,
} from "./providers/guard";
export type { IncompleteCoveragePolicy } from "./providers/input-guard";
export type {
  ShieldChannelContext,
  ShieldChannelResolver,
  ShieldContentKind,
  ShieldFileLoader,
  ShieldFileReference,
  ShieldRedaction,
} from "./providers/input-scan";
export { type ShieldMcpOptions, shieldMcpClient } from "./providers/mcp";
export { type ShieldMistralOptions, shieldMistral } from "./providers/mistral";
export { type ShieldOpenAIOptions, shieldOpenAI } from "./providers/openai";
export {
  type ShieldInjectionInfo,
  type ShieldInputGuardrail,
  type ShieldInputGuardrailOptions,
  type ShieldLeakInfo,
  type ShieldOutputGuardrail,
  type ShieldOutputGuardrailOptions,
  type ShieldPolicySource,
  type ShieldToolGuardrailBehavior,
  type ShieldToolInputGuardrail,
  type ShieldToolInputGuardrailOptions,
  type ShieldToolOutputGuardrail,
  type ShieldToolOutputGuardrailOptions,
  type ShieldToolPolicyGuardrail,
  type ShieldToolPolicyGuardrailOptions,
  shieldInputGuardrail,
  shieldOutputGuardrail,
  shieldToolInputGuardrail,
  shieldToolOutputGuardrail,
  shieldToolPolicyGuardrail,
} from "./providers/openai-agents";
export {
  type SanitizeOptions,
  type SanitizeResult,
  sanitize,
  sanitizeObject,
} from "./sanitize";
export {
  pinTools,
  type ScanToolsOptions,
  type ScanToolsResult,
  scanTools,
  scanToolsAsync,
  type ToolDefinition,
  type ToolPins,
  type ToolScanResult,
} from "./tools";
