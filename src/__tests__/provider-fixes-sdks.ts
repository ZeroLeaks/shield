import {
  convertToModelMessages as convertToModelMessages7,
  generateText as generateText7,
  jsonSchema as jsonSchema7,
  wrapLanguageModel as wrapLanguageModel7,
} from "ai";
import { MockLanguageModelV4 } from "ai/test";
import {
  generateText as generateText4,
  wrapLanguageModel as wrapLanguageModel4,
} from "ai-v4";
import { MockLanguageModelV1 } from "ai-v4/test";
import {
  convertToModelMessages as convertToModelMessages5,
  generateText as generateText5,
  jsonSchema as jsonSchema5,
  wrapLanguageModel as wrapLanguageModel5,
} from "ai-v5";
import { MockLanguageModelV2 } from "ai-v5/test";
import {
  convertToModelMessages as convertToModelMessages6,
  generateText as generateText6,
  jsonSchema as jsonSchema6,
  wrapLanguageModel as wrapLanguageModel6,
} from "ai-v6";
import { MockLanguageModelV3 } from "ai-v6/test";
import { harness } from "./provider-fixes-helpers";

(globalThis as any).AI_SDK_LOG_WARNINGS = false;

export const v4 = harness(
  4,
  { generateText: generateText4, wrapLanguageModel: wrapLanguageModel4 },
  MockLanguageModelV1
);
export const v5 = harness(
  5,
  {
    generateText: generateText5,
    wrapLanguageModel: wrapLanguageModel5,
    convertToModelMessages: convertToModelMessages5,
    jsonSchema: jsonSchema5,
  },
  MockLanguageModelV2
);
export const v6 = harness(
  6,
  {
    generateText: generateText6,
    wrapLanguageModel: wrapLanguageModel6,
    convertToModelMessages: convertToModelMessages6,
    jsonSchema: jsonSchema6,
  },
  MockLanguageModelV3
);
export const v7 = harness(
  7,
  {
    generateText: generateText7,
    wrapLanguageModel: wrapLanguageModel7,
    convertToModelMessages: convertToModelMessages7,
    jsonSchema: jsonSchema7,
  },
  MockLanguageModelV4
);
export const SDKS = [v4, v5, v6, v7];
