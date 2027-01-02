import { type ShieldOpenAIOptions, shieldOpenAI } from "./openai";

export interface ShieldGroqOptions extends ShieldOpenAIOptions {}

export function shieldGroq<
  T extends { chat: { completions: { create(...args: unknown[]): unknown } } },
>(client: T, options: ShieldGroqOptions = {}): T {
  return shieldOpenAI(client, options);
}
