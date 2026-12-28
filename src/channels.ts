/**
 * Where a text reaches the model, as the caller declares it. The hosted API
 * accepts the same values (`channel` on a moderation request or batch item).
 * The caller asserts the channel; Shield does not verify it. A declared
 * channel may later relax or tighten detection, so tool output must never be
 * declared a `document`.
 */
export const SHIELD_CHANNELS = [
  "user",
  "tool_result",
  "document",
  "email",
  "web_page",
  "mcp_description",
  "skill_file",
  "agent_message",
  "system_prompt",
  "unspecified",
] as const;

export type ShieldChannel = (typeof SHIELD_CHANNELS)[number];

/** The channel of text whose source was not declared. */
export const DEFAULT_SHIELD_CHANNEL: ShieldChannel = "unspecified";

export function isShieldChannel(value: unknown): value is ShieldChannel {
  return SHIELD_CHANNELS.some((channel) => channel === value);
}
