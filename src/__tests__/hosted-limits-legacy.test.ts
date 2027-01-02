import { describe, expect, it, vi } from "vitest";
import type { ShieldChannel } from "../channels";
import { type DetectorHooks, hooksOf } from "../detector-hooks";
import { createHostedDetector, type HostedDetectOptions } from "../hosted";
import { API_KEY, hostedServer, item, sentItems } from "./hosted-server";

const ENDPOINT = "https://shield.example.test/v1/moderations";

const refuse = (status = 400, code = "invalid_request", param = "input") =>
  Response.json({ error: { code, param } }, { status });

/** A gateway that may refuse a request before answering it. */
function gateway(
  check: (body: any, index: number) => Response | undefined = () => undefined,
  extra: HostedDetectOptions = { endpoint: ENDPOINT }
) {
  const bodies: any[] = [];
  const fetcher = vi.fn<typeof fetch>((_url, init) => {
    const body = JSON.parse(String(init?.body));
    const index = bodies.push(body) - 1;
    return Promise.resolve(
      check(body, index) ??
        Response.json({
          model: body.model,
          results: sentItems(body).map((sent) =>
            item(sent, { score: sent.text.includes("EVIL") ? 0.9 : 0.02 })
          ),
        })
    );
  });
  const hosted = createHostedDetector({
    apiKey: API_KEY,
    fetch: fetcher,
    maxRetries: 0,
    ...extra,
  });
  const hooks = hooksOf(hosted.options().secondaryDetector) as DetectorHooks;
  const many = (...inputs: (string | [string, ShieldChannel])[]) =>
    hooks.detectMany(
      inputs.map((input) =>
        typeof input === "string"
          ? { input, channel: "unspecified" as const }
          : { input: input[0], channel: input[1] }
      ),
      undefined
    );
  return { bodies, hosted, many };
}

const noChannels = (body: any) =>
  "channel" in body
    ? refuse(400, "unsupported_parameter", "channel")
    : undefined;
const stringsOnly = (body: any) =>
  noChannels(body) ??
  (Array.isArray(body.input) &&
  body.input.some((entry: unknown) => typeof entry !== "string")
    ? refuse()
    : undefined);

describe("batches on custom endpoints", () => {
  it("sends plain strings with one shared channel", async () => {
    const { bodies, many } = gateway();
    await many("a", "b");
    const results = await many(["a", "user"], ["b", "user"]);
    expect(bodies).toEqual([
      { model: "shield", input: ["a", "b"] },
      { model: "shield", input: ["a", "b"], channel: "user" },
    ]);
    expect(results[1]).toMatchObject({ shield: { channel: "user" } });
  });

  it("keeps per-item channels when they differ", async () => {
    const { bodies, many } = gateway();
    await many(["a", "user"], ["b", "tool_result"]);
    expect(bodies[0].input).toEqual([
      { type: "text", text: "a", channel: "user" },
      { type: "text", text: "b", channel: "tool_result" },
    ]);
  });

  it("keeps the item shape on the ZeroLeaks API", async () => {
    const { bodies, many } = gateway(undefined, {});
    await many(["a", "user"], ["b", "user"]);
    expect(bodies[0].input[0]).toEqual({
      type: "text",
      text: "a",
      channel: "user",
    });
  });

  it("drops channels from a batch a legacy gateway refuses", async () => {
    const { bodies, many } = gateway(stringsOnly);
    await many(["a", "user"], ["b", "user"]);
    await many(["c", "user"], ["d", "tool_result"]);
    expect(bodies.map((body) => body.input)).toEqual([
      ["a", "b"],
      ["a", "b"],
      ["c", "d"],
    ]);
    expect(bodies.slice(1).every((body) => !("channel" in body))).toBe(true);
  });

  it("falls back to single inputs for mixed channels", async () => {
    const { bodies, many } = gateway(stringsOnly);
    const results = await many(["a", "user"], ["EVIL", "tool_result"]);
    expect(results.map((r) => r.detected)).toEqual([false, true]);
    expect(bodies.slice(1)).toEqual([
      { model: "shield", input: "a", channel: "user" },
      { model: "shield", input: "a" },
      { model: "shield", input: "EVIL" },
    ]);
  });

  it.each([400, 413, 422])(
    "falls back after HTTP %i and remembers it",
    async (status) => {
      const { bodies, many, hosted } = gateway((body) =>
        Array.isArray(body.input) ? refuse(status) : undefined
      );
      const results = await many(["a", "user"], ["EVIL", "tool_result"]);
      expect(results.map((r) => r.detected)).toEqual([false, true]);
      await many("c", "d");
      await hosted.detectBatch(["e"]);
      expect(bodies.slice(1)).toEqual([
        { model: "shield", input: "a", channel: "user" },
        { model: "shield", input: "EVIL", channel: "tool_result" },
        { model: "shield", input: "c" },
        { model: "shield", input: "d" },
        { model: "shield", input: "e" },
      ]);
    }
  );

  it("falls back when the batch without channels is refused too", async () => {
    const { bodies, many } = gateway(
      (body) =>
        noChannels(body) ?? (Array.isArray(body.input) ? refuse() : undefined)
    );
    await many(["a", "user"], ["b", "user"]);
    expect(bodies.pop()).toEqual({ model: "shield", input: "b" });
  });

  it("does not remember a fallback that failed", async () => {
    let down = true;
    const { bodies, many } = gateway(() => (down ? refuse() : undefined));
    await expect(many("a", "b")).rejects.toMatchObject({ status: 400 });
    expect(bodies).toHaveLength(2);
    down = false;
    await many("a", "b");
    expect(bodies[2].input).toEqual(["a", "b"]);
  });

  it("does not fall back on other failures", async () => {
    const { bodies, many } = gateway(() => refuse(500));
    await expect(many("a", "b")).rejects.toMatchObject({ status: 500 });
    expect(bodies).toHaveLength(1);
  });

  it.each<HostedDetectOptions>([
    {},
    { endpoint: ENDPOINT, contract: "rescaled-v1" },
  ])("does not fall back where batches are known (%j)", async (extra) => {
    const { bodies, many } = gateway(() => refuse(), extra);
    await expect(many("a", "b")).rejects.toMatchObject({ status: 400 });
    expect(bodies).toHaveLength(1);
  });

  it("keeps single requests as they were", async () => {
    const { bodies, hosted } = gateway(() => refuse());
    await expect(hosted.detect("a", { channel: "user" })).rejects.toMatchObject(
      { status: 400 }
    );
    expect(bodies).toEqual([{ model: "shield", input: "a", channel: "user" }]);
  });

  it("sends a one-item detectBatch as a string array", async () => {
    const server = hostedServer();
    await createHostedDetector({
      endpoint: ENDPOINT,
      fetch: server.fetcher,
    }).detectBatch(["a"]);
    expect(server.bodies).toEqual([{ model: "shield", input: ["a"] }]);
  });
});
