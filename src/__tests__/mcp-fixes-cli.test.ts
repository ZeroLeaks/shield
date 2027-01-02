import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "tsup";
import { afterAll, beforeAll, expect, it } from "vitest";

const TIMEOUT = 30_000;
let dir: string;

// A server whose resources are as long as their URI says.
const SERVER = `
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, params } = JSON.parse(line);
  const [size, mark = ""] = params.uri.split(":");
  const half = "The figures look stable. ".repeat(Number(size) / 50);
  const result = { contents: [{ uri: params.uri, text: half + mark + half }] };
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\\n");
}).on("close", () => process.exit(0));
`;

// Stands in for the API: reads only the first 20,000 characters.
const API = `
globalThis.fetch = async (_url, init) => {
  const body = JSON.parse(String(init.body));
  const items = Array.isArray(body.input) ? body.input : [{ text: body.input, channel: body.channel }];
  return Response.json({ id: "modr-1", model: body.model, results: items.map((item) => {
    const flagged = item.text.slice(0, 20000).includes("EVIL");
    const score = flagged ? 0.9 : 0.01;
    return { flagged, categories: { prompt_injection: flagged }, category_scores: { prompt_injection: score },
      shield: { model_score: score, rules: false, coverage: { truncated: item.text.length > 20000, windows: 1, max_windows: 8 }, channel: item.channel || "unspecified", threshold: 0.5 } };
  }) });
};
`;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "shield-fixes-cli-"));
  writeFileSync(join(dir, "server.cjs"), SERVER);
  writeFileSync(join(dir, "api.cjs"), API);
  await build({
    entry: { cli: fileURLToPath(new URL("../cli.ts", import.meta.url)) },
    format: ["cjs"],
    outDir: dir,
    outExtension: () => ({ js: ".cjs" }),
    target: "es2019",
    config: false,
    silent: true,
    dts: false,
    splitting: false,
    clean: false,
  });
}, TIMEOUT);

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

async function session(name: string, flags: string[], uris: string[]) {
  const log = join(dir, `${name}.jsonl`);
  const child = spawn(
    process.execPath,
    [
      "--require",
      join(dir, "api.cjs"),
      join(dir, "cli.cjs"),
      "mcp-proxy",
      "--hosted",
      "--log",
      log,
      ...flags,
      "--",
      process.execPath,
      join(dir, "server.cjs"),
    ],
    { env: { ...process.env, ZEROLEAKS_API_KEY: "zl_test_only" } }
  );
  let out = "";
  child.stdout.on("data", (chunk) => {
    out += chunk;
  });
  child.stderr.resume();
  const closed = new Promise((done) => child.once("close", done));
  for (const [id, uri] of uris.entries()) {
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id, method: "resources/read", params: { uri } })}\n`
    );
  }
  child.stdin.end();
  await closed;
  const parse = (lines: string) =>
    lines
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
  return {
    answers: parse(out).sort((a, b) => a.id - b.id),
    decisions: parse(readFileSync(log, "utf8")).map(
      (d) => `${d.action} ${d.reason}`
    ),
  };
}

it(
  "checks long content in full under --hosted and blocks what it can't",
  async () => {
    const { answers, decisions } = await session(
      "default",
      [],
      ["60000:EVIL", "300000"]
    );
    expect(answers.map((a) => a.error.data.reason)).toEqual([
      "injection",
      "incomplete_coverage",
    ]);
    expect(decisions.sort()).toEqual([
      "blocked incomplete_coverage",
      "blocked injection",
    ]);
  },
  TIMEOUT
);

it(
  "honors --on-incomplete-coverage",
  async () => {
    const { answers, decisions } = await session(
      "warn",
      ["--on-incomplete-coverage", "warn"],
      ["300000"]
    );
    expect(answers[0].result.contents).toHaveLength(1);
    expect(decisions).toEqual(["flagged incomplete_coverage"]);
  },
  TIMEOUT
);
