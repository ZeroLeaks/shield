// Stands in for the native tokenizer process. Called as
// `fake-tokenizer.mjs -u -c SCRIPT <dir>/<scenario>.json`; every start is
// counted in <dir>/starts so a scenario can act on its first process only.
import { appendFileSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { createInterface } from "node:readline";

const path = process.argv.at(-1);
const scenario = basename(path, ".json");
const starts = join(dirname(path), "starts");
appendFileSync(starts, "x");
const start = readFileSync(starts, "utf8").length;
const first = start === 1;

if (scenario === "never" || (scenario === "no-restart" && !first)) {
  process.exit(1);
}
process.stdout.write("ready\n");
for await (const line of createInterface({ input: process.stdin })) {
  const text = JSON.parse(line);
  if (
    scenario === "stall-always" ||
    (scenario === "stall-first" && first) ||
    (scenario === "stall-twice" && start <= 2) ||
    text === "stall"
  ) {
    continue;
  }
  if ((scenario === "exit-first" || scenario === "no-restart") && first) {
    process.exit(0);
  }
  if (scenario === "garbage-first" && first) {
    process.stdout.write("not a count\n");
    continue;
  }
  process.stdout.write(`${text.length}\n`);
}
