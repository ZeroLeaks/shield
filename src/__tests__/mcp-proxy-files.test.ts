import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseProxyArgs } from "../mcp-proxy/args";
import { decisionLine, openDecisionLog } from "../mcp-proxy/decision-log";
import { createLineReader } from "../mcp-proxy/jsonrpc";
import {
  createPinsSaver,
  loadPins,
  PinsFileError,
  parsePins,
} from "../mcp-proxy/pins-file";
import { PolicyFileError, parsePolicyFile } from "../mcp-proxy/policy-file";
import { createToolPolicy } from "../policy";
import type { ToolPins } from "../tools";

const temporary: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "shield-proxy-"));
  temporary.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of temporary.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("parseProxyArgs", () => {
  it("reads the server command after -- and leaves its flags alone", () => {
    const parsed = parseProxyArgs([
      "--",
      "npx",
      "-y",
      "server",
      "--log",
      "x",
      "--help",
    ]);

    expect(parsed).toEqual({
      kind: "proxy",
      args: {
        command: "npx",
        commandArgs: ["-y", "server", "--log", "x", "--help"],
        onDetection: "block",
        onFlaggedTools: "drop",
      },
    });
  });

  it("reads every option, as two words or with =", () => {
    const parsed = parseProxyArgs([
      "--policy",
      "policy.json",
      "--pins=pins.json",
      "--log",
      "decisions.jsonl",
      "--on-detection=warn",
      "--on-flagged-tools",
      "throw",
      "--",
      "node",
      "server.js",
    ]);

    expect(parsed).toEqual({
      kind: "proxy",
      args: {
        command: "node",
        commandArgs: ["server.js"],
        policyFile: "policy.json",
        pinsFile: "pins.json",
        logFile: "decisions.jsonl",
        onDetection: "warn",
        onFlaggedTools: "throw",
      },
    });
  });

  it("answers --help and --version before the separator only", () => {
    expect(parseProxyArgs(["--help"])).toEqual({ kind: "help" });
    expect(parseProxyArgs(["-h", "--", "node"])).toEqual({ kind: "help" });
    expect(parseProxyArgs(["--version"])).toEqual({ kind: "version" });
    expect(parseProxyArgs(["-v"])).toEqual({ kind: "version" });
    expect(parseProxyArgs(["--", "node", "--version"]).kind).toBe("proxy");
  });

  it.each([
    [["node", "server.js"], 'put the server command after "--"'],
    [["--policy", "p.json"], 'missing "--" before the server command'],
    [["--"], 'missing the server command after "--"'],
    [["--polcy", "p.json", "--", "node"], 'unknown option "--polcy"'],
    [["--policy", "--", "node"], "--policy needs a value"],
    [["--policy=", "--", "node"], "--policy needs a value"],
    [
      ["--log", "a", "--log", "b", "--", "node"],
      "--log was given more than once",
    ],
    [
      ["--on-detection", "allow", "--", "node"],
      '--on-detection must be block or warn, not "allow"',
    ],
    [
      ["--on-flagged-tools=block", "--", "node"],
      '--on-flagged-tools must be drop or throw or warn, not "block"',
    ],
  ])("rejects %j", (argv, message) => {
    const parsed = parseProxyArgs(argv);

    expect(parsed.kind).toBe("error");
    expect(parsed.kind === "error" && parsed.message).toContain(message);
  });
});

describe("parsePolicyFile", () => {
  function problems(policy: unknown): string[] {
    try {
      parsePolicyFile(JSON.stringify(policy));
    } catch (error) {
      expect(error).toBeInstanceOf(PolicyFileError);
      return (error as PolicyFileError).problems;
    }
    throw new Error("expected the policy to be rejected");
  }

  it("reads every option createToolPolicy takes from JSON", () => {
    const policy = {
      allow: ["github_*", "echo"],
      deny: ["delete_*"],
      rules: {
        fetch_page: { labels: ["untrusted"] },
        send_email: {
          labels: ["sink"],
          maxCalls: 3,
          destinations: { arguments: ["to", "cc"], allow: ["acme.com"] },
        },
      },
      maxTotalCalls: 50,
      flow: "trifecta",
      guessLabels: true,
      validateArguments: false,
    };

    const options = parsePolicyFile(JSON.stringify(policy));

    expect(JSON.parse(JSON.stringify(options))).toEqual(policy);
    expect(() => createToolPolicy(options)).not.toThrow();
  });

  it("accepts an empty policy and flow: false", () => {
    expect(parsePolicyFile("{}")).toEqual({});
    expect(parsePolicyFile('{"flow": false}')).toEqual({ flow: false });
  });

  it("rejects a misspelled key at every level instead of ignoring it", () => {
    expect(problems({ denny: ["delete_*"] })).toEqual([
      "denny is not a known key (known keys: allow, deny, rules, maxTotalCalls, flow, guessLabels, validateArguments)",
    ]);
    expect(problems({ rules: { send_email: { maxCals: 3 } } })).toEqual([
      'rules["send_email"].maxCals is not a known key (known keys of rules["send_email"]: labels, maxCalls, destinations)',
    ]);
    expect(
      problems({
        rules: { send: { destinations: { arguments: [], alow: [] } } },
      })
    ).toEqual([
      'rules["send"].destinations.alow is not a known key (known keys of rules["send"].destinations: arguments, allow)',
      'rules["send"].destinations.allow must be a list of non-empty strings',
    ]);
  });

  it("says why approve, tools, and state can't be in a file", () => {
    const found = problems({ approve: true, tools: [], state: {} });

    expect(found).toHaveLength(3);
    expect(found[0]).toContain("approve is a function");
    expect(found[1]).toContain("tools can't be set in a policy file");
    expect(found[2]).toContain("state can't be set in a policy file");
  });

  it("reports every wrong value with its path", () => {
    expect(
      problems({
        allow: "echo",
        deny: ["ok", 3],
        rules: {
          "": {},
          a: { labels: ["sink", "sync"], maxCalls: -1 },
          b: { maxCalls: 1.5, destinations: [] },
          c: "sink",
        },
        maxTotalCalls: "10",
        flow: "strict",
        guessLabels: "yes",
        validateArguments: 0,
      })
    ).toEqual([
      "allow must be a list of non-empty strings",
      "deny must be a list of non-empty strings",
      'rules[""]: a rule needs a tool name or glob',
      'rules["a"].labels must be a list of labels ("untrusted", "private", "sink")',
      'rules["a"].maxCalls must be a whole number, 0 or more',
      'rules["b"].maxCalls must be a whole number, 0 or more',
      'rules["b"].destinations must be an object with "arguments" and "allow" lists',
      'rules["c"] must be an object',
      "maxTotalCalls must be a whole number, 0 or more",
      'flow must be "untrusted", "trifecta", or false',
      "guessLabels must be true or false",
      "validateArguments must be true or false",
    ]);
  });

  it("rejects text that isn't a JSON object", () => {
    expect(() => parsePolicyFile("{ deny: [] }")).toThrow(PolicyFileError);
    expect(() => parsePolicyFile("[]")).toThrow(
      "the policy must be a JSON object"
    );
    expect(() => parsePolicyFile("null")).toThrow(PolicyFileError);
  });

  it("keeps a rule for a tool named __proto__ as a rule", () => {
    const options = parsePolicyFile(
      '{"rules": {"__proto__": {"maxCalls": 0}}}'
    );
    const policy = createToolPolicy(options);

    expect(policy.check({ name: "__proto__" }).reason).toBe("call_limit");
    expect(policy.check({ name: "echo" }).allowed).toBe(true);
  });
});

describe("pins file", () => {
  it("starts empty when the file doesn't exist", () => {
    expect(Object.keys(loadPins(join(tempDir(), "pins.json")))).toEqual([]);
  });

  it("refuses a file that isn't a JSON object of strings", () => {
    expect(() => parsePins("not json")).toThrow(PinsFileError);
    expect(() => parsePins("[]")).toThrow("the pins must be a JSON object");
    expect(() => parsePins('{"echo": 1}')).toThrow(
      'the pin for tool "echo" must be a string'
    );
  });

  it("saves only when pins were added, replacing the file whole", async () => {
    const file = join(tempDir(), "pins.json");
    writeFileSync(file, '{"echo":"a"}');
    const pins = loadPins(file);
    const errors: unknown[] = [];
    const saver = createPinsSaver(file, pins, (error) => errors.push(error));

    await saver.save();
    expect(readFileSync(file, "utf8")).toBe('{"echo":"a"}');

    Object.defineProperty(pins, "__proto__", {
      value: "b",
      enumerable: true,
      writable: true,
      configurable: true,
    });
    pins.search = "c";
    await Promise.all([saver.save(), saver.save()]);

    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual(
      JSON.parse('{"echo":"a","__proto__":"b","search":"c"}')
    );
    expect(Object.keys(loadPins(file))).toEqual([
      "echo",
      "__proto__",
      "search",
    ]);
    expect(errors).toEqual([]);
  });

  it("reports a failed save instead of throwing", async () => {
    const pins: ToolPins = {};
    const errors: unknown[] = [];
    const saver = createPinsSaver(
      join(tempDir(), "missing", "pins.json"),
      pins,
      (error) => errors.push(error)
    );
    pins.echo = "a";

    await saver.save();

    expect(errors).toHaveLength(1);
  });
});

describe("decision log", () => {
  it("writes identifiers on one line and leaves unset fields out", () => {
    const line = decisionLine(
      {
        kind: "tool_call",
        action: "blocked",
        reason: "denied_tool",
        tool: `delete\n_file${"x".repeat(200)}`,
        ids: [],
      },
      new Date("2026-12-07T10:00:00.000Z")
    );

    expect(line).not.toContain("\\n");
    expect(JSON.parse(line)).toEqual({
      time: "2026-12-07T10:00:00.000Z",
      kind: "tool_call",
      action: "blocked",
      reason: "denied_tool",
      tool: `delete _file${"x".repeat(116)}...`,
    });
  });

  it("appends to an existing file", () => {
    const file = join(tempDir(), "decisions.jsonl");
    writeFileSync(file, "earlier\n");
    const log = openDecisionLog(file, () => undefined);

    log.write({ kind: "resource", action: "allowed", reason: "clean" });
    log.close();
    log.write({ kind: "resource", action: "allowed", reason: "clean" });

    const lines = readFileSync(file, "utf8").trimEnd().split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe("earlier");
    expect(JSON.parse(lines[1] ?? "")).toMatchObject({ kind: "resource" });
  });

  it("throws when the file can't be opened", () => {
    expect(() =>
      openDecisionLog(join(tempDir(), "missing", "log"), () => undefined)
    ).toThrow();
  });
});

describe("createLineReader", () => {
  function read(chunks: Array<string | Buffer>, max = 1024) {
    const lines: string[] = [];
    let overflows = 0;
    const reader = createLineReader(
      max,
      (line) => lines.push(line),
      () => {
        overflows += 1;
      }
    );
    for (const chunk of chunks) {
      reader.push(Buffer.from(chunk));
    }
    return { lines, overflows };
  }

  it("joins a line split across chunks and splits chunks with several", () => {
    expect(read(['{"a":', '1}\n{"b":2}\r\n\n{"c"', ":3}\n"]).lines).toEqual([
      '{"a":1}',
      '{"b":2}',
      '{"c":3}',
    ]);
  });

  it("keeps a character whose bytes arrive in two chunks", () => {
    const bytes = Buffer.from('"héllo €"\n');

    expect(read([bytes.subarray(0, 3), bytes.subarray(3)]).lines).toEqual([
      '"héllo €"',
    ]);
  });

  it("stops at a line over the limit", () => {
    const { lines, overflows } = read(
      ["ok\n", "x".repeat(8), "xxx\nlater\n"],
      10
    );

    expect(lines).toEqual(["ok"]);
    expect(overflows).toBe(1);
  });
});
