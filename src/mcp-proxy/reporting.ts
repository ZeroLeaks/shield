import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  sign,
} from "node:crypto";
import {
  closeSync,
  fstatSync,
  openSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import type { Decision } from "./decision-log";
import { parsePolicyFile } from "./policy-file";
import {
  CONNECTION_ID,
  MAX_RECEIPT_TOOLS,
  type ProxyCounts,
  type ProxyReceipt,
  REPORT_ID,
  receiptMessage,
  toolBinding,
} from "./receipt";

const TOOL_NAME = /^[a-zA-Z0-9_.:-]{1,128}$/;
const POLICY_REFUSALS = new Set([
  "denied_tool",
  "tool_not_allowed",
  "invalid_arguments",
  "call_limit",
  "untrusted_to_sink",
]);
const DESTINATION = "https://zeroleaks.ai/api/v1/shield/receipts";
const sha256 = (value: string): string =>
  createHash("sha256").update(value).digest("hex");

function publicKeyHex(privateKey: KeyObject): string {
  const key = createPublicKey(privateKey).export({ format: "jwk" });
  if (key.crv !== "P-256" || !key.x || !key.y) {
    throw new Error("Invalid signing key");
  }
  return `04${Buffer.from(key.x, "base64url").toString("hex")}${Buffer.from(key.y, "base64url").toString("hex")}`;
}

function validTools(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= MAX_RECEIPT_TOOLS &&
    new Set(value).size === value.length &&
    value.every((tool) => typeof tool === "string" && TOOL_NAME.test(tool))
  );
}

/** The descriptor printed to stdout is public. The exclusive local file never is. */
export function createReportLink(args: string[]): string {
  const [scanId, policyFile, keyFile, ...tools] = args;
  if (
    !(
      scanId &&
      REPORT_ID.test(scanId) &&
      keyFile &&
      policyFile &&
      validTools(tools)
    )
  ) {
    throw new Error("Invalid report link");
  }
  const policy = readFileSync(policyFile, "utf8");
  parsePolicyFile(policy);
  const { privateKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const descriptor = {
    scanId,
    policySha256: sha256(policy),
    publicKey: publicKeyHex(privateKey),
    toolHashes: tools.map((tool) => sha256(toolBinding(scanId, tool))),
  };
  writeFileSync(
    keyFile,
    JSON.stringify({
      scanId,
      tools,
      privateKey: privateKey.export({ format: "pem", type: "pkcs8" }),
    }),
    { mode: 0o600, flag: "wx" }
  );
  return JSON.stringify(descriptor);
}

export interface ProxyReporter {
  observe(decision: Decision): void;
  close(): Promise<void>;
}

function readSigningFile(keyFile: string): Record<string, unknown> {
  const fd = openSync(keyFile, "r");
  try {
    const stat = fstatSync(fd);
    // biome-ignore lint/suspicious/noBitwiseOperators: check the group and other POSIX permission bits.
    const shared = (stat.mode & 0o077) !== 0;
    if (
      !stat.isFile() ||
      stat.size > 8192 ||
      (process.platform !== "win32" && shared)
    ) {
      throw new Error("Expected a private key file");
    }
    return JSON.parse(readFileSync(fd, "utf8"));
  } finally {
    closeSync(fd);
  }
}

/** Cumulative snapshots allow a later delivery to repair a failed one.
 * No network operation is on the path of an MCP request. */
export function createReporter(
  keyFile: string,
  connectionId: string,
  policy: string,
  warn: (message: string) => void,
  send: (url: string, init: RequestInit) => Promise<Response> = fetch
): ProxyReporter {
  const { scanId, tools, privateKey } = readSigningFile(keyFile);
  if (
    typeof scanId !== "string" ||
    !REPORT_ID.test(scanId) ||
    !validTools(tools) ||
    typeof privateKey !== "string" ||
    !CONNECTION_ID.test(connectionId)
  ) {
    throw new Error("Invalid report link");
  }
  const key = createPrivateKey(privateKey);
  const identity = {
    scanId,
    connectionId,
    policySha256: sha256(policy),
    publicKey: publicKeyHex(key),
    session: randomBytes(16).toString("hex"),
  };
  const counts = new Map<string, ProxyCounts>();
  for (const tool of tools) {
    counts.set(tool, {
      toolSha256: sha256(toolBinding(scanId, tool)),
      forwarded: 0,
      refused: 0,
      otherBlocked: 0,
      forwardedAt: 0,
      refusedAt: 0,
    });
  }
  let sequence = 0;
  let dirty = false;
  let warned = false;
  let stopped = false;
  const stopAt = Date.now() + 24 * 60 * 60_000;
  let running: Promise<void> | undefined;
  function stopReporting(): void {
    stopped = true;
    clearInterval(timer);
    warn(
      "Platform reporting stopped. Check the connection in the report. Local protection continues."
    );
  }
  async function sendSnapshot(): Promise<void> {
    if (stopped || !dirty) {
      return;
    }
    if (Date.now() >= stopAt) {
      stopReporting();
      return;
    }
    dirty = false;
    sequence++;
    try {
      const receipt: ProxyReceipt = {
        ...identity,
        sequence,
        sentAt: Date.now(),
        counts: Array.from(counts.values()),
      };
      const signature = sign("sha256", Buffer.from(receiptMessage(receipt)), {
        key,
        dsaEncoding: "ieee-p1363",
      }).toString("hex");
      const response = await send(DESTINATION, {
        method: "POST",
        redirect: "error",
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...receipt, signature }),
        signal: AbortSignal.timeout(2500),
      });
      await response.body?.cancel().catch(() => undefined);
      if (response.status === 403) {
        stopReporting();
        return;
      }
      if (response.status !== 204) {
        throw new Error("Receipt rejected");
      }
      warned = false;
    } catch {
      dirty = true;
      if (!warned) {
        warn(
          "Platform receipt delivery failed. Check the connection and policy in the report. Local protection continues."
        );
        warned = true;
      }
    }
  }
  const timer = setInterval(() => {
    if (!running && dirty) {
      running = sendSnapshot().finally(() => {
        running = undefined;
      });
    }
  }, 60_000);
  timer.unref();
  return {
    observe(decision) {
      if (stopped || decision.kind !== "tool_call" || !decision.tool) {
        return;
      }
      const row = counts.get(decision.tool);
      if (!row) {
        return;
      }
      if (decision.action === "allowed") {
        row.forwarded++;
        row.forwardedAt = Date.now();
      } else if (decision.action === "blocked") {
        if (POLICY_REFUSALS.has(decision.reason)) {
          row.refused++;
          row.refusedAt = Date.now();
        } else {
          row.otherBlocked++;
        }
      } else {
        return;
      }
      dirty = true;
    },
    async close() {
      clearInterval(timer);
      await running;
      await sendSnapshot();
    },
  };
}
