import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { isJsonObject as record } from "../type-guards";

/**
 * The Large ensemble's language-model artifacts the paid pool can serve. A
 * manifest selects one with `large`; without it, it serves Shield 1's Q4 file,
 * so Shield 1 manifests keep their meaning and identity. Each entry fixes the
 * transformers.js dtype (which picks `onnx/model{suffix}.onnx`), every ONNX
 * file the session reads, the operator that proves matrix work ran on CUDA and
 * the reviewed CPU placement policy. `server/large-artifacts.json` mirrors this
 * table for the Python validators; a test keeps them equal.
 */
export const LARGE_ARTIFACTS = {
  "l7a-q4": {
    dtype: "q4",
    model: "onnx/model_q4.onnx",
    files: ["onnx/model_q4.onnx"],
    gpu_operator: "MatMulNBits",
    placement_policy: "cuda-arithmetic-cpu-reviewed-layout-v2",
    equal_node: "node_Equal_4623",
  },
  "l7a-fp32": {
    dtype: "fp32",
    model: "onnx/model.onnx",
    // transformers.js names external data `<model file>_data`; in Node, ONNX
    // Runtime reads it from the model's directory by the graph's location.
    files: ["onnx/model.onnx", "onnx/model.onnx_data"],
    gpu_operator: "MatMul",
    placement_policy: "cuda-arithmetic-cpu-reviewed-layout-fp32-v1",
    equal_node: "node_Equal_4408",
  },
} as const;
export type LargeArtifactName = keyof typeof LARGE_ARTIFACTS;
export type LargeArtifactSpec = (typeof LARGE_ARTIFACTS)[LargeArtifactName];
/** What a manifest without `large` serves: Shield 1's Large language model. */
export const DEFAULT_LARGE_ARTIFACT: LargeArtifactName = "l7a-q4";
export const ARTIFACT_NAMES = ["s15e", "sb1", "l7a-q4", "l7a-fp32"] as const;
export type ArtifactName = (typeof ARTIFACT_NAMES)[number];
export type ServingPool = "free" | "paid";
export interface Artifact {
  path: string;
  files: Record<string, string>;
}
export interface ArtifactManifest {
  version: 1;
  pool?: ServingPool;
  /** The Large language-model artifact paid serving loads. */
  large: LargeArtifactName;
  artifacts: {
    s15e: Artifact;
    sb1?: Artifact;
    "l7a-q4"?: Artifact;
    "l7a-fp32"?: Artifact;
  };
  revision: string;
}
const SHA256 = /^[a-f0-9]{64}$/;

export function isLargeArtifactName(
  value: unknown
): value is LargeArtifactName {
  return (
    typeof value === "string" && Object.keys(LARGE_ARTIFACTS).includes(value)
  );
}

/** The selected Large artifact and its spec; throws if the manifest lacks it. */
export function largeArtifact(manifest: ArtifactManifest): {
  name: LargeArtifactName;
  spec: LargeArtifactSpec;
  artifact: Artifact;
} {
  const artifact = manifest.artifacts[manifest.large];
  if (!artifact) {
    throw new Error(
      "The manifest does not include its selected Large artifact"
    );
  }
  return {
    name: manifest.large,
    spec: LARGE_ARTIFACTS[manifest.large],
    artifact,
  };
}

/**
 * Release identity from artifact names and file hashes, excluding paths. A
 * manifest that selects its Large artifact includes that choice, so the same
 * files serving a different model never share an identity; one without
 * `large` hashes exactly as before.
 */
export function releaseRevision(
  value: Record<string, unknown>,
  large: LargeArtifactName | undefined
): string {
  const hashes = Object.entries(value)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, item]) => {
      if (!(record(item) && record(item.files))) {
        throw new Error("Invalid artifact metadata");
      }
      const files = Object.entries(item.files).sort(([a], [b]) =>
        a.localeCompare(b)
      );
      if (
        files.some(([, hash]) => typeof hash !== "string" || !SHA256.test(hash))
      ) {
        throw new Error("Invalid artifact checksum metadata");
      }
      return [name, files];
    });
  const identity =
    large === undefined
      ? { version: 1, artifacts: hashes }
      : { version: 1, large, artifacts: hashes };
  return createHash("sha256").update(JSON.stringify(identity)).digest("hex");
}

async function checksum(path: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk);
  }
  return hash.digest("hex");
}

async function validateArtifact(
  name: ArtifactName,
  item: unknown
): Promise<Artifact> {
  if (
    !record(item) ||
    typeof item.path !== "string" ||
    !isAbsolute(item.path) ||
    !record(item.files)
  ) {
    throw new Error(`Invalid local artifact: ${name}`);
  }
  const required = [
    "config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    ...(isLargeArtifactName(name)
      ? LARGE_ARTIFACTS[name].files
      : ["onnx/model_quantized.onnx"]),
  ];
  const files: Record<string, string> = {};
  for (const filename of required) {
    const expected = item.files[filename];
    if (typeof expected !== "string" || !SHA256.test(expected)) {
      throw new Error(`Missing checksum for ${name}/${filename}`);
    }
    const file = join(item.path, filename);
    if (!(await stat(file)).isFile() || (await checksum(file)) !== expected) {
      throw new Error(`Artifact checksum mismatch: ${name}/${filename}`);
    }
    files[filename] = expected;
  }
  return { path: item.path, files };
}

/**
 * The Large artifact a deployment pins with `SHIELD_LARGE_ARTIFACT`, if any.
 * A pinned task refuses a manifest that selects another model, so a host whose
 * synced files belong to a different release cannot serve the wrong model.
 */
export function pinnedLargeArtifact(
  value: string | undefined
): LargeArtifactName | undefined {
  if (value === undefined || value === "") {
    return;
  }
  if (!isLargeArtifactName(value)) {
    throw new Error("Invalid SHIELD_LARGE_ARTIFACT");
  }
  return value;
}

/** Validates every required local artifact before loading any model. No remote fallback. */
export async function loadArtifactManifest(
  path: string,
  options: { pool?: ServingPool; large?: LargeArtifactName } = {}
): Promise<ArtifactManifest> {
  if (!isAbsolute(path)) {
    throw new Error("SHIELD_ARTIFACT_MANIFEST must be an absolute path");
  }
  const raw = await readFile(path, "utf8");
  const value: unknown = JSON.parse(raw);
  if (!record(value) || value.version !== 1 || !record(value.artifacts)) {
    throw new Error("Invalid Shield artifact manifest");
  }
  const large = value.large ?? DEFAULT_LARGE_ARTIFACT;
  if (!isLargeArtifactName(large)) {
    throw new Error("Invalid Shield artifact manifest");
  }
  if (options.large !== undefined && options.large !== large) {
    throw new Error(
      `The manifest selects ${large}; this deployment requires ${options.large}`
    );
  }
  const artifacts: Partial<Record<ArtifactName, Artifact>> = {};
  const pool = options.pool ?? "paid";
  // Only the selected Large artifact is read; another listed one (kept for
  // rollback by an earlier image) is neither loaded nor required on disk.
  const required: readonly ArtifactName[] =
    pool === "free" ? ["s15e"] : ["s15e", "sb1", large];
  for (const name of required) {
    artifacts[name] = await validateArtifact(name, value.artifacts[name]);
  }
  const { s15e, sb1 } = artifacts;
  const selected = artifacts[large];
  if (!s15e || (pool === "paid" && !(sb1 && selected))) {
    throw new Error("Incomplete Shield artifact manifest");
  }
  return {
    version: 1,
    pool,
    large,
    artifacts: {
      s15e,
      ...(sb1 ? { sb1 } : {}),
      ...(selected ? { [large]: selected } : {}),
    },
    revision: releaseRevision(
      value.artifacts,
      value.large === undefined ? undefined : large
    ),
  };
}
