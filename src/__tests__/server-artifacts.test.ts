import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  ARTIFACT_NAMES,
  DEFAULT_LARGE_ARTIFACT,
  isLargeArtifactName,
  LARGE_ARTIFACTS,
  loadArtifactManifest,
  pinnedLargeArtifact,
  releaseRevision,
} from "../server/artifacts";

const roots: string[] = [];
const SHA256 = /^[a-f0-9]{64}$/;
/** The revision Shield 1's production service reports (October 1 release evidence). */
const SHIELD_1_REVISION =
  "8555e924488baee14644227268661ea5deac74bf6af6a88afb3fef3b17b44b81";
afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true }))
  );
});

function modelFiles(name: string): readonly string[] {
  return isLargeArtifactName(name)
    ? LARGE_ARTIFACTS[name].files
    : ["onnx/model_quantized.onnx"];
}

async function fixture(
  large?: string
): Promise<{ manifest: string; root: string }> {
  const root = await mkdtemp(join(tmpdir(), "shield-artifacts-"));
  roots.push(root);
  const artifacts: Record<
    string,
    { path: string; files: Record<string, string> }
  > = {};
  for (const name of ARTIFACT_NAMES) {
    const path = join(root, name);
    await mkdir(join(path, "onnx"), { recursive: true });
    const files: Record<string, string> = {};
    for (const file of [
      "config.json",
      "tokenizer.json",
      "tokenizer_config.json",
      ...modelFiles(name),
    ]) {
      const content = `fixture-${name}-${file}`;
      await writeFile(join(path, file), content);
      files[file] = createHash("sha256").update(content).digest("hex");
    }
    artifacts[name] = { path, files };
  }
  const manifest = join(root, "manifest.json");
  await writeFile(
    manifest,
    JSON.stringify({ version: 1, ...(large ? { large } : {}), artifacts })
  );
  return { manifest, root };
}

describe("local artifact manifest", () => {
  it("checks every model/tokenizer file before accepting the release", async () => {
    const files = await fixture();
    const manifest = await loadArtifactManifest(files.manifest);
    expect(manifest.revision).toMatch(SHA256);
    expect(manifest.large).toBe("l7a-q4");
    expect(Object.keys(manifest.artifacts)).toEqual(["s15e", "sb1", "l7a-q4"]);
    await writeFile(
      join(files.root, "sb1", "onnx/model_quantized.onnx"),
      "changed-weights"
    );
    await expect(loadArtifactManifest(files.manifest)).rejects.toThrow(
      "Artifact checksum mismatch"
    );
  });
  it("fails when an artifact is missing and rejects remote manifest paths", async () => {
    const files = await fixture();
    await rm(join(files.root, "l7a-q4", "tokenizer.json"));
    await expect(loadArtifactManifest(files.manifest)).rejects.toThrow();
    await expect(
      loadArtifactManifest("https://example.invalid/manifest.json")
    ).rejects.toThrow("absolute path");
  });
  it("free replicas neither read nor require paid artifact files", async () => {
    const files = await fixture();
    const paid = await loadArtifactManifest(files.manifest);
    await rm(join(files.root, "sb1"), { recursive: true });
    await rm(join(files.root, "l7a-q4"), { recursive: true });
    const free = await loadArtifactManifest(files.manifest, { pool: "free" });
    expect(Object.keys(free.artifacts)).toEqual(["s15e"]);
    expect(free.revision).toBe(paid.revision);
    await expect(loadArtifactManifest(files.manifest)).rejects.toThrow();
  });
  it("release identity ignores deployment paths and metadata order", async () => {
    const first = await fixture();
    const second = await fixture();
    const raw = JSON.parse(await readFile(second.manifest, "utf8"));
    raw.artifacts = Object.fromEntries(Object.entries(raw.artifacts).reverse());
    await writeFile(second.manifest, JSON.stringify(raw, null, 2));
    expect((await loadArtifactManifest(first.manifest)).revision).toBe(
      (await loadArtifactManifest(second.manifest)).revision
    );
  });
});

describe("selected Large artifact", () => {
  it("serves the fp32 export with its external data and skips the unselected Q4", async () => {
    const files = await fixture("l7a-fp32");
    await rm(join(files.root, "l7a-q4"), { recursive: true });
    const manifest = await loadArtifactManifest(files.manifest);
    expect(manifest.large).toBe("l7a-fp32");
    expect(Object.keys(manifest.artifacts)).toEqual([
      "s15e",
      "sb1",
      "l7a-fp32",
    ]);
    expect(Object.keys(manifest.artifacts["l7a-fp32"]?.files ?? {})).toEqual(
      expect.arrayContaining(["onnx/model.onnx", "onnx/model.onnx_data"])
    );
    await writeFile(
      join(files.root, "l7a-fp32", "onnx/model.onnx_data"),
      "changed-weights"
    );
    await expect(loadArtifactManifest(files.manifest)).rejects.toThrow(
      "Artifact checksum mismatch: l7a-fp32/onnx/model.onnx_data"
    );
  });
  it("requires the external data file to be pinned", async () => {
    const files = await fixture("l7a-fp32");
    const raw = JSON.parse(await readFile(files.manifest, "utf8"));
    raw.artifacts["l7a-fp32"].files["onnx/model.onnx_data"] = undefined;
    await writeFile(files.manifest, JSON.stringify(raw));
    await expect(loadArtifactManifest(files.manifest)).rejects.toThrow(
      "Missing checksum for l7a-fp32/onnx/model.onnx_data"
    );
  });
  it("a pinned paid deployment refuses another release's manifest", async () => {
    const shield1 = await fixture();
    await expect(
      loadArtifactManifest(shield1.manifest, { large: "l7a-fp32" })
    ).rejects.toThrow("this deployment requires l7a-fp32");
    const release = await fixture("l7a-fp32");
    await expect(
      loadArtifactManifest(release.manifest, { large: "l7a-fp32" })
    ).resolves.toMatchObject({ large: "l7a-fp32" });
    await expect(
      loadArtifactManifest(release.manifest, { large: "l7a-q4" })
    ).rejects.toThrow("this deployment requires l7a-q4");
    expect(pinnedLargeArtifact(undefined)).toBeUndefined();
    expect(pinnedLargeArtifact("")).toBeUndefined();
    expect(pinnedLargeArtifact("l7a-fp32")).toBe("l7a-fp32");
    expect(() => pinnedLargeArtifact("l7a-q8")).toThrow();
  });
  it("rejects an unknown selection instead of falling back", async () => {
    const files = await fixture("l7a-q8");
    await expect(loadArtifactManifest(files.manifest)).rejects.toThrow(
      "Invalid Shield artifact manifest"
    );
  });
  it("gives each selection of the same files its own identity", async () => {
    const q4 = await loadArtifactManifest((await fixture("l7a-q4")).manifest);
    const fp32 = await loadArtifactManifest(
      (await fixture("l7a-fp32")).manifest
    );
    const implicit = await loadArtifactManifest((await fixture()).manifest);
    expect(new Set([q4.revision, fp32.revision, implicit.revision]).size).toBe(
      3
    );
  });
  const referenceManifestUrl = new URL(
    "../../server/reference-artifacts.json",
    import.meta.url
  );
  const largeArtifactsUrl = new URL(
    "../../server/large-artifacts.json",
    import.meta.url
  );

  it.skipIf(!existsSync(referenceManifestUrl))(
    "keeps Shield 1's production identity for its unchanged manifest",
    async () => {
      const reference = JSON.parse(
        await readFile(referenceManifestUrl, "utf8")
      );
      const { "l7a-fp32": _, ...shield1 } = reference.artifacts;
      expect(Object.keys(shield1).sort()).toEqual(["l7a-q4", "s15e", "sb1"]);
      expect(releaseRevision(shield1, undefined)).toBe(SHIELD_1_REVISION);
      expect(releaseRevision(reference.artifacts, reference.large)).not.toBe(
        SHIELD_1_REVISION
      );
    }
  );
  it.skipIf(!existsSync(largeArtifactsUrl))(
    "matches the table the Python validators read",
    async () => {
      const table = JSON.parse(await readFile(largeArtifactsUrl, "utf8"));
      expect(table).toEqual({
        default: DEFAULT_LARGE_ARTIFACT,
        artifacts: LARGE_ARTIFACTS,
      });
    }
  );
});
