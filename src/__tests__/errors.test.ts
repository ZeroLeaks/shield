import { describe, expect, it } from "vitest";
import { OutputBlockedError, ShieldError } from "../errors";
import type { OutputFinding } from "../output";

describe("OutputBlockedError", () => {
  it("keeps the type, kind, and severity of each finding and nothing else", () => {
    const secret: OutputFinding = {
      type: "secret",
      kind: "github_pat",
      severity: "critical",
      start: 4,
      end: 44,
      confidence: 0.95,
      preview: "ghp_…abcd",
    };
    const err = new OutputBlockedError([
      secret,
      { type: "exfiltration", kind: "markdown_image", severity: "high" },
    ]);

    expect(err.name).toBe("OutputBlockedError");
    expect(err.code).toBe("OUTPUT_BLOCKED");
    expect(err.findings).toEqual([
      { type: "secret", kind: "github_pat", severity: "critical" },
      { type: "exfiltration", kind: "markdown_image", severity: "high" },
    ]);
    expect(err.message).toContain("secret:github_pat (critical)");
    expect(err.message).toContain("exfiltration:markdown_image (high)");
    expect(err.message).not.toContain("ghp_");
    expect(err instanceof ShieldError).toBe(true);
  });

  it("lists at most five kinds in its message", () => {
    const err = new OutputBlockedError(
      Array.from({ length: 7 }, (_, i) => ({
        type: "secret" as const,
        kind: `kind_${i}`,
        severity: "high" as const,
      }))
    );

    expect(err.message).toContain("kind_4");
    expect(err.message).not.toContain("kind_5");
    expect(err.message).toContain("and 2 more");
  });
});
