import { describe, expect, it } from "vitest";

import { differences, meets, nextBaseline } from "../../conformance/compare.mjs";

const STATE = "Illegal test state change: FINISHED -> RUNNING";
const PINNED = { result: "FAILED", reason: STATE };

describe("the conformance comparison", () => {
  it("meets a plain outcome by its result alone", () => {
    expect(meets("PASSED", "PASSED")).toBe(true);
    expect(meets("FAILED", "FAILED", ["anything"])).toBe(true);
    expect(meets("PASSED", "FAILED")).toBe(false);
  });

  it("meets a pinned failure only when every failure carries its reason", () => {
    expect(meets(PINNED, "FAILED", [STATE])).toBe(true);
    expect(meets(PINNED, "FAILED", [`Error: ${STATE}`])).toBe(true);
    expect(meets(PINNED, "FAILED", [STATE, "The ID token's signature is invalid"])).toBe(false);
    expect(meets(PINNED, "FAILED", ["The ID token's signature is invalid"])).toBe(false);
    expect(meets(PINNED, "FAILED", [])).toBe(false);
    expect(meets(PINNED, "PASSED", [])).toBe(false);
  });

  it("reports a pinned failure that fails for another reason, and one that now passes", () => {
    const rows = differences(
      { a: PINNED, b: PINNED, c: "PASSED" },
      { a: "FAILED", b: "PASSED", c: "PASSED" },
      { a: ["Read timed out"] },
    );

    expect(rows.map((row) => [row.name, row.why])).toEqual([
      ["a", "fails for another reason than the one accepted"],
      ["b", "now better: the baseline is stale"],
    ]);
    expect(rows[0]?.expected).toBe(`FAILED (${STATE})`);
    expect(rows[0]?.actual).toBe("FAILED (Read timed out)");
  });

  it("reports new, gone and worse modules as before", () => {
    const rows = differences({ gone: "PASSED", worse: "PASSED" }, { worse: "FAILED", fresh: "PASSED" });

    expect(rows.map((row) => [row.name, row.why])).toEqual([
      ["fresh", "new module"],
      ["gone", "module gone"],
      ["worse", "regression"],
    ]);
  });

  it("keeps a pinned reason when the baseline is recorded again, and only while it holds", () => {
    expect(nextBaseline({ a: PINNED, b: "FAILED" }, { a: "FAILED", b: "PASSED" }, { a: [STATE] })).toEqual({
      a: PINNED,
      b: "PASSED",
    });
    expect(nextBaseline({ a: PINNED }, { a: "FAILED" }, { a: ["Read timed out"] })).toEqual({ a: "FAILED" });
  });
});
