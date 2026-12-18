import { describe, expect, it } from "vitest";
import { rangeMs, relativeFor } from "../../utils/timeRange";

describe("rangeMs", () => {
  it("turns each range key into milliseconds", () => {
    expect(rangeMs("1h")).toBe(3_600_000);
    expect(rangeMs("24h")).toBe(24 * 3_600_000);
    expect(rangeMs("7d")).toBe(7 * 86_400_000);
  });

  it("falls back to the same default range that relativeFor labels", () => {
    expect(rangeMs("nonsense")).toBe(rangeMs(relativeFor("nonsense").value));
  });
});
