import { describe, expect, it } from "vitest";
import { SLOW_MS, classify } from "../../utils/health";

describe("classify", () => {
  it("is healthy when probes succeed quickly", () => {
    expect(classify(0, 40)).toBe("ok");
    expect(classify(0, SLOW_MS)).toBe("ok");
  });

  it("warns on a slow answer or a single failed probe", () => {
    expect(classify(0, SLOW_MS + 1)).toBe("warn");
    expect(classify(1, 10)).toBe("warn");
  });

  it("lets what the server reports raise the state but never lower it", () => {
    expect(classify(0, 40, "degraded")).toBe("warn");
    expect(classify(0, 40, "critical")).toBe("crit");
    expect(classify(1, 10, "ok")).toBe("warn");
    expect(classify(2, 10, "degraded")).toBe("crit");
    expect(classify(0, SLOW_MS + 1, "degraded")).toBe("warn");
    expect(classify(0, 10, "nonsense" as never)).toBe("ok");
  });

  it("is critical once probes keep failing", () => {
    expect(classify(2, 10)).toBe("crit");
    expect(classify(7, 5000)).toBe("crit");
  });
});
