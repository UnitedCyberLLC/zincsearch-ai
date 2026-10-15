import { describe, expect, it } from "vitest";
import { escapeLabel } from "../../utils/escape";

describe("escapeLabel", () => {
  it("neutralizes markup that would run if a chart inserted it as HTML", () => {
    const out = escapeLabel('<img src=x onerror="alert(1)"><script>alert(2)</script>');
    expect(out).not.toMatch(/[<>"]/);
    expect(out).toContain("&lt;img");
  });

  it("keeps ordinary names readable and handles non-strings and long input", () => {
    expect(escapeLabel("checkout-api-6d8f7c9b4-x2k9p")).toBe("checkout-api-6d8f7c9b4-x2k9p");
    expect(escapeLabel(42)).toBe("42");
    expect(escapeLabel("a".repeat(500))).toHaveLength(200);
  });
});
