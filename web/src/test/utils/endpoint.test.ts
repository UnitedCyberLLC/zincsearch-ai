import { describe, expect, it } from "vitest";
import { pathPrefix, safeRedirect, uiBase } from "../../utils/endpoint";

describe("safeRedirect", () => {
  it("keeps same-site paths, including query and hash", () => {
    expect(safeRedirect("/alerts")).toBe("/alerts");
    expect(safeRedirect("/search?q=error&x=1")).toBe("/search?q=error&x=1");
  });

  it("rejects anything that could leave the site", () => {
    for (const bad of [
      "https://evil.example",
      "//evil.example",
      "/\\evil.example",
      "javascript:alert(1)",
      "alerts",
      "",
      undefined,
      null,
      ["/alerts"],
    ]) {
      expect(safeRedirect(bad)).toBe("/overview");
    }
  });

  it("never redirects back to the login page", () => {
    expect(safeRedirect("/login")).toBe("/overview");
    expect(safeRedirect("/login?redirect=/alerts")).toBe("/overview");
  });
});

describe("console paths", () => {
  it("derives the router base from the /ui/ marker", () => {
    expect(uiBase("/ui/")).toBe("/ui/");
    expect(uiBase("/ui/alerts")).toBe("/ui/");
    expect(uiBase("/prefix/ui/alerts")).toBe("/prefix/ui/");
    expect(uiBase("/")).toBe("/");
  });

  it("derives the API prefix from the /ui/ marker", () => {
    expect(pathPrefix("/ui/")).toBe("");
    expect(pathPrefix("/ui/alerts")).toBe("");
    expect(pathPrefix("/prefix/ui/alerts")).toBe("/prefix");
    expect(pathPrefix("/")).toBe("");
  });
});
