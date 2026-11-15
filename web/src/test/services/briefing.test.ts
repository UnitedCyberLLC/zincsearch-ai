import { describe, expect, it } from "vitest";
import { collapseQuiet } from "../../services/briefing";

const s = (text: string, alert_id: number | null = null) => ({ text, alert_id });

describe("CKS Summary", () => {
  it("shows a quiet window once instead of four paraphrases", () => {
    const out = collapseQuiet([s("No notable incidents found"), s("No critical issues found"), s("No critical or high-severity incidents were found"), s("No notable issues found")]);
    expect(out).toHaveLength(1);
    expect(out[0].text).toBe("No notable incidents found");
  });

  it("drops the quiet lines when there is something real to report", () => {
    const out = collapseQuiet([s("No critical issues found"), s("Pod shop/checkout was OOMKilled 4 times", 12), s("Calico node restarted")]);
    expect(out.map((x) => x.text)).toEqual(["Pod shop/checkout was OOMKilled 4 times", "Calico node restarted"]);
  });

  it("keeps a line that merely starts with another word, and an empty list stays empty", () => {
    expect(collapseQuiet([s("Normal startup noise only")])).toHaveLength(1);
    expect(collapseQuiet([])).toEqual([]);
  });
});
