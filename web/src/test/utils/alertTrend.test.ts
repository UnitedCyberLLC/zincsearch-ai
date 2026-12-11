import { describe, expect, it } from "vitest";
import { Alert } from "../../types/ks";
import { alertTrends } from "../../utils/alertTrend";

const NOW = Date.parse("2026-12-11T12:00:00Z");
const alert = (severity: string, hoursAgo: number, status = "new") =>
  ({
    severity,
    status,
    firstSeen: new Date(NOW - hoursAgo * 3_600_000).toISOString(),
  } as Alert);

describe("alertTrends", () => {
  it("buckets new alerts by day, newest last, per severity", () => {
    const [critical, high] = alertTrends(
      [
        alert("critical", 1),
        alert("critical", 25),
        alert("critical", 23),
        alert("high", 49),
      ],
      NOW,
      3
    );
    expect(critical.values).toEqual([0, 1, 2]);
    expect(critical.fresh).toBe(2);
    expect(high.values).toEqual([1, 0, 0]);
  });

  it("counts open alerts of any age and leaves closed ones out", () => {
    const [critical] = alertTrends(
      [alert("critical", 24 * 40), alert("critical", 1, "closed")],
      NOW,
      3
    );
    expect(critical.open).toBe(1);
    expect(critical.values).toEqual([0, 0, 1]);
  });

  it("puts a timestamp slightly in the future in the newest bucket", () => {
    expect(alertTrends([alert("critical", -0.1)], NOW, 2)[0].values).toEqual([
      0, 1,
    ]);
  });

  it("returns every severity even with no alerts", () => {
    expect(alertTrends([], NOW).map((s) => s.severity)).toEqual([
      "critical",
      "high",
      "medium",
      "low",
      "info",
    ]);
  });
});
