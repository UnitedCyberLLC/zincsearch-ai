import { mount, RouterLinkStub } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
import i18n from "../../locales";
import TrivyBySeverity from "../../components/ks/TrivyBySeverity.vue";
import type { ApiTrivySummary } from "../../services/core";

const summary = (over: Partial<ApiTrivySummary> = {}): ApiTrivySummary => ({
  clusters: [
    { cluster: "microk8s", critical: 3, high: 10, medium: 25, low: 4, info: 0, fixable: 9, accepted: 2, total: 42 },
    { cluster: "edge", critical: 0, high: 1, medium: 0, low: 0, info: 0, fixable: 0, accepted: 0, total: 1 },
  ],
  totals: { critical: 3, high: 11, medium: 25, low: 4, info: 0, fixable: 9, accepted: 2, total: 43 },
  last_scan: "2026-11-13T22:00:00+00:00",
  ...over,
});

const mountIt = (s: ApiTrivySummary) => mount(TrivyBySeverity, { props: { summary: s }, global: { plugins: [i18n], stubs: { "router-link": RouterLinkStub } } });

describe("Trivy by severity", () => {
  it("shows critical, high, medium and low totals", () => {
    const w = mountIt(summary());
    expect(w.get('[data-test="total-critical"]').text()).toBe("3");
    expect(w.get('[data-test="total-high"]').text()).toBe("11");
    expect(w.get('[data-test="total-medium"]').text()).toBe("25");
    expect(w.get('[data-test="total-low"]').text()).toBe("4");
    expect(w.get('[data-test="total-fixable"]').text()).toBe("9");
    expect(w.get('[data-test="total-accepted"]').text()).toBe("2");
  });

  it("breaks the counts down by cluster and links each to its findings", () => {
    const w = mountIt(summary());
    const row = w.get('[data-test="cluster-microk8s"]');
    expect(row.findAll("td").map((c) => c.text()).slice(1, 7)).toEqual(["3", "10", "25", "4", "9", "2"]);
    const link = w.findAllComponents(RouterLinkStub).find((l) => l.text() === "edge")!;
    expect(link.props("to")).toEqual({ path: "/findings", query: { cluster: "edge" } });
  });

  it("explains an empty state instead of showing zeros", () => {
    const w = mountIt(summary({ clusters: [], last_scan: null }));
    expect(w.text()).toContain("No Trivy findings yet");
    expect(w.text()).toContain("No Trivy scan received");
    expect(w.find("table").exists()).toBe(false);
  });
});
