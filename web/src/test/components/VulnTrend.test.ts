import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
import i18n from "../../locales";
import { installQuasar } from "../helpers/install-quasar-plugin";
import VulnTrend from "../../components/ks/VulnTrend.vue";

installQuasar();

const trend = {
  cluster: "microk8s", days: 30,
  points: [{ date: "2026-11-01", critical: 1, high: 4, medium: 6, low: 8, info: 0, total: 19 }, { date: "2026-11-02", critical: 3, high: 2, medium: 6, low: 8, info: 0, total: 19 }],
  current: { critical: 3, high: 2, medium: 6, low: 8, total: 19 }, change: { critical: 2, high: -2, medium: 0, low: 0, total: 0 },
};
const mountIt = (props: Record<string, unknown>) => mount(VulnTrend, { props, global: { plugins: [i18n], stubs: { apexchart: true } } });

describe("Vulnerability trend", () => {
  it("shows the current count and the change for each severity, with an increase marked as worse", () => {
    const w = mountIt({ trend, days: 30 });
    expect(w.get('[data-test="kpi-critical"]').text()).toContain("3");
    expect(w.get('[data-test="kpi-critical"] .ks-vtrend__delta').classes()).toContain("is-worse");
    expect(w.get('[data-test="kpi-high"] .ks-vtrend__delta').classes()).toContain("is-better");
    expect(w.get('[data-test="kpi-medium"] .ks-vtrend__delta').classes()).toContain("is-flat");
    expect(w.text()).toContain("microk8s");
  });

  it("asks for another range and says so when there is no history", async () => {
    const w = mountIt({ trend, days: 30 });
    await w.get('[data-test="range-90"]').trigger("click");
    expect(w.emitted("range")?.[0]).toEqual([90]);
    expect(mountIt({ trend: null, days: 30 }).text()).toContain("No scan history yet");
  });
});
