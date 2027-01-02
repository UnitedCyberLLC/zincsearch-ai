import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
import i18n from "../../locales";
import { installQuasar } from "../helpers/install-quasar-plugin";
import RiskTrend from "../../components/ks/RiskTrend.vue";

installQuasar();

const trend = {
  cluster: "microk8s", days: 30,
  points: [
    { date: "2026-11-01", soon: 0, d60: 600, upgrade: 590, unassessed: 0, overdue: 0 },
    { date: "2026-11-02", soon: 2, d60: 669, upgrade: 607, unassessed: 0, overdue: 1 },
  ],
  current: { soon: 2, d60: 669, upgrade: 607, unassessed: 0, overdue: 1 },
  change: { soon: 2, d60: 69, upgrade: 17, unassessed: 0, overdue: 1 },
};
const mountIt = (props: Record<string, unknown>) => mount(RiskTrend, { props, global: { plugins: [i18n], stubs: { apexchart: true } } });

describe("Remediation timelines over time", () => {
  it("leads with past due and due within 14 days, and marks an increase as worse", () => {
    const w = mountIt({ trend, days: 30 });
    const ids = w.findAll("[data-test^='kpi-']").map((e) => e.attributes("data-test"));
    expect(ids.slice(0, 2)).toEqual(["kpi-overdue", "kpi-soon"]);
    expect(w.get('[data-test="kpi-overdue"]').text()).toContain("Past due");
    expect(w.get('[data-test="kpi-overdue"] .ks-rtrend__delta').classes()).toContain("is-worse");
    expect(w.get('[data-test="kpi-soon"]').text()).toContain("Due within 14 days");
    expect(w.text()).not.toContain("critical");
    expect(w.text()).toContain("CISA BOD 26-04");
  });

  it("shows Not yet assessed only when something is in it", () => {
    expect(mountIt({ trend, days: 30 }).find('[data-test="kpi-unassessed"]').exists()).toBe(false);
    const gap = { ...trend, current: { ...trend.current, unassessed: 4 } };
    expect(mountIt({ trend: gap, days: 30 }).get('[data-test="kpi-unassessed"]').text()).toContain("4");
  });

  it("asks for another range and says so when there is no history", async () => {
    const w = mountIt({ trend, days: 30 });
    await w.get('[data-test="range-90"]').trigger("click");
    expect(w.emitted("range")?.[0]).toEqual([90]);
    expect(mountIt({ trend: null, days: 30 }).text()).toContain("No scan history yet");
  });
});
