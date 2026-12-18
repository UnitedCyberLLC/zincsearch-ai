import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar();

vi.mock("../../services/core", () => ({
  core: { agentObservability: vi.fn() },
  classify: () => "other",
}));

import { core } from "../../services/core";
import AgentObservability, {
  ago,
  ms,
  pct,
} from "../../views/AgentObservability.vue";

const m = core as unknown as { agentObservability: ReturnType<typeof vi.fn> };
const now = new Date().toISOString();
const report = (over = {}) => ({
  hours: 24,
  summary: {
    model_calls: 10,
    model_ok: 8,
    mcp_calls: 5,
    mcp_ok: 4,
    mcp_tools_used: 2,
    agents_online: 1,
  },
  models: [
    {
      kind: "summarize",
      model: "k8s-log-summarizer",
      calls: 10,
      ok: 8,
      invalid: 2,
      errors: 0,
      p50_ms: 1500,
      p95_ms: 4000,
      redactions: 0,
      last_at: now,
    },
  ],
  tools: [
    {
      server: "kubesearch-mcp",
      tool: "list_alerts",
      calls: 5,
      ok: 4,
      rejected: 1,
      errors: 0,
      p50_ms: 12,
      callers: 1,
      last_at: now,
    },
  ],
  writes: [
    {
      actor: "agent:detection-triage",
      action: "alert.status",
      n: 6,
      last_at: now,
    },
  ],
  agents: [],
  recent: [
    {
      at: now,
      source: "mcp",
      what: "kubesearch-mcp / list_alerts",
      actor: "token:claude",
      outcome: "ok",
      latency_ms: 12,
    },
  ],
  ...over,
});
const mountIt = async () => {
  const w = mount(AgentObservability, { global: { plugins: [i18n] } });
  await flushPromises();
  return w;
};

describe("Agent & MCP Observability", () => {
  beforeEach(() => m.agentObservability.mockReset());

  it("summarises model calls, MCP tools, agent writes and recent activity", async () => {
    m.agentObservability.mockResolvedValue(report());
    const w = await mountIt();
    expect(m.agentObservability).toHaveBeenCalledWith(24);
    expect(w.get("[data-cy=kpi-model-calls]").text()).toBe("10");
    expect(w.get("[data-cy=kpi-model-ok]").text()).toBe("80%");
    expect(w.get("[data-cy=kpi-mcp-calls]").text()).toBe("5");
    expect(w.get("[data-cy=models]").text()).toContain("k8s-log-summarizer");
    expect(w.get("[data-cy=tools]").text()).toContain("list_alerts");
    expect(w.get("[data-cy=writes]").text()).toContain(
      "agent:detection-triage"
    );
    expect(w.get("[data-cy=recent]").text()).toContain("token:claude");
  });

  it("says so when nothing ran in the window", async () => {
    m.agentObservability.mockResolvedValue(
      report({
        summary: {
          model_calls: 0,
          model_ok: 0,
          mcp_calls: 0,
          mcp_ok: 0,
          mcp_tools_used: 0,
          agents_online: 0,
        },
        models: [],
        tools: [],
        writes: [],
        recent: [],
      })
    );
    const w = await mountIt();
    expect(w.get("[data-cy=kpi-model-ok]").text()).toBe("—");
    expect(w.get("[data-cy=tools]").text()).toContain("Nothing recorded");
  });

  it("explains a failed load instead of showing empty tables", async () => {
    m.agentObservability.mockRejectedValueOnce(new Error("down"));
    const w = await mountIt();
    expect(w.find("[data-cy=kpis]").exists()).toBe(false);
    expect(w.find("[role=alert]").exists()).toBe(true);
  });

  it("formats times, durations and ratios", () => {
    expect(ms(12)).toBe("12 ms");
    expect(ms(1500)).toBe("1.5 s");
    expect(ms(null)).toBe("—");
    expect(pct(1, 4)).toBe("25%");
    expect(pct(0, 0)).toBe("—");
    expect(ago(null)).toBe("—");
    expect(ago(new Date(Date.now() - 600_000).toISOString())).toBe("10m");
  });
});

describe("k8sgpt panel and model columns", () => {
  it("shows k8sgpt severity counts, skipped runs and stale-agent note", async () => {
    m.agentObservability.mockResolvedValue(
      report({
        summary: { model_calls: 1, model_ok: 1, mcp_calls: 0, mcp_ok: 0, mcp_tools_used: 0, agents_online: 1, agents_stale: 3, k8sgpt_open: 37, k8sgpt_skips: 1 },
        k8sgpt: {
          open_by_severity: { critical: 0, high: 1, medium: 17, low: 19 },
          last_seen: now,
          skipped_runs: [{ at: now, reason: "k8sgpt did not run (TimeoutExpired)" }],
        },
      })
    );
    const w = mount(AgentObservability, { global: { plugins: [i18n] } });
    await flushPromises();
    expect(w.find("[data-cy=k8sgpt-severity]").text()).toContain("medium: 17");
    expect(w.find("[data-cy=k8sgpt-skips]").text()).toContain("TimeoutExpired");
    expect(w.find("[data-cy=stale-agents]").text()).toContain("3");
  });

  it("says k8sgpt has not reported when the API omits it", async () => {
    m.agentObservability.mockResolvedValue(report());
    const w = mount(AgentObservability, { global: { plugins: [i18n] } });
    await flushPromises();
    expect(w.find("[data-cy=k8sgpt]").text()).toContain("has not reported");
  });
});
