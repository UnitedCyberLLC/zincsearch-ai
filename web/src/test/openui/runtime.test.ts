import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar();

import { createMemoryHistory, createRouter } from "vue-router";

const router = createRouter({ history: createMemoryHistory(), routes: [{ path: "/:rest(.*)*", component: { template: "<div />" } }] });
const push = vi.spyOn(router, "push").mockResolvedValue(undefined);
const post = vi.fn();
vi.mock("../../services/http", () => ({ default: () => ({ post }) }));

import Render, { safeAppPath } from "../../openui/Render.vue";
import { logSearchProgram, parseLogsCommand } from "../../openui/program";
import { MAX_ROWS, rowOf, toolProvider, validateArgs } from "../../openui/tools";

const labels = { title: "Logs matching x", caption: "Log lines", link: "Open in Discover" };
const mountIt = (program: string, tools?: unknown) => mount(Render, { props: { program, fallback: "FALLBACK", ...(tools ? { tools } : {}) } as never, global: { plugins: [i18n, store, router] } });

beforeEach(() => {
  push.mockClear();
  post.mockReset();
});

describe("OpenUI runtime: Query", () => {
  it("runs a Query through the tool provider and shows the rows once they arrive", async () => {
    const calls: unknown[] = [];
    const tools = { callTool: async (name: string, args: unknown) => (calls.push([name, args]), { rows: [["2026-10-15 12:00:00", "shop/web", "error", "boom"]] }) };
    const w = mountIt(logSearchProgram("level:error", 15, labels), tools);
    expect(w.text()).toContain("No log lines matched."); // the default shows while the query is in flight
    await flushPromises();
    await flushPromises();
    expect(w.text()).toContain("boom");
    expect(w.text()).toContain("shop/web");
    expect(calls).toEqual([["search_logs", { query: "level:error", minutes: 15 }]]);
  });

  it("an unknown tool errors and leaves the default instead of calling anything", async () => {
    const program = 'root = Stack([LogTable(q.rows)])\nq = Query("delete_everything", {}, {rows: []})\n';
    const seen: string[] = [];
    const tools = { callTool: async (n: string) => (seen.push(n), (() => { throw new Error("unknown tool"); })()) };
    const w = mountIt(program, tools);
    await flushPromises();
    expect(w.text()).toContain("No log lines matched.");
    expect(seen).toEqual(["delete_everything"]); // the provider is asked, and refuses; the real one allows only search_logs
  });

  it("the real provider refuses every tool but search_logs", async () => {
    await expect(toolProvider.callTool("delete_everything", {})).rejects.toThrow(/unknown tool/);
    expect(post).not.toHaveBeenCalled();
  });
});

describe("OpenUI runtime: actions", () => {
  it("a button with @ToAssistant sends its text as the user's next message, only when clicked", async () => {
    const w = mountIt('root = Stack([Button("Ask more", @ToAssistant("why is it restarting?"))])\n');
    expect(w.emitted("assistant")).toBeUndefined();
    await w.get("button").trigger("click");
    expect(w.emitted("assistant")).toEqual([["why is it restarting?"]]);
  });

  it("@OpenUrl opens this app's own pages and nothing else", async () => {
    for (const [url, ok] of [["/search?q=level:error", true], ["https://evil.example/x", false], ["//evil.example/x", false], ["javascript:alert(1)", false], ["/a\\\\b", false]] as const) {
      push.mockClear();
      const w = mountIt(`root = Stack([Button("Go", @OpenUrl(${JSON.stringify(url)}))])\n`);
      await w.get("button").trigger("click");
      expect(push.mock.calls.length, url).toBe(ok ? 1 : 0);
    }
    expect(safeAppPath("/ask")).toBe("/ask");
    expect(safeAppPath("/ask#x")).toBe("/ask#x");
    expect(safeAppPath("ask")).toBeNull();
  });

  it("follow-up suggestions send the clicked question", async () => {
    const w = mountIt('root = Stack([Followups(["What next?", "Show logs"])])\n');
    await w.findAll("button")[1].trigger("click");
    expect(w.emitted("assistant")).toEqual([["Show logs"]]);
  });
});

describe("log search tool and command", () => {
  it("caps and validates arguments", () => {
    expect(validateArgs({ query: " level:error ", minutes: 15 })).toEqual({ query: "level:error", minutes: 15 });
    expect(validateArgs({})).toEqual({ query: "", minutes: 60 });
    for (const bad of [{ query: "x".repeat(301) }, { minutes: 0 }, { minutes: 1441 }, { minutes: "abc" }]) expect(() => validateArgs(bad)).toThrow();
  });

  it("asks the log index for at most 50 rows in the time window, as the signed-in user", async () => {
    post.mockResolvedValue({ data: { hits: { total: { value: 2 }, hits: [{ _id: "a", _source: { "@timestamp": "2026-10-15T12:00:00.123Z", kubernetes: { namespace_name: "shop", pod_name: "web-1" }, level: "error", log: "boom‮\x00evil" } }] } } });
    const r = (await toolProvider.callTool("search_logs", { query: "error", minutes: 30 })) as { rows: string[][]; total: number };
    const [url, body] = post.mock.calls[0];
    expect(url).toBe("/es/k8s-logs/_search");
    expect(body.size).toBe(MAX_ROWS);
    expect(JSON.stringify(body.query)).toContain('"query_string":{"query":"error"}');
    expect(r.rows[0]).toEqual(["2026-10-15 12:00:00", "shop/web-1", "error", "boom evil"]);
    expect(r.total).toBe(2);
    expect(rowOf({ _id: "x", _source: { log: "y".repeat(900) } })[3]).toHaveLength(400);
  });

  it("parses /logs commands", () => {
    expect(parseLogsCommand("/logs level:error")).toEqual({ query: "level:error", minutes: 60 });
    expect(parseLogsCommand("/logs 15m +error -healthz")).toEqual({ query: "+error -healthz", minutes: 15 });
    expect(parseLogsCommand("/logs 2h")).toEqual({ query: "", minutes: 120 });
    expect(parseLogsCommand("/logs 99h x")?.minutes).toBe(1440);
    expect(parseLogsCommand("why is it slow")).toBeNull();
    expect(parseLogsCommand("/logsfoo")).toBeNull();
  });

  it("a hostile query cannot add a component or a statement to the program", async () => {
    const hostile = 'x"}, {rows: []})\nevil = Query("delete_everything", {}, {rows: []})\nroot = Stack([Text("pwned")]) //';
    const program = logSearchProgram(hostile, 60, labels);
    const calls: string[] = [];
    const w = mountIt(program, { callTool: async (n: string) => (calls.push(n), { rows: [] }) });
    await flushPromises();
    expect(calls).toEqual(["search_logs"]);
    expect(w.text()).not.toContain("pwned");
  });
});
