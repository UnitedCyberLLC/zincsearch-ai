import type { ToolProvider } from "@openuidev/lang-core";
import http from "../services/http";

// The tools an OpenUI program may call with Query(). There is exactly one, it only reads, it runs with the signed-in
// user's own session (so it can see only what that user can already search in Discover), and its arguments are
// validated and capped here, not trusted from the program. A program that names any other tool gets an error.

export const LOG_INDEX = "k8s-logs";
export const MAX_ROWS = 50;
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f​-‏‪-‮⁦-⁩]/g;

const clean = (v: unknown, limit: number): string => String(v ?? "").replace(CONTROL, " ").replace(/\s+/g, " ").trim().slice(0, limit);

export interface LogHit {
  _id: string;
  _source: Record<string, any>;
}

/** One hit as a table row: time, where, level, message. Every value is plain text. */
export const rowOf = (h: LogHit): string[] => {
  const s = h._source ?? {};
  const k = s.kubernetes ?? {};
  const where = [k.namespace_name, k.pod_name].filter(Boolean).join("/");
  return [clean(s["@timestamp"], 32).replace("T", " ").replace(/\.\d+Z?$|Z$/, ""), clean(where, 120), clean(s.level ?? s.stream ?? "", 16), clean(s.log ?? s.message ?? "", 400)];
};

export interface SearchArgs {
  query: string;
  minutes: number;
}

export function validateArgs(args: Record<string, unknown>): SearchArgs {
  const query = typeof args.query === "string" ? args.query.trim() : "";
  if (query.length > 300) throw new Error("the query is longer than 300 characters");
  const minutes = Number(args.minutes ?? 60);
  if (!Number.isFinite(minutes) || minutes < 1 || minutes > 1440) throw new Error("minutes must be between 1 and 1440");
  return { query, minutes: Math.floor(minutes) };
}

export const toolProvider: ToolProvider = {
  async callTool(name, args) {
    if (name !== "search_logs") throw new Error(`unknown tool ${clean(name, 40)}`);
    const { query, minutes } = validateArgs(args);
    const end = new Date();
    const start = new Date(end.getTime() - minutes * 60_000);
    const must: unknown[] = [{ range: { "@timestamp": { gte: start.toISOString(), lt: end.toISOString(), format: "2006-01-02T15:04:05Z07:00" } } }];
    must.push(query ? { query_string: { query } } : { match_all: {} });
    const res = await http().post(`/es/${LOG_INDEX}/_search`, { query: { bool: { must } }, sort: ["-@timestamp"], from: 0, size: MAX_ROWS });
    const hits: LogHit[] = res.data?.hits?.hits ?? [];
    return { rows: hits.slice(0, MAX_ROWS).map(rowOf), total: Number(res.data?.hits?.total?.value ?? hits.length) };
  },
};
