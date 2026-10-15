import type { Answer } from "../services/core";

// The server answers with typed fields (validated, citations checked). This turns them into an OpenUI Lang program so
// the same renderer that would show a model-written interface shows the answer. Strings are JSON-encoded, so text from
// a model or a log cannot end a string and add a component of its own.

const q = (s: string) => JSON.stringify(String(s));
const list = (xs: string[]) => `[${xs.map(q).join(", ")}]`;

export interface AnswerMeta {
  distro?: string | null;
  logs?: { key: string; ts: string; ns: string; pod: string; level: string; msg: string }[];
  followups?: string[];
  logCaption?: string;
  sources?: { slug: string; url: string; title: string; license: string | null }[];
  proposals?: number[];
  notes?: string[];
}

export function answerToProgram(a: Answer["answer"] & { steps?: string[]; commands?: string[] }, meta: AnswerMeta = {}): string {
  const names: string[] = [];
  const lines: string[] = [];
  const add = (expr: string) => {
    const n = `n${names.length}`;
    names.push(n);
    lines.push(`${n} = ${expr}`);
  };
  add(`Text(${q(a.text)})`);
  if (a.steps?.length) add(`Steps(${list(a.steps)})`);
  if (a.commands?.length) add(`Commands(${list(a.commands)})`);
  if (a.evidence?.length) add(`Evidence(${list(a.evidence)})`);
  if (meta.sources?.length) add(`Sources(${list(meta.sources.map((s) => s.title))}, ${list(meta.sources.map((s) => s.url))}, ${list(meta.sources.map((s) => s.license ?? ""))})`);
  if (meta.logs?.length) {
    const rows = meta.logs.map((l) => `[${[l.ts.replace("T", " ").replace(/\.\d+Z?$|Z$/, ""), `${l.ns}/${l.pod}`, l.level, l.msg].map(q).join(", ")}]`);
    add(`LogTable([${rows.join(", ")}], ${q(meta.logCaption ?? "Log lines")})`);
  }
  for (const id of meta.proposals ?? []) add(`Proposal(${Number(id) | 0})`);
  for (const n of meta.notes ?? []) add(`Callout("warning", "", ${q(n)})`);
  if (meta.followups?.length) add(`Followups(${list(meta.followups)})`);
  return `root = Stack([${names.join(", ")}])\n${lines.join("\n")}\n`;
}

/** The program behind "/logs QUERY": an OpenUI Query that calls the read-only search_logs tool. */
export function logSearchProgram(query: string, minutes: number, labels: { title: string; caption: string; link: string }): string {
  const mins = Math.min(1440, Math.max(1, Math.floor(minutes) || 60));
  return [
    `root = Stack([Heading(${q(labels.title)}), LogTable(found.rows, ${q(labels.caption)}), SearchLink(${q(query)}, ${q(labels.link)})])`,
    `found = Query("search_logs", {query: ${q(query)}, minutes: ${mins}}, {rows: []})`,
    "",
  ].join("\n");
}

/** "/logs level:error" or "/logs 15m level:error": the search text and how far back to look. */
export function parseLogsCommand(text: string): { query: string; minutes: number } | null {
  const m = /^\/logs(?:\s+(\d+)([mh]))?(?:\s+([\s\S]*))?$/.exec(text.trim());
  if (!m) return null;
  const n = m[1] ? Number(m[1]) * (m[2] === "h" ? 60 : 1) : 60;
  return { query: (m[3] ?? "").trim().slice(0, 300), minutes: Math.min(1440, Math.max(1, n)) };
}
