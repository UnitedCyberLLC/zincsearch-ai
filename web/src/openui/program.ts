import type { Answer } from "../services/core";

// The server answers with typed fields (validated, citations checked). This turns them into an OpenUI Lang program so
// the same renderer that would show a model-written interface shows the answer. Strings are JSON-encoded, so text from
// a model or a log cannot end a string and add a component of its own.

const q = (s: string) => JSON.stringify(String(s));
const list = (xs: string[]) => `[${xs.map(q).join(", ")}]`;

export interface AnswerMeta {
  distro?: string | null;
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
  for (const id of meta.proposals ?? []) add(`Proposal(${Number(id) | 0})`);
  for (const n of meta.notes ?? []) add(`Callout("warning", "", ${q(n)})`);
  return `root = Stack([${names.join(", ")}])\n${lines.join("\n")}\n`;
}
