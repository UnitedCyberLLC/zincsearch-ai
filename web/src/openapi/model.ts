// Reads an OpenAPI 3.x description into what the docs page shows. Pure functions, no network, no HTML: every string
// in the description is shown as text.

export interface Param { name: string; in: string; required: boolean; description: string; type: string }
export interface Operation {
  id: string;
  method: string;
  path: string;
  summary: string;
  description: string;
  tag: string;
  scope: string;
  params: Param[];
  bodyType?: string;
  bodySchema?: SchemaView;
  responses: { code: string; description: string; schema?: SchemaView; type?: string }[];
}
export interface SchemaView { type: string; fields?: { name: string; type: string; required: boolean; description: string }[]; example?: string; enum?: string[] }

type Json = any;

const METHODS = ["get", "post", "put", "patch", "delete", "head"];

export function resolve(doc: Json, node: Json, depth = 0): Json {
  while (node && node.$ref && depth++ < 10) {
    const parts = String(node.$ref).replace(/^#\//, "").split("/");
    node = parts.reduce((n: Json, p) => (n ? n[p.replace(/~1/g, "/").replace(/~0/g, "~")] : undefined), doc);
  }
  return node ?? {};
}

function typeOf(doc: Json, s: Json, depth = 0): string {
  s = resolve(doc, s);
  if (s.enum) return s.enum.map((v: unknown) => JSON.stringify(v)).join(" | ");
  if (s.anyOf || s.oneOf) return (s.anyOf || s.oneOf).map((x: Json) => typeOf(doc, x, depth + 1)).join(" | ");
  if (s.type === "array") return `${depth > 2 ? "…" : typeOf(doc, s.items ?? {}, depth + 1)}[]`;
  if (Array.isArray(s.type)) return s.type.join(" | ");
  return s.type ?? (s.properties ? "object" : "any");
}

export function view(doc: Json, schema: Json): SchemaView {
  const s = resolve(doc, schema);
  const out: SchemaView = { type: typeOf(doc, schema) };
  if (s.example !== undefined) out.example = typeof s.example === "string" ? s.example : JSON.stringify(s.example, null, 2);
  if (s.properties) {
    const req = new Set<string>(s.required ?? []);
    out.fields = Object.entries<Json>(s.properties).map(([name, p]) => ({ name, type: typeOf(doc, p), required: req.has(name), description: String(resolve(doc, p).description ?? "") }));
  }
  return out;
}

export function operations(doc: Json): Operation[] {
  const out: Operation[] = [];
  for (const [path, item] of Object.entries<Json>(doc.paths ?? {})) {
    const shared = (item.parameters ?? []) as Json[];
    for (const method of METHODS) {
      const o = item[method];
      if (!o) continue;
      const params = [...shared, ...(o.parameters ?? [])].map((p) => {
        const r = resolve(doc, p);
        return { name: String(r.name), in: String(r.in), required: !!r.required, description: String(r.description ?? ""), type: typeOf(doc, r.schema ?? {}) };
      });
      const body = o.requestBody ? resolve(doc, o.requestBody) : null;
      const bodyType = body ? Object.keys(body.content ?? {})[0] : undefined;
      const responses = Object.entries<Json>(o.responses ?? {}).map(([code, r]) => {
        const rr = resolve(doc, r);
        const type = Object.keys(rr.content ?? {})[0];
        return { code, description: String(rr.description ?? ""), type, schema: type ? view(doc, rr.content[type].schema ?? {}) : undefined };
      });
      out.push({
        id: `${method}-${path}`.replace(/[^A-Za-z0-9]+/g, "-"),
        method: method.toUpperCase(),
        path,
        summary: String(o.summary ?? ""),
        description: String(o.description ?? ""),
        tag: String((o.tags ?? ["Other"])[0]),
        scope: String(o["x-ks-scope"] ?? "unspecified"),
        params,
        bodyType,
        bodySchema: body && bodyType ? view(doc, body.content[bodyType].schema ?? {}) : undefined,
        responses,
      });
    }
  }
  return out;
}

export function groupByTag(doc: Json, ops: Operation[]): { tag: string; description: string; ops: Operation[] }[] {
  const order: string[] = (doc.tags ?? []).map((t: Json) => String(t.name));
  const desc = new Map<string, string>((doc.tags ?? []).map((t: Json) => [String(t.name), String(t.description ?? "")]));
  const tags = [...new Set(ops.map((o) => o.tag))].sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));
  return tags.map((tag) => ({ tag, description: desc.get(tag) ?? "", ops: ops.filter((o) => o.tag === tag) }));
}

const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

/** A curl command for an operation, with an API token from the environment. The origin is the page's own. */
export function curl(o: Operation, origin: string): string {
  const path = o.path.replace(/\{([^}]+)\}/g, (_, n) => `<${n}>`);
  const parts = ["curl -s"];
  if (o.method !== "GET") parts.push(`-X ${o.method}`);
  if (o.scope !== "none") parts.push(`-H "Authorization: Bearer $KUBESEARCH_TOKEN"`);
  if (o.bodyType) {
    parts.push(`-H ${q(`Content-Type: ${o.bodyType}`)}`);
    const ex = o.bodySchema?.example ?? (o.bodySchema?.fields ? JSON.stringify(Object.fromEntries(o.bodySchema.fields.map((f) => [f.name, f.type.startsWith("string") ? "…" : null]))) : "{}");
    parts.push(`-d ${q(ex)}`);
  }
  parts.push(q(origin + path));
  return parts.join(" \\\n  ");
}

export function scopeLabel(scope: string): string {
  return { read: "read, approve", approve: "approve", ingest: "ingest", session: "signed-in user", none: "no credential" }[scope] ?? scope;
}
