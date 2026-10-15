import { describe, expect, it } from "vitest";
import spec from "../../../../docs/api/kubesearch-openapi.json";
import { curl, groupByTag, operations, resolve, scopeLabel, view } from "../../openapi/model";

describe("OpenAPI model", () => {
  const ops = operations(spec);

  it("reads every operation of the real description with a method, path, summary and scope", () => {
    expect(ops.length).toBeGreaterThan(40);
    for (const o of ops) {
      expect(o.summary, `${o.method} ${o.path}`).not.toBe("");
      expect(["read", "approve", "ingest", "session", "none"], `${o.method} ${o.path}`).toContain(o.scope);
    }
  });

  it("gives each core path the scope the Go proxy would require", () => {
    const scope = (m: string, p: string) => ops.find((o) => o.method === m && o.path === p)?.scope;
    expect(scope("GET", "/api/v1/alerts")).toBe("read");
    expect(scope("POST", "/api/v1/ask")).toBe("approve");
    expect(scope("POST", "/api/v1/approvals/{approval_id}/approve")).toBe("approve");
    expect(scope("POST", "/api/v1/ingest/{kind}")).toBe("ingest");
    expect(scope("POST", "/api/v1/agents/heartbeat")).toBe("ingest");
    expect(scope("POST", "/api/v1/approvals")).toBe("session");
    expect(scope("POST", "/api/{index}/_multi")).toBe("ingest");
    expect(scope("POST", "/api/login")).toBe("none");
  });

  it("groups operations under the declared tags, in the declared order", () => {
    const groups = groupByTag(spec, ops);
    expect(groups[0].tag).toBe("Sign-in");
    expect(groups.map((g) => g.tag)).toContain("integrations");
    expect(groups.reduce((n, g) => n + g.ops.length, 0)).toBe(ops.length);
  });

  it("resolves $ref and describes request fields", () => {
    const ask = ops.find((o) => o.method === "POST" && o.path === "/api/v1/ask")!;
    expect(ask.bodySchema?.fields?.map((f) => f.name)).toEqual(expect.arrayContaining(["question", "history", "distro"]));
    expect(ask.bodySchema?.fields?.find((f) => f.name === "question")?.required).toBe(true);
    expect(resolve(spec, { $ref: "#/components/schemas/Error" }).type).toBe("object");
    expect(view(spec, { $ref: "#/components/schemas/Session" }).fields?.map((f) => f.name)).toContain("method");
  });

  it("builds a copyable command with a token from the environment and the page's own origin", () => {
    const hb = ops.find((o) => o.path === "/api/v1/agents/heartbeat")!;
    const c = curl(hb, "https://ks.example.test");
    expect(c).toContain("-X POST");
    expect(c).toContain('Authorization: Bearer $KUBESEARCH_TOKEN');
    expect(c).toContain("'https://ks.example.test/api/v1/agents/heartbeat'");
    const login = curl(ops.find((o) => o.path === "/api/login")!, "https://x");
    expect(login).not.toContain("Authorization");
    expect(curl(ops.find((o) => o.path === "/api/{index}/_search")!, "https://x")).toContain("/api/<index>/_search");
  });

  it("quotes a body that contains a single quote so the command cannot be broken out of", () => {
    const o = { ...ops.find((x) => x.path === "/api/login")!, bodySchema: { type: "object", example: "{\"a\":\"it's\"}" } };
    expect(curl(o, "https://x")).toContain(`'{"a":"it'\\''s"}'`);
  });

  it("labels scopes in words", () => {
    expect(scopeLabel("ingest")).toBe("ingest");
    expect(scopeLabel("session")).toBe("signed-in user");
    expect(scopeLabel("none")).toBe("no credential");
  });
});
