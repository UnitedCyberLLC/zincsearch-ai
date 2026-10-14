import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import en from "../../locales/en";
import tr from "../../locales/tr";
import zhCn from "../../locales/zh-cn";
import zhTw from "../../locales/zh-tw";

const flatten = (o: any, prefix = ""): string[] =>
  Object.entries(o).flatMap(([k, v]) =>
    v && typeof v === "object" ? flatten(v, `${prefix}${k}.`) : [`${prefix}${k}`]
  );

const enKeys = new Set(flatten(en));

describe("locales", () => {
  for (const [name, messages] of Object.entries({ tr, "zh-cn": zhCn, "zh-tw": zhTw })) {
    it(`${name} has every English key`, () => {
      const have = new Set(flatten(messages));
      const missing = [...enKeys].filter((k) => !have.has(k));
      expect(missing).toEqual([]);
    });

    it(`${name} keeps the same {placeholders} as English`, () => {
      const placeholders = (s: string) => (s.match(/\{\w+\}/g) || []).sort().join(",");
      const get = (o: any, path: string) => path.split(".").reduce((x, k) => x?.[k], o);
      const bad = [...enKeys].filter(
        (k) => placeholders(String(get(en, k))) !== placeholders(String(get(messages, k)))
      );
      expect(bad).toEqual([]);
    });
  }

  it("every statically referenced translation key exists in English", () => {
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const f of readdirSync(dir)) {
        const p = join(dir, f);
        if (statSync(p).isDirectory()) {
          if (f !== "test" && f !== "locales") walk(p);
        } else if (/\.(vue|ts)$/.test(f)) files.push(p);
      }
    };
    walk(join(__dirname, "../.."));
    const used = new Set<string>();
    for (const f of files) {
      for (const m of readFileSync(f, "utf8").matchAll(/\bt\(\s*["'`]((?:ks|menu|login|search)\.[\w.]+)["'`]/g)) {
        used.add(m[1]);
      }
    }
    expect(used.size).toBeGreaterThan(40);
    expect([...used].filter((k) => !enKeys.has(k))).toEqual([]);
  });
});
