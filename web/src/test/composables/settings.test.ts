import { describe, expect, it } from "vitest";
import { defaults, MENU_ITEMS, menuIdForPath, sanitize } from "../../composables/useSettings";

describe("settings", () => {
  it("starts with every panel on", () => {
    expect(Object.values(defaults().menus).every(Boolean)).toBe(true);
    expect(Object.keys(defaults().menus)).toEqual(MENU_ITEMS.map((m) => m.id));
  });

  it("keeps valid choices and drops everything else", () => {
    const s = sanitize({ menus: { alerts: false, ask: "no", nonsense: false }, charts: { discoverType: "line", overviewType: "step", palette: "colorblind", labels: "yes", height: "huge" }, extra: 1 });
    expect(s.menus.alerts).toBe(false);
    expect(s.menus.ask).toBe(true);
    expect("nonsense" in s.menus).toBe(false);
    expect(s.charts).toEqual({ discoverType: "line", overviewType: "bar", palette: "colorblind", labels: false, height: "comfortable" });
  });

  it("never lets Settings or About be switched off", () => {
    const s = sanitize({ menus: { settings: false, about: false } });
    expect(s.menus.settings).toBe(true);
    expect(s.menus.about).toBe(true);
  });

  it("survives junk input", () => {
    for (const bad of [null, undefined, 3, "x", [], { charts: 5 }, { menus: null }]) expect(sanitize(bad)).toEqual(defaults());
  });

  it("maps a path to its panel, including sub-paths", () => {
    expect(menuIdForPath("/alerts")).toBe("alerts");
    expect(menuIdForPath("/search")).toBe("search");
    expect(menuIdForPath("/user/edit")).toBe("user");
    expect(menuIdForPath("/login")).toBeUndefined();
  });
});
