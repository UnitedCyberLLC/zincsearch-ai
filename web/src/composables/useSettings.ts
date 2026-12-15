import { reactive, watch } from "vue";

// Per-browser display settings: which menu panels are shown and how charts look. Kept in localStorage, validated on
// load (a bad or old value falls back to the default), and never sent to the server.

export type ChartType = "bar" | "line" | "area" | "step";
export type Palette = "default" | "colorblind";

export interface Settings {
  menus: Record<string, boolean>;
  charts: { discoverType: ChartType; overviewType: "bar" | "line" | "area"; palette: Palette; labels: boolean; height: "compact" | "comfortable" };
}

export interface MenuItem {
  id: string;
  path: string;
  group: "security" | "analytics" | "management";
  locked?: boolean; // always shown: Settings must stay reachable, and so must About
}

export const MENU_ITEMS: MenuItem[] = [
  { id: "overview", path: "/overview", group: "security" },
  { id: "alerts", path: "/alerts", group: "security" },
  { id: "findings", path: "/findings", group: "security" },
  { id: "approvals", path: "/approvals", group: "security" },
  { id: "ask", path: "/ask", group: "security" },
  { id: "observability", path: "/observability", group: "security" },
  { id: "search", path: "/search", group: "analytics" },
  { id: "index", path: "/index", group: "management" },
  { id: "template", path: "/template", group: "management" },
  { id: "user", path: "/user", group: "management" },
  { id: "role", path: "/role", group: "management" },
  { id: "integrations", path: "/integrations", group: "management" },
  { id: "cli", path: "/cli", group: "management" },
  { id: "tokens", path: "/tokens", group: "management" },
  { id: "settings", path: "/settings", group: "management", locked: true },
  { id: "about", path: "/about", group: "management", locked: true },
];

export const CHART_TYPES: ChartType[] = ["bar", "line", "area", "step"];
export const PALETTES: Record<Palette, string[]> = {
  default: ["#e5534b", "#f0883e", "#e3b341", "#3fb27f", "#8b96a8"],
  // Okabe-Ito: distinguishable with the common kinds of colour-vision deficiency.
  colorblind: ["#d55e00", "#e69f00", "#f0e442", "#009e73", "#56b4e9"],
};

const KEY = "ks.settings.v1";

export const defaults = (): Settings => ({
  menus: Object.fromEntries(MENU_ITEMS.map((m) => [m.id, true])),
  charts: { discoverType: "bar", overviewType: "bar", palette: "default", labels: false, height: "comfortable" },
});

/** Accepts anything and returns valid settings: unknown keys are dropped, wrong types fall back to the default. */
export function sanitize(raw: unknown): Settings {
  const out = defaults();
  if (!raw || typeof raw !== "object") return out;
  const r = raw as Record<string, any>;
  for (const m of MENU_ITEMS) {
    if (!m.locked && r.menus && typeof r.menus[m.id] === "boolean") out.menus[m.id] = r.menus[m.id];
  }
  const c = r.charts ?? {};
  if (CHART_TYPES.includes(c.discoverType)) out.charts.discoverType = c.discoverType;
  if (["bar", "line", "area"].includes(c.overviewType)) out.charts.overviewType = c.overviewType;
  if (c.palette in PALETTES) out.charts.palette = c.palette;
  if (typeof c.labels === "boolean") out.charts.labels = c.labels;
  if (c.height === "compact" || c.height === "comfortable") out.charts.height = c.height;
  return out;
}

function load(): Settings {
  try {
    return sanitize(JSON.parse(localStorage.getItem(KEY) ?? "null"));
  } catch {
    return defaults();
  }
}

export const settings = reactive<Settings>(load());

watch(
  () => JSON.stringify(settings),
  (v) => {
    try {
      localStorage.setItem(KEY, v);
    } catch {
      /* storage is full or blocked: the settings last for this page view */
    }
  }
);

export const menuEnabled = (id: string): boolean => settings.menus[id] !== false;
export const menuIdForPath = (path: string): string | undefined => MENU_ITEMS.find((m) => path === m.path || path.startsWith(m.path + "/"))?.id;
export const resetSettings = (): void => {
  Object.assign(settings, defaults());
};
