// The console is served under "<prefix>/ui/". The prefix is empty for a plain
// install and non-empty behind an ingress sub-path. Deriving everything from
// the "/ui/" marker keeps deep links such as "/ui/alerts" working.
const marker = "/ui/";

export const pathPrefix = (pathname: string = window.location.pathname) => {
  const i = pathname.indexOf(marker);
  return i > 0 ? pathname.slice(0, i) : "";
};

// Base for the browser-side router.
export const uiBase = (pathname: string = window.location.pathname) => {
  const i = pathname.indexOf(marker);
  return i >= 0 ? pathname.slice(0, i + marker.length) : pathname;
};

// Origin plus any sub-path prefix. In development the Vite dev server proxies
// API paths to the Go server, so the same expression applies.
export const apiEndpoint = () => window.location.origin + pathPrefix();

// Only same-site relative paths are honoured after login; anything else would
// let a crafted link send the user to another site.
export const safeRedirect = (target: unknown, fallback = "/overview") => {
  if (typeof target !== "string") return fallback;
  if (!target.startsWith("/") || target.startsWith("//") || target.startsWith("/\\")) {
    return fallback;
  }
  if (target === "/login" || target.startsWith("/login?")) return fallback;
  return target;
};
