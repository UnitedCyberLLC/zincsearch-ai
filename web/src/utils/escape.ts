// ApexCharts puts legend and tooltip text into the page as HTML. A label that comes from a log field (a pod name, a
// namespace, a level) is attacker-influenced, so it is escaped before it reaches a chart. Vue's own text bindings
// already escape; this is only for text handed to the chart library.
const MAP: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "/": "&#x2F;", "`": "&#96;" };

export const escapeLabel = (s: unknown): string => String(s).replace(/[&<>"'`/]/g, (c) => MAP[c]).slice(0, 200);
