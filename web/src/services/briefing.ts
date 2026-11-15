// A quiet window makes the model repeat "no incidents" in several wordings. Show that once, and not at all when
// there is something real to report.
export function collapseQuiet<T extends { text: string; alert_id?: number | null }>(all: T[]): T[] {
  const isQuiet = (s: T) => !s.alert_id && /^no\b/i.test(s.text.trim());
  const real = all.filter((s) => !isQuiet(s));
  return real.length ? real : all.filter(isQuiet).slice(0, 1);
}
