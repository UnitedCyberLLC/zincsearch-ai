import { Alert, Severity, SEVERITIES } from "../types/ks";

export interface SeverityTrend {
  severity: Severity;
  open: number;
  /** New alerts in the last 24 hours. */
  fresh: number;
  /** New alerts per 24-hour bucket by first_seen, oldest first; the last bucket ends now. */
  values: number[];
}

const DAY = 86_400_000;

export function alertTrends(
  alerts: Alert[],
  now = Date.now(),
  days = 14
): SeverityTrend[] {
  return SEVERITIES.map((severity) => {
    const values = new Array<number>(days).fill(0);
    let open = 0;
    for (const a of alerts) {
      if (a.severity !== severity) continue;
      if (a.status !== "closed") open += 1;
      // A clock a little ahead of the browser's still counts as the newest bucket.
      const age = Math.max(now - Date.parse(a.firstSeen), 0);
      const bucket = days - 1 - Math.floor(age / DAY);
      if (bucket >= 0) values[bucket] += 1;
    }
    return { severity, open, fresh: values[days - 1], values };
  });
}
