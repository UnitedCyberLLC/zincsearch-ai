// Maps the global time-range keys to Discover's relative-period model.
export const TIME_RANGES = [
  { label: "1 h", value: "1h", period: "Hours", amount: 1 },
  { label: "6 h", value: "6h", period: "Hours", amount: 6 },
  { label: "24 h", value: "24h", period: "Hours", amount: 24 },
  { label: "7 d", value: "7d", period: "Days", amount: 7 },
];

// The length of a range key in milliseconds.
export const rangeMs = (key: string): number => {
  const r = relativeFor(key);
  return r.amount * (r.period === "Hours" ? 3_600_000 : 86_400_000);
};

export const relativeFor = (key: string) =>
  TIME_RANGES.find((r) => r.value === key) || TIME_RANGES[1];
