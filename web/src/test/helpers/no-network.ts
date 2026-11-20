import axios from "axios";

// Node 25+ ships an experimental global `localStorage` that answers undefined unless a storage file is given, and in
// the test window it hides happy-dom's own. Where the global has no working storage, give it an in-memory one.
const memoryStorage = (): Storage => {
  const data = new Map<string, string>();
  return {
    get length() { return data.size; },
    clear: () => data.clear(),
    getItem: (k: string) => (data.has(k) ? (data.get(k) as string) : null),
    key: (i: number) => Array.from(data.keys())[i] ?? null,
    removeItem: (k: string) => void data.delete(k),
    setItem: (k: string, v: string) => void data.set(k, String(v)),
  };
};
for (const key of ["localStorage", "sessionStorage"] as const) {
  if (typeof (globalThis as any)[key]?.getItem !== "function") {
    Object.defineProperty(globalThis, key, { value: memoryStorage(), configurable: true, writable: true });
  }
}

// Component tests mount views that call the API on creation. Nothing should
// reach the network from a unit test, so requests stay pending instead of
// failing with an error object that vitest cannot serialize.
axios.defaults.adapter = () => new Promise(() => {});
