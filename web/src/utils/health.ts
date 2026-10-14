import axios from "axios";
import { computed, ref } from "vue";
import store from "../store";

export type HealthState = "ok" | "warn" | "crit";
// What GET /api/status reports: ok, degraded (core service down) or critical (ingest stopped).
export type ServerStatus = "ok" | "degraded" | "critical";

// A response slower than this is a warning, not an outage.
export const SLOW_MS = 1500;
const INTERVAL_MS = 10000;

const RANK: Record<HealthState, number> = { ok: 0, warn: 1, crit: 2 };
const FROM_SERVER: Record<ServerStatus, HealthState> = { ok: "ok", degraded: "warn", critical: "crit" };

// One failed probe is a warning; repeated failures mean the server is gone.
// What the server says about itself (for example, ingest has stopped) can only raise the state.
export const classify = (
  failures: number,
  latencyMs: number,
  server: ServerStatus = "ok"
): HealthState => {
  let base: HealthState = "ok";
  if (failures >= 2) base = "crit";
  else if (failures === 1) base = "warn";
  else if (latencyMs > SLOW_MS) base = "warn";
  const reported = FROM_SERVER[server] ?? "ok";
  return RANK[reported] > RANK[base] ? reported : base;
};

const failures = ref(0);
const latency = ref(0);
const server = ref<ServerStatus>("ok");
// Why the server is not ok, as it reported it (shown as a tooltip).
export const healthReasons = ref<string[]>([]);
const state = computed<HealthState>(() =>
  classify(failures.value, latency.value, server.value)
);

let timer: number | undefined;
let watchers = 0;

// Signed in, /api/status says more than "up": it knows whether data stopped arriving.
// Signed out (the login page) only /healthz is open.
const fetchStatus = async () => {
  const base = store.state.API_ENDPOINT;
  const res = await axios.get(base + "/api/status", {
    timeout: 5000,
    withCredentials: true,
    validateStatus: () => true,
  });
  if (res.status === 200 && res.data && typeof res.data.status === "string") {
    server.value = res.data.status as ServerStatus;
    healthReasons.value = Array.isArray(res.data.reasons) ? res.data.reasons : [];
    return true;
  }
  if (res.status === 401 || res.status === 403) {
    server.value = "ok";
    healthReasons.value = [];
    const hz = await axios.get(base + "/healthz", { timeout: 5000, validateStatus: () => true });
    return hz.status === 200 && hz.data && hz.data.status === "ok";
  }
  return false;
};

const probe = async () => {
  const started = performance.now();
  try {
    // Bare axios: a failed probe is a status, not an error toast or a logout.
    if (await fetchStatus()) failures.value = 0;
    else failures.value += 1;
  } catch (e) {
    failures.value += 1;
  }
  latency.value = performance.now() - started;
};

const tick = () => {
  if (!document.hidden) void probe();
};

// useHealth starts polling /healthz for as long as something is watching it.
export const watchHealth = () => {
  if (watchers++ === 0) {
    void probe();
    timer = window.setInterval(tick, INTERVAL_MS);
  }
  return () => {
    if (--watchers === 0 && timer !== undefined) {
      window.clearInterval(timer);
      timer = undefined;
    }
  };
};

export const health = state;
