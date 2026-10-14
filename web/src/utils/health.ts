import axios from "axios";
import { computed, ref } from "vue";
import store from "../store";

export type HealthState = "ok" | "warn" | "crit";

// A response slower than this is a warning, not an outage.
export const SLOW_MS = 1500;
const INTERVAL_MS = 10000;

// One failed probe is a warning; repeated failures mean the server is gone.
export const classify = (failures: number, latencyMs: number): HealthState => {
  if (failures >= 2) return "crit";
  if (failures === 1) return "warn";
  return latencyMs > SLOW_MS ? "warn" : "ok";
};

const failures = ref(0);
const latency = ref(0);
const state = computed<HealthState>(() => classify(failures.value, latency.value));

let timer: number | undefined;
let watchers = 0;

const probe = async () => {
  const started = performance.now();
  try {
    // Bare axios: a failed probe is a status, not an error toast or a logout.
    const res = await axios.get(store.state.API_ENDPOINT + "/healthz", {
      timeout: 5000,
      validateStatus: () => true,
    });
    if (res.status === 200 && res.data && res.data.status === "ok") {
      failures.value = 0;
    } else {
      failures.value += 1;
    }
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
