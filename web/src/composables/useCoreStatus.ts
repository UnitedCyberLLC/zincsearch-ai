import { reactive } from "vue";
import { core, type ApiCoreStatus } from "../services/core";

// Facts about the deployment that several screens show: the cluster name, the model, demo-data flag.
// Loaded on first use and refreshed on demand; failures leave the defaults.
export const coreStatus = reactive({
  loaded: false,
  clusterName: "this cluster",
  model: "",
  autonomy: "L2",
  demo: false,
  ollama: false,
  raw: null as ApiCoreStatus | null,
});

let inflight: Promise<void> | null = null;

export const loadCoreStatus = (force = false): Promise<void> => {
  if (coreStatus.loaded && !force) return Promise.resolve();
  if (!inflight) {
    inflight = core
      .status()
      .then((s: any) => {
        coreStatus.raw = s;
        coreStatus.clusterName = s.cluster_name || coreStatus.clusterName;
        coreStatus.model = s.model || "";
        coreStatus.autonomy = s.autonomy;
        coreStatus.demo = !!s.demo_data;
        coreStatus.ollama = !!s.ollama?.reachable;
        coreStatus.loaded = true;
      })
      .catch(() => undefined)
      .finally(() => {
        inflight = null;
      });
  }
  return inflight;
};
