import { flushPromises, mount, RouterLinkStub } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import { installQuasar } from "../helpers/install-quasar-plugin";

import { Notify } from "quasar";

installQuasar({ plugins: { Notify } });

vi.mock("../../services/core", () => ({ core: { inventory: vi.fn(), retireImage: vi.fn() }, classify: () => "other" }));
import { core } from "../../services/core";
import Inventory from "../../views/Inventory.vue";

const inventory = core.inventory as unknown as ReturnType<typeof vi.fn>;
const retireImage = core.retireImage as unknown as ReturnType<typeof vi.fn>;

describe("Inventory", () => {
  beforeEach(() => inventory.mockReset());

  it("lists scanned images with open counts, signature and SBOM state", async () => {
    inventory.mockResolvedValue({
      items: [{ target: "registry/app:1", cluster: "microk8s", critical: 2, high: 5, medium: 7, low: 9, fixable: 3, accepted: 1, packages: 40, last_scan: "2026-11-14T12:00:00Z", signed: true, sbom: false,
        repository: "registry/app", tag: "1", os: "alpine 3.22", namespaces: ["shop"], resources: ["Deployment/web"], components: ["web"],
        note: { current: "1", latest: "2", risk: "high", summary: "Fixes a flaw.", risk_summary: "Restart needed.", url: "https://example.test/r", checked: "2026-12-08" } }],
      totals: { images: 1, clusters: 1, signed: 1, with_sbom: 0 },
    });
    const w = mount(Inventory, { global: { plugins: [i18n], stubs: { "q-page": false, "router-link": RouterLinkStub } } });
    await flushPromises();
    expect(w.get('[data-test="total-images"]').text()).toBe("1");
    const row = w.text();
    for (const v of ["registry/app", "shop", "Deployment/web", "alpine 3.22", "1 → 2", "Fixes a flaw.", "Restart needed."]) expect(row).toContain(v);
    expect(row).toContain("microk8s");
    expect(row).toContain("2026-11-14 12:00");
  });

  it("retires an image with a reason and reloads the list", async () => {
    const item = { target: "registry/old:1", cluster: "microk8s", critical: 1, high: 0, medium: 0, low: 0, fixable: 0, accepted: 0, packages: 1, last_scan: null, signed: null, sbom: false, repository: "registry/old", tag: "1", os: null, namespaces: [], resources: [], components: [], note: null };
    inventory.mockResolvedValue({ items: [item], totals: { images: 1, clusters: 1, signed: 0, with_sbom: 0 } });
    retireImage.mockResolvedValue({ target: "registry/old:1", retired: 4 });
    const w = mount(Inventory, { attachTo: document.body, global: { plugins: [i18n], stubs: { "q-page": false, "router-link": RouterLinkStub } } });
    await flushPromises();
    await w.get('[data-test="retire-registry/old:1"]').trigger("click");
    const submit = () => document.body.querySelector('[data-test="retire-submit"]') as HTMLElement;
    expect(submit().classList.contains("disabled")).toBe(true);
    const reason = document.body.querySelector('[data-test="retire-reason"]') as HTMLTextAreaElement;
    reason.value = "Replaced by registry/new:2 on 2026-11-15";
    reason.dispatchEvent(new Event("input"));
    await flushPromises();
    submit().click();
    await flushPromises();
    expect(retireImage).toHaveBeenCalledWith({ target: "registry/old:1", reason: "Replaced by registry/new:2 on 2026-11-15", cluster: "microk8s" });
    expect(inventory).toHaveBeenCalledTimes(2);
    w.unmount();
    document.body.innerHTML = "";
  });

  it("says so when no image has been scanned", async () => {
    inventory.mockResolvedValue({ items: [], totals: { images: 0, clusters: 0, signed: 0, with_sbom: 0 } });
    const w = mount(Inventory, { global: { plugins: [i18n], stubs: { "q-page": false, "router-link": RouterLinkStub } } });
    await flushPromises();
    expect(w.text()).toContain("No scanned images yet");
  });
});
