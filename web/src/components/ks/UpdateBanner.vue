<template>
  <q-slide-transition>
    <div v-if="show" class="ks-update-banner" role="alert" data-cy="security-banner">
      <q-icon name="shield" size="20px" aria-hidden="true" />
      <p class="ks-update-banner__text">
        <strong>{{ t("ks.update.securityTitle") }}.</strong>
        {{ cveText }}
      </p>
      <q-btn dense unelevated no-caps color="white" text-color="negative" :label="t('ks.update.view')" to="/about" />
      <q-btn dense flat no-caps color="white" :label="t('ks.update.dismiss')" @click="dismiss" />
    </div>
  </q-slide-transition>
</template>

<script lang="ts">
import { computed, defineComponent, onBeforeUnmount, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { core, type ApiAbout } from "../../services/core";

const KEY = "ks.update.dismissed";

// A drop-down banner that appears when a newer release fixes known vulnerabilities. It is hidden for the rest of the
// browser session once dismissed, and returns for the next one. A different release brings it back.
export default defineComponent({
  name: "KsUpdateBanner",
  setup() {
    const { t } = useI18n();
    const about = ref<ApiAbout | null>(null);
    const dismissed = ref(sessionStorage.getItem(KEY) ?? "");
    let timer: number | undefined;

    const load = async () => {
      try {
        about.value = await core.about();
      } catch {
        /* no permission or the server is down: no banner */
      }
    };
    onMounted(() => {
      load();
      timer = window.setInterval(load, 30 * 60 * 1000);
    });
    onBeforeUnmount(() => window.clearInterval(timer));

    const sec = computed(() => (about.value?.update?.state === "security_update_required" ? about.value.update : null));
    const show = computed(() => !!sec.value && dismissed.value !== sec.value.latest);
    const cveText = computed(() => {
      const u = sec.value;
      if (!u) return "";
      const n = u.security.cves.length;
      const shown = u.security.cves.slice(0, 3).join(", ") + (n > 3 ? ", …" : "");
      return t("ks.update.securityText", { latest: u.latest, n, cves: shown });
    });
    const dismiss = () => {
      dismissed.value = sec.value?.latest ?? "";
      sessionStorage.setItem(KEY, dismissed.value);
    };
    return { t, show, cveText, dismiss };
  },
});
</script>

<style scoped lang="scss">
.ks-update-banner {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 16px;
  background: #b3261e; // white text on this red passes AA (7.0:1)
  color: #fff;
  flex-wrap: wrap;
}

.ks-update-banner__text {
  margin: 0;
  flex: 1 1 320px;
}
</style>
