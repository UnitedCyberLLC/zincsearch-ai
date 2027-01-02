<template>
  <section class="ks-panel ks-exposure" data-test="exposure">
    <header class="ks-exposure__head">
      <h2 class="ks-panel__title">{{ t("ks.security.exposureTitle") }}</h2>
      <p class="ks-trivy__note">{{ t("ks.security.exposureNote") }}</p>
      <q-input v-model="filter" dense outlined clearable :placeholder="t('ks.security.exposureFilter')" class="ks-exposure__filter" data-test="exposure-filter" />
    </header>
    <p v-if="!visible.length" class="ks-muted" data-test="exposure-empty">{{ t("ks.security.exposureNone") }}</p>
    <q-markup-table v-else flat dense class="ks-table">
      <thead>
        <tr>
          <th class="text-left">{{ t("ks.security.colImage") }}</th>
          <th class="text-right">{{ t("ks.security.exposureColFindings") }}</th>
          <th class="text-left">{{ t("ks.security.exposureColState") }}</th>
          <th class="text-left">{{ t("ks.security.exposureColDeclared") }}</th>
          <th />
        </tr>
      </thead>
      <tbody>
        <tr v-for="i in visible" :key="i.target" :data-test="`image-${i.target}`">
          <td class="ks-mono ks-exposure__image" :title="i.target">{{ shortImage(i.target) }}</td>
          <td class="text-right">{{ i.findings }}</td>
          <td>
            <q-badge :color="i.exposure === 'public' ? 'negative' : 'grey-7'" :label="i.exposure === 'public' ? t('ks.security.exposurePublic') : t('ks.security.exposureInternal')" />
            <span v-if="i.scope === 'all'" class="ks-muted"> · {{ t("ks.security.exposureAll") }}</span>
          </td>
          <td class="ks-muted ks-exposure__declared">
            <template v-if="i.set_by">{{ i.set_by }}<template v-if="i.reason"> · {{ i.reason }}</template></template>
          </td>
          <td class="text-right">
            <q-btn flat dense no-caps color="primary" :label="i.exposure === 'public' ? t('ks.security.exposureMakeInternal') : t('ks.security.exposureMakePublic')"
              :data-test="`toggle-${i.target}`" @click="open(i)" />
          </td>
        </tr>
      </tbody>
    </q-markup-table>
    <p v-if="hidden" class="ks-trivy__note" data-test="exposure-more">{{ t("ks.security.exposureMore", { n: visible.length, total: matches.length }) }}</p>

    <q-dialog v-model="dialog">
      <q-card class="ks-exposure__dialog" data-test="exposure-dialog">
        <q-card-section>
          <h3 class="ks-exposure__dialog-title">
            {{ t(pick?.exposure === "public" ? "ks.security.exposureDialogInternal" : "ks.security.exposureDialogPublic", { image: pick?.target ?? "" }) }}
          </h3>
          <q-input v-model="reason" type="textarea" autogrow outlined autofocus maxlength="1000" data-test="exposure-reason"
            :label="t(pick?.exposure === 'public' ? 'ks.security.exposureReasonInternal' : 'ks.security.exposureReasonPublic')" />
        </q-card-section>
        <q-card-actions align="right">
          <q-btn flat no-caps :label="t('ks.approvals.cancel')" v-close-popup />
          <q-btn unelevated no-caps color="primary" :label="t('ks.security.exposureSave')" :disable="reason.trim().length < 3" :loading="busy" data-test="exposure-save" @click="save" />
        </q-card-actions>
      </q-card>
    </q-dialog>
  </section>
</template>

<script lang="ts">
import { computed, defineComponent, ref, type PropType } from "vue";
import { useI18n } from "vue-i18n";
import { useQuasar } from "quasar";
import { core, type ApiImageExposure } from "../../services/core";
import { shortImage } from "../../utils/image";

const LIMIT = 10;

export default defineComponent({
  name: "KsExposurePanel",
  props: { images: { type: Array as PropType<ApiImageExposure[]>, required: true }, cluster: { type: String, default: undefined } },
  emits: ["changed"],
  setup(props, { emit }) {
    const { t } = useI18n();
    const $q = useQuasar();
    const filter = ref("");
    const dialog = ref(false);
    const pick = ref<ApiImageExposure | null>(null);
    const reason = ref("");
    const busy = ref(false);

    const matches = computed(() => {
      const f = (filter.value ?? "").trim().toLowerCase();
      return f ? props.images.filter((i) => i.target.toLowerCase().includes(f)) : props.images;
    });
    // Public images always show; the rest are cut to LIMIT so a long list stays on one screen.
    const visible = computed(() => {
      const all = matches.value;
      if (filter.value) return all.slice(0, 100);
      const pub = all.filter((i) => i.exposure === "public");
      return [...pub, ...all.filter((i) => i.exposure !== "public").slice(0, Math.max(LIMIT - pub.length, 5))];
    });
    const hidden = computed(() => visible.value.length < matches.value.length);

    const open = (i: ApiImageExposure) => {
      pick.value = i;
      reason.value = "";
      dialog.value = true;
    };
    const save = async () => {
      if (!pick.value) return;
      busy.value = true;
      try {
        await core.setExposure(pick.value.target, pick.value.exposure === "public" ? "internal" : "public", reason.value.trim(), props.cluster);
        dialog.value = false;
        $q.notify({ message: t("ks.security.exposureSaved"), color: "positive", position: "bottom-right" });
        emit("changed");
      } catch (e: any) {
        const denied = e?.response?.status === 403;
        $q.notify({ message: denied ? t("ks.security.exposureDenied") : String(e?.response?.data?.detail || t("ks.core.failed")).slice(0, 200), color: "negative", position: "bottom-right" });
      } finally {
        busy.value = false;
      }
    };
    return { t, filter, dialog, pick, reason, busy, matches, visible, hidden, open, save, shortImage };
  },
});
</script>

<style scoped>
.ks-exposure__head { display: grid; gap: 8px; }
.ks-exposure__filter { max-width: 320px; }
.ks-exposure__dialog { min-width: min(520px, 92vw); }
.ks-exposure__dialog-title { margin: 0 0 12px; font-size: 15px; font-weight: 600; overflow-wrap: anywhere; }
.ks-exposure__image { max-width: 420px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ks-exposure__declared { max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
