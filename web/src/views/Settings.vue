<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.settings.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.settings.subtitle") }}</p>
      </div>
      <q-btn outline no-caps color="primary" icon="restart_alt" :label="t('ks.settings.reset')" @click="reset" />
    </header>

    <section class="ks-panel" data-cy="settings-menus">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.settings.menus") }}</h2></header>
      <div class="ks-panel__body">
        <p class="ks-muted">{{ t("ks.settings.menusHint") }}</p>
        <div v-for="g in groups" :key="g.id" class="ks-settings-group">
          <h3>{{ t(`menu.${g.id}`) }}</h3>
          <div class="ks-settings-items">
            <q-toggle v-for="m in g.items" :key="m.id" v-model="settings.menus[m.id]" :disable="m.locked" :label="label(m.id)" :data-cy="`toggle-${m.id}`" />
          </div>
        </div>
      </div>
    </section>

    <section class="ks-panel q-mt-md" data-cy="settings-charts">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.settings.charts") }}</h2></header>
      <div class="ks-panel__body ks-settings-charts">
        <q-select v-model="settings.charts.discoverType" dense outlined emit-value map-options :options="typeOptions" :label="t('ks.settings.discoverType')" />
        <q-select v-model="settings.charts.overviewType" dense outlined emit-value map-options :options="typeOptions.filter((o) => o.value !== 'step')" :label="t('ks.settings.overviewType')" />
        <q-select v-model="settings.charts.palette" dense outlined emit-value map-options :options="paletteOptions" :label="t('ks.settings.palette')" />
        <q-select v-model="settings.charts.height" dense outlined emit-value map-options :options="heightOptions" :label="t('ks.settings.height')" />
        <q-toggle v-model="settings.charts.labels" :label="t('ks.settings.labels')" />
        <div class="ks-settings-swatches" :aria-label="t('ks.settings.palette')">
          <span v-for="c in swatches" :key="c" class="ks-swatch" :style="{ background: c }" />
        </div>
      </div>
      <p class="ks-muted ks-panel__body">{{ t("ks.settings.storedHere") }}</p>
    </section>
  </q-page>
</template>

<script lang="ts">
import { computed, defineComponent } from "vue";
import { useI18n } from "vue-i18n";
import { MENU_ITEMS, PALETTES, resetSettings, settings } from "../composables/useSettings";

export default defineComponent({
  name: "PageSettings",
  setup() {
    const { t } = useI18n();
    const groups = computed(() => (["security", "analytics", "management"] as const).map((id) => ({ id, items: MENU_ITEMS.filter((m) => m.group === id) })));
    const label = (id: string) => (id === "search" ? t("menu.discover") : t(`menu.${id}`));
    const typeOptions = computed(() => ["bar", "line", "area", "step"].map((v) => ({ value: v, label: t(`ks.settings.type.${v}`) })));
    const paletteOptions = computed(() => ["default", "colorblind"].map((v) => ({ value: v, label: t(`ks.settings.palettes.${v}`) })));
    const heightOptions = computed(() => ["compact", "comfortable"].map((v) => ({ value: v, label: t(`ks.settings.heights.${v}`) })));
    const swatches = computed(() => PALETTES[settings.charts.palette]);
    return { t, settings, groups, label, typeOptions, paletteOptions, heightOptions, swatches, reset: resetSettings };
  },
});
</script>

<style lang="scss">
.ks-settings-group { margin-top: 14px; h3 { margin: 0 0 6px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ks-text-3); } }
.ks-settings-items { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 2px 16px; }
.ks-settings-charts { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 14px 16px; align-items: center; }
.ks-settings-swatches { display: flex; gap: 4px; }
.ks-swatch { width: 22px; height: 22px; border-radius: 4px; border: 1px solid var(--ks-border-strong); }
</style>
