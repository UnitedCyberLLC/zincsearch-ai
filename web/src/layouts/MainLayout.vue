<template>
  <q-layout view="hHh Lpr lFf" class="ks-shell">
    <q-header class="ks-header">
      <ks-update-banner />
      <q-toolbar class="ks-toolbar">
        <q-btn
          flat
          dense
          round
          icon="menu"
          :aria-label="t('menu.toggleNav')"
          class="ks-iconbtn"
          @click="toggleNav"
        />

        <router-link
          to="/overview"
          class="ks-brand"
          :aria-label="t('menu.product')"
          :title="healthReasons.join('. ')"
        >
          <ks-logo :variant="brandVariant" :state="health" :busy="busy" :size="30" />
        </router-link>

        <nav class="ks-crumbs" :aria-label="t('menu.breadcrumb')">
          <span>{{ coreStatus.clusterName }}</span>
          <q-icon name="chevron_right" size="16px" />
          <span class="ks-crumbs__current">{{ currentTitle }}</span>
        </nav>

        <q-space />

        <form class="ks-global-search" role="search" @submit.prevent="runSearch">
          <q-icon name="search" size="18px" class="ks-global-search__icon" />
          <input
            ref="searchInput"
            v-model="globalQuery"
            type="search"
            :placeholder="t('menu.globalSearch')"
            :aria-label="t('menu.globalSearch')"
          />
          <kbd>{{ isMac ? "⌘K" : "Ctrl K" }}</kbd>
        </form>

        <q-btn-toggle
          :model-value="timeRange"
          no-caps
          unelevated
          dense
          class="ks-range"
          toggle-color="primary"
          :options="ranges"
          :aria-label="t('menu.timeRange')"
          @update:model-value="setRange"
        />

        <q-select
          :model-value="timeRange"
          dense
          outlined
          emit-value
          map-options
          :options="ranges"
          class="ks-range-select"
          :aria-label="t('menu.timeRange')"
          @update:model-value="setRange"
        />

        <q-btn
          flat
          dense
          round
          icon="search"
          class="ks-iconbtn ks-mobile-search"
          :aria-label="t('menu.discover')"
          to="/search"
        />

        <q-space />

        <q-btn
          flat
          dense
          no-caps
          class="ks-hdrbtn"
          :label="t('menu.openapi')"
          to="/api-docs"
        />

        <q-btn
          flat
          dense
          round
          class="ks-iconbtn"
          :icon="isDark ? 'light_mode' : 'dark_mode'"
          :aria-label="t('menu.toggleTheme')"
          @click="toggleTheme"
        >
          <q-tooltip>{{ t("menu.toggleTheme") }}</q-tooltip>
        </q-btn>

        <q-btn-dropdown
          flat
          dense
          no-caps
          class="ks-hdrbtn"
          :label="selectedLanguage.label"
        >
          <q-list dense>
            <q-item
              v-for="lang in langList"
              :key="lang.value"
              v-close-popup
              clickable
              :active="lang.value === selectedLanguage.value"
              @click="changeLanguage(lang)"
            >
              <q-item-section>{{ lang.label }}</q-item-section>
            </q-item>
          </q-list>
        </q-btn-dropdown>

        <q-btn-dropdown flat dense no-caps class="ks-hdrbtn ks-user">
          <template #label>
            <span class="ks-avatar" aria-hidden="true">{{ initial }}</span>
            <span class="ks-user__name">{{ user.name }}</span>
          </template>
          <q-list dense style="min-width: 180px">
            <q-item-label header>{{ t("menu.account") }}</q-item-label>
            <q-item v-close-popup clickable @click="signout">
              <q-item-section avatar>
                <q-icon name="logout" size="18px" />
              </q-item-section>
              <q-item-section>{{ t("menu.signOut") }}</q-item-section>
            </q-item>
          </q-list>
        </q-btn-dropdown>
      </q-toolbar>
    </q-header>

    <q-drawer
      v-model="leftDrawerOpen"
      show-if-above
      :mini="miniNav"
      :width="232"
      :mini-width="64"
      :breakpoint="900"
      class="ks-drawer"
    >
      <div class="ks-drawer__inner">
        <div v-for="group in navGroups" :key="group.title" class="ks-navgroup">
          <div v-if="!miniNav" class="ks-navgroup__title">{{ group.title }}</div>
          <q-list>
            <menu-link
              v-for="link in group.links"
              :key="link.link"
              v-bind="link"
              :title="miniNav ? '' : link.title"
              :badge="miniNav ? '' : link.badge"
              :aria-label="link.title"
            />
          </q-list>
        </div>

        <div v-if="!miniNav" class="ks-drawer__status">
          <div class="ks-status-row">
            <span class="ks-dot" :class="`ks-dot--${health}`" aria-hidden="true"></span>
            {{ t(healthText) }}
          </div>
          <div class="ks-status-row ks-muted">
            {{ t("menu.autonomy") }} {{ coreStatus.autonomy }} · {{ t(`menu.level.${coreStatus.autonomy}`) }}
          </div>
          <div class="ks-status-row ks-muted">
            {{ coreStatus.model || "Ollama" }}
          </div>
        </div>
      </div>
    </q-drawer>

    <q-page-container>
      <router-view v-slot="{ Component }">
        <keep-alive>
          <component
            :is="Component"
            v-if="route.meta.keepAlive"
            :key="route.name"
          />
        </keep-alive>
        <component
          :is="Component"
          v-if="!route.meta.keepAlive"
          :key="route.name"
        />
      </router-view>
    </q-page-container>
  </q-layout>
</template>

<script lang="ts">
import MenuLink from "../components/MenuLink.vue";
import KsLogo from "../components/ks/KsLogo.vue";
import KsUpdateBanner from "../components/ks/UpdateBanner.vue";
import { health, healthReasons, watchHealth } from "../utils/health";
import { busy } from "../utils/busy";
import { useI18n } from "vue-i18n";
import { getLocale } from "../locales";
import { setLanguage } from "../utils/cookies";
import authapi from "../services/auth";
import { coreStatus, loadCoreStatus } from "../composables/useCoreStatus";
import { menuEnabled, menuIdForPath } from "../composables/useSettings";
import { core } from "../services/core";
import { TIME_RANGES } from "../utils/timeRange";

import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { useStore } from "vuex";
import { useRoute, useRouter } from "vue-router";
import { useQuasar } from "quasar";

export default {
  name: "MainLayout",

  components: {
    KsLogo,
    KsUpdateBanner,
    MenuLink,
  },

  setup() {
    const store = useStore();
    const router = useRouter();
    const route = useRoute();
    const $q = useQuasar();
    const { t } = useI18n();

    // Badge counts for the nav. They refresh with the health probe and quietly stay at zero if the core service is down.
    const openAlerts = ref(0);
    const pending = ref(0);
    const refreshCounts = async () => {
      try {
        const [a, p] = await Promise.all([core.alerts({ status: "open", limit: 1 }), core.approvals({ status: "pending", limit: 200 })]);
        openAlerts.value = a.total;
        pending.value = p.length;
      } catch {
        /* keep the last counts */
      }
    };
    let countsTimer: number | undefined;
    onMounted(() => {
      loadCoreStatus();
      refreshCounts();
      countsTimer = window.setInterval(refreshCounts, 30000);
    });
    onBeforeUnmount(() => window.clearInterval(countsTimer));

    const navGroupsAll = computed(() => [
      {
        title: t("menu.security"),
        links: [
          { title: t("menu.overview"), icon: "space_dashboard", link: "/overview" },
          { title: t("menu.alerts"), icon: "notifications_active", link: "/alerts", badge: openAlerts.value },
          { title: t("menu.inventory"), icon: "inventory_2", link: "/inventory" },
          { title: t("menu.findings"), icon: "verified_user", link: "/findings" },
          { title: t("menu.approvals"), icon: "fact_check", link: "/approvals", badge: pending.value },
          { title: t("menu.risk"), icon: "gpp_maybe", link: "/risk-acceptance" },
          { title: t("menu.ask"), icon: "forum", link: "/ask" },
          { title: t("menu.observability"), icon: "monitor_heart", link: "/observability" },
        ],
      },
      {
        title: t("menu.analytics"),
        links: [
          { title: t("menu.discover"), icon: "manage_search", link: "/search" },
        ],
      },
      {
        title: t("menu.management"),
        links: [
          { title: t("menu.index"), icon: "storage", link: "/index" },
          { title: t("menu.template"), icon: "schema", link: "/template" },
          { title: t("menu.user"), icon: "people", link: "/user" },
          { title: t("menu.role"), icon: "admin_panel_settings", link: "/role" },
          { title: t("menu.integrations"), icon: "hub", link: "/integrations" },
          { title: t("menu.cli"), icon: "terminal", link: "/cli" },
          { title: t("menu.tokens"), icon: "vpn_key", link: "/tokens" },
          { title: t("menu.settings"), icon: "tune", link: "/settings" },
          { title: t("menu.about"), icon: "info", link: "/about" },
        ],
      },
    ]);

    // Panels switched off in Settings leave the menu; a group with nothing left disappears.
    const navGroups = computed(() =>
      navGroupsAll.value
        .map((g) => ({ ...g, links: g.links.filter((l) => { const id = menuIdForPath(l.link); return !id || menuEnabled(id); }) }))
        .filter((g) => g.links.length)
    );

    const titles: Record<string, string> = {
      overview: t("menu.overview"),
      alerts: t("menu.alerts"),
      inventory: t("menu.inventory"),
      findings: t("menu.findings"),
      approvals: t("menu.approvals"),
      "risk-acceptance": t("menu.risk"),
      ask: t("menu.ask"),
      observability: t("menu.observability"),
      tokens: t("menu.tokens"),
      integrations: t("menu.integrations"),
      cli: t("menu.cli"),
      "api-docs": t("menu.apiDocs"),
      settings: t("menu.settings"),
      search: t("menu.discover"),
      index: t("menu.index"),
      template: t("menu.template"),
      user: t("menu.user"),
      role: t("menu.role"),
      about: t("menu.about"),
    };
    const currentTitle = computed(
      () => titles[String(route.name)] || t("menu.product")
    );

    const langList = [
      { label: "English", value: "en" },
      { label: "Türkçe", value: "tr" },
      { label: "简体中文", value: "zh-cn" },
      { label: "繁體中文", value: "zh-tw" },
    ];

    const local = ref(getLocale());
    const selectedLanguage = ref(
      langList.find((l) => l.value == local.value) || langList[0]
    );

    const changeLanguage = (item: any) => {
      setLanguage(item.value);
      selectedLanguage.value = item;
      router.go(0);
    };

    const signout = async () => {
      try {
        await authapi.logout();
      } catch (e) {
        // The server may be unreachable; clear the local state regardless.
      }
      store.dispatch("logout");
      router.push("/login");
    };

    const leftDrawerOpen = ref(false);
    const miniNav = ref(localStorage.getItem("ks-nav") === "mini");
    const toggleNav = () => {
      if ($q.screen.width < 900) {
        leftDrawerOpen.value = !leftDrawerOpen.value;
        return;
      }
      miniNav.value = !miniNav.value;
      localStorage.setItem("ks-nav", miniNav.value ? "mini" : "full");
    };

    const brandVariant = computed(() =>
      miniNav.value && $q.screen.width >= 900 ? "mini" : "full"
    );
    const healthText = computed(
      () =>
        ({
          ok: "menu.healthOk",
          warn: "menu.healthWarn",
          crit: "menu.healthCrit",
        })[health.value]
    );
    let stopHealth: (() => void) | undefined;
    onMounted(() => {
      stopHealth = watchHealth();
    });
    onBeforeUnmount(() => stopHealth && stopHealth());

    const toggleTheme = () => {
      $q.dark.toggle();
      const mode = $q.dark.isActive ? "dark" : "light";
      localStorage.setItem("ks-theme", mode);
      document.documentElement.dataset.theme = mode;
    };

    const globalQuery = ref("");
    const searchInput = ref<HTMLInputElement | null>(null);
    const runSearch = () => {
      router.push({ path: "/search", query: { q: globalQuery.value } });
    };
    const isMac = /Mac|iPhone|iPad/.test(navigator.platform || "");
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInput.value?.focus();
      }
    };
    onMounted(() => window.addEventListener("keydown", onKey));
    onBeforeUnmount(() => window.removeEventListener("keydown", onKey));

    const timeRange = computed(() => store.state.timeRange);
    const setRange = (v: string) => store.dispatch("timeRange", v);
    const ranges = TIME_RANGES.map(({ label, value }) => ({ label, value }));

    const user = store.state.user;
    const initial = computed(() => (user.name || "?").slice(0, 1).toUpperCase());

    // Named setup values rather than the global $q and $route, so the template type-checks on any plugin typing.
    const isDark = computed(() => $q.dark.isActive);

    return {
      t,
      route,
      isDark,
      timeRange,
      setRange,
      ranges,
      navGroups,
      currentTitle,
      coreStatus,
      leftDrawerOpen,
      miniNav,
      brandVariant,
      health,
      healthReasons,
      healthText,
      busy,
      toggleNav,
      toggleTheme,
      user,
      initial,
      langList,
      selectedLanguage,
      changeLanguage,
      signout,
      globalQuery,
      searchInput,
      runSearch,
      isMac,
    };
  },
};
</script>

<style lang="scss">
@import "../styles/app.scss";

.ks-header.q-header {
  background: var(--ks-shell);
  color: var(--ks-text);
  border-bottom: 1px solid var(--ks-border);
}

.ks-toolbar {
  min-height: 48px;
  padding: 0 12px;
  gap: 8px;
}

.ks-iconbtn {
  color: var(--ks-text-2);
}

.ks-brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-left: 4px;
  color: var(--ks-text);
  text-decoration: none;
  font-weight: 700;
  font-size: 15px;
  white-space: nowrap;
}

.ks-crumbs {
  display: flex;
  align-items: center;
  gap: 4px;
  margin-left: 16px;
  padding-left: 16px;
  border-left: 1px solid var(--ks-border);
  color: var(--ks-text-3);
  font-size: 13px;
  white-space: nowrap;
}

.ks-crumbs__current {
  color: var(--ks-text);
  font-weight: 600;
}

.ks-global-search {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 0 1 520px;
  min-width: 180px;
  height: 32px;
  padding: 0 8px 0 10px;
  border: 1px solid var(--ks-border-strong);
  border-radius: var(--ks-radius);
  background: var(--ks-ground);
  transition: border-color 150ms ease-out;

  &:focus-within {
    border-color: var(--ks-focus);
    box-shadow: 0 0 0 3px var(--ks-action-soft);
  }

  input {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: 0;
    background: transparent;
    color: var(--ks-text);
    font: inherit;
    font-size: 13px;

    &::placeholder {
      color: var(--ks-text-3);
    }
  }

  kbd {
    font-family: var(--ks-mono);
    font-size: 11px;
    color: var(--ks-text-3);
    border: 1px solid var(--ks-border-strong);
    border-radius: 4px;
    padding: 1px 5px;
  }
}

.ks-global-search__icon {
  color: var(--ks-text-3);
}

.ks-hdrbtn {
  color: var(--ks-text-2);
  font-size: 13px;
  font-weight: 500;
}

.ks-user .q-btn__content {
  gap: 8px;
}

.ks-avatar {
  width: 26px;
  height: 26px;
  border-radius: 50%;
  display: inline-grid;
  place-items: center;
  font-size: 12px;
  font-weight: 700;
  color: var(--ks-text);
  background: var(--ks-border-strong);
}

.ks-range {
  border: 1px solid var(--ks-border-strong);
  border-radius: var(--ks-radius);
  background: var(--ks-panel);

  flex-shrink: 0;

  .q-btn {
    padding: 0 10px;
    min-height: 30px;
    font-size: 13px;
    color: var(--ks-text-2);
    white-space: nowrap;
  }

  .q-btn__content {
    flex-wrap: nowrap;
    white-space: nowrap;
  }
}

.q-btn.ks-mobile-search,
.q-select.ks-range-select {
  display: none;
}

.ks-range-select {
  width: 84px;
}

.ks-drawer.q-drawer,
.q-drawer.ks-drawer {
  background: var(--ks-shell);
  border-right: 1px solid var(--ks-border);
}

.ks-drawer__inner {
  display: flex;
  flex-direction: column;
  min-height: 100%;
  padding: 12px 0;
}

.ks-navgroup + .ks-navgroup {
  margin-top: 16px;
}

.ks-navgroup__title {
  padding: 0 20px 6px;
  font-size: 12px;
  font-weight: 600;
  color: var(--ks-text-3);
}

.ks-drawer__status {
  margin-top: auto;
  padding: 12px 20px 4px;
  border-top: 1px solid var(--ks-border);
  font-size: 12px;
  line-height: 20px;
}

.ks-status-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.ks-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}

.ks-dot--ok {
  background: var(--ks-chart-low);
}

.ks-dot--warn {
  background: var(--ks-chart-medium);
}

.ks-dot--crit {
  background: var(--ks-chart-critical);
}

@media (max-width: 1100px) {
  .ks-crumbs,
  .ks-user__name {
    display: none;
  }
}

@media (max-width: 480px) {
  .ks-brand .ks-logo__word {
    display: none;
  }
}

@media (max-width: 700px) {
  .ks-global-search,
  .q-btn-toggle.ks-range,
  .q-btn.ks-hdrbtn:not(.ks-user),
  .q-btn-dropdown.ks-hdrbtn:not(.ks-user) {
    display: none;
  }
  .q-btn.ks-mobile-search {
    display: inline-flex;
  }
  .q-select.ks-range-select {
    display: inline-flex;
  }
  .ks-brand {
    margin-right: auto;
  }
}
</style>
