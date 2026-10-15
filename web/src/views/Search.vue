<template>
  <q-page class="ks-page ks-discover">
    <header class="ks-pagehead">
      <h1 class="ks-page-title">{{ t("ks.discover.title") }}</h1>
    </header>
    <section class="ks-panel ks-discover__bar">
      <search-bar
        ref="searchBar"
        :follow-global-range="rangeLabel"
        :data="queryData"
        @updated="queryUpdated"
        @refresh="searchData"
      />
    </section>
    <div class="ks-discover__body">
      <aside class="ks-panel ks-discover__fields">
        <index-list
          ref="indexListRef"
          :data="indexData"
          @updated="indexUpdated"
        />
      </aside>
      <section class="ks-panel ks-discover__results">
        <search-result
          ref="searchResultRef"
          @updated:fields="updateIndexFields"
        />
      </section>
    </div>
  </q-page>
</template>

<script>
import { computed, defineComponent, onActivated, ref, watch } from "vue";
import { useStore } from "vuex";
import { useI18n } from "vue-i18n";
import { relativeFor, TIME_RANGES } from "../utils/timeRange";
import { useRoute } from "vue-router";

import SearchBar from "../components/search/SearchBar.vue";
import IndexList from "../components/search/IndexList.vue";
import SearchResult from "../components/search/SearchResult.vue";

export default defineComponent({
  name: "PageSearch",
  components: {
    SearchBar,
    IndexList,
    SearchResult,
  },

  setup() {
    const route = useRoute();
    const store = useStore();
    const { t } = useI18n();
    const initialRange = relativeFor(store?.state?.timeRange || "6h");
    // A query handed over from the global search box or an alert's evidence
    // link; applied once an index is selected.
    const routeQuery = () => (route?.query?.q ? String(route.query.q) : "");
    const pendingQuery = ref(routeQuery());
    const indexData = ref({
      name: "",
      columns: [],
    });
    const queryData = ref({
      query: "",
      time: {
        tab: "relative",
        startDate: "",
        startTime: "",
        endDate: "",
        endTime: "",
        selectedRelativePeriod: initialRange.period,
        selectedRelativeValue: initialRange.amount,
        selectedFullTime: false,
      },
    });

    const searchBar = ref(null);
    const indexListRef = ref(null);
    const searchResultRef = ref(null);
    const searchData = () => {
      searchResultRef.value.searchData(indexData.value, queryData.value);
    };

    const resetColumns = () => {
      searchResultRef.value.resetColumns(indexData.value);
    };

    const indexUpdated = ({ name, columns }) => {
      if (indexData.value.name != name) {
        indexData.value.name = name;
        indexData.value.columns = columns;
        queryData.value.query = pendingQuery.value;
        searchBar.value.setSearchQuery(pendingQuery.value);
        pendingQuery.value = "";
        searchData();
      } else {
        indexData.value.columns = columns;
        resetColumns();
      }
    };

    const queryUpdated = ({ query, time }) => {
      queryData.value.query = query;
      queryData.value.time = time;
      searchData();
    };

    const rangeLabel = computed(() => {
      const r = TIME_RANGES.find((x) => x.value === store?.state?.timeRange);
      return r ? t("ks.discover.following", { range: r.label }) : "";
    });

    const applyGlobalRange = (key) => {
      const r = relativeFor(key);
      queryData.value.time.tab = "relative";
      queryData.value.time.selectedRelativePeriod = r.period;
      queryData.value.time.selectedRelativeValue = r.amount;
      searchBar.value?.setRelativeRange(r.period, r.amount);
    };

    if (store) {
      watch(
        () => store.state.timeRange,
        (key) => {
          applyGlobalRange(key);
          if (indexData.value.name) searchData();
        }
      );
    }

    onActivated(() => {
      if (store) applyGlobalRange(store.state.timeRange);
      const q = routeQuery();
      if (q && q !== queryData.value.query && indexData.value.name) {
        queryData.value.query = q;
        searchBar.value.setSearchQuery(q);
        searchData();
      } else if (q && !indexData.value.name) {
        pendingQuery.value = q;
      }
      // A link can name the index to open; otherwise start on the log index if there is one.
      const wanted = route?.query?.index ? String(route.query.index) : "";
      if (wanted && indexData.value.name !== wanted) {
        if (q) pendingQuery.value = q;
        indexListRef.value?.selectByName(wanted, true);
      } else if (!indexData.value.name) {
        indexListRef.value?.selectByName("k8s-logs", true);
      }
    });

    const updateIndexFields = (fields) => {
      indexListRef.value.setIndexFields(fields);
    };

    return {
      indexData,
      queryData,
      searchBar,
      t,
      rangeLabel,
      indexListRef,
      searchResultRef,
      searchData,
      indexUpdated,
      queryUpdated,
      updateIndexFields,
    };
  },
});
</script>

<style lang="scss">
.ks-discover__bar {
  padding: 12px 16px;
  margin-bottom: 16px;
}

.ks-discover__body {
  display: grid;
  grid-template-columns: 280px minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}

.ks-discover__fields {
  padding: 0 12px 12px;

  .index-menu {
    width: 100%;
  }

  .q-table__card {
    background: transparent;
    box-shadow: none;
    color: var(--ks-text);
  }
}

.ks-discover__results {
  overflow: hidden;

  .col.column.q-my-md.q-ml-md {
    margin: 0;
  }

  .q-table__card {
    background: transparent;
    box-shadow: none;
    color: var(--ks-text);
  }

  .q-table th {
    font-size: 12px;
    font-weight: 600;
    color: var(--ks-text-3);
  }

  .q-table td,
  .q-table th {
    border-color: var(--ks-border);
  }

  .q-table__top {
    padding: 8px 12px 0;
  }
}

.ks-neutral-btn.q-btn {
  color: var(--ks-text-2);
  border-color: var(--ks-border-strong);
}

@media (max-width: 1000px) {
  .ks-discover__body {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
