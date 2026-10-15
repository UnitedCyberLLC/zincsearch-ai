<template>
  <div class="col column q-my-md q-ml-md">
    <div class="search-list">
      <q-table
        ref="searchTable"
        v-model:expanded="searchResult._source"
        data-cy="search-result-area"
        :rows="searchResult"
        :columns="resultColumns"
        :loading="searchLoading"
        :pagination="pagination"
        wrap-cells
        :title="t('search.searchResult')"
        row-key="_id"
      >
        <template #top>
          <div class="ks-charts" data-cy="discover-charts">
            <div class="ks-charts__main chart">
              <div class="ks-charts__tools">
                <q-btn-toggle
                  v-model="chartType"
                  dense
                  no-caps
                  unelevated
                  toggle-color="primary"
                  :options="chartTypeOptions"
                  :aria-label="t('ks.discover.chartType')"
                  data-cy="chart-type"
                  @update:model-value="applyChartType"
                />
              </div>
              <apexchart
                ref="chartHistogram"
                width="100%"
                :height="chartHeight"
                type="bar"
                :options="chartOptions"
                :series="chartOptions.series"
              ></apexchart>
            </div>
            <div class="ks-charts__top" data-cy="top-values">
              <q-select
                v-model="topField"
                dense
                outlined
                :options="knownFields"
                :label="t('ks.discover.topValues')"
                :aria-label="t('ks.discover.topValues')"
              />
              <apexchart v-if="topSeries.length" type="donut" :height="chartHeight" :options="topOptions" :series="topSeries"></apexchart>
              <p v-else class="ks-muted">{{ t("ks.discover.noTop") }}</p>
              <p class="ks-muted ks-charts__note">{{ t("ks.discover.topNote", { n: searchResult.length }) }}</p>
            </div>
          </div>
        </template>

        <template #header="props">
          <q-tr :props="props">
            <q-th auto-width />
            <q-th v-for="col in props.cols" :key="col.name" :props="props">
              {{ col.label }}
            </q-th>
          </q-tr>
        </template>

        <template #body="props">
          <q-tr :props="props">
            <q-td width="30">
              <q-btn
                size="sm"
                flat
                round
                dense
                :icon="props.expand ? 'remove' : 'add'"
                @click="props.expand = !props.expand"
              />
            </q-td>
            <template v-for="col in props.cols" :key="col.name" :props="props">
              <q-td v-if="col.name == '@timestamp'" width="238">
                <span v-text="col.value"></span>
              </q-td>
              <q-td v-else-if="col.name == '_source'">
                <div class="truncate-lines ks-doc">
                  <span
                    v-for="pair in docPairs(props.row)"
                    :key="pair[0]"
                    class="ks-doc__pair"
                  >
                    <span class="ks-doc__key">{{ pair[0] }}:</span>
                    <high-light
                      :truncate="true"
                      :content="pair[1]"
                      :query-string="queryString"
                    ></high-light>
                  </span>
                </div>
              </q-td>
              <q-td v-else>
                <div class="truncate-lines">
                  <high-light
                    :truncate="true"
                    :content="col.value + ''"
                    :query-string="queryString"
                  ></high-light>
                </div>
              </q-td>
            </template>
          </q-tr>
          <q-tr v-show="props.expand" :props="props">
            <q-td colspan="100%">
              <pre class="expanded">
                 <high-light
                   :content="JSON.stringify(props.row, null, 2)"
                   :query-string="queryString"
                 ></high-light>
              </pre>
            </q-td>
          </q-tr>
        </template>

        <template #bottom="scope">
          <div class="q-table__control full-width row justify-between">
            <div class="max-result">
              <q-input
                v-model="maxRecordToReturn"
                :label="t('search.maxRecords')"
                dense
                filled
                square
                type="search"
                class="search-field"
              />
            </div>
            <div class="q-table__control">
              <span class="q-table__bottom-item">Records per page:</span>
              <q-select
                v-model="pagination.rowsPerPage"
                borderless
                :options="perPageOptions"
                @update:modelValue="changePagination"
              />

              <span class="q-table__bottom-item"
                >{{
                  (scope.pagination.page - 1) * scope.pagination.rowsPerPage +
                  1
                }}-{{ scope.pagination.page * scope.pagination.rowsPerPage }} of
                {{ resultTotal }}</span
              >
              <q-btn
                icon="first_page"
                color="grey-8"
                size="sm"
                round
                dense
                flat
                :disable="scope.isFirstPage"
                @click="scope.firstPage"
              />
              <q-btn
                icon="chevron_left"
                color="grey-8"
                size="sm"
                round
                dense
                flat
                :disable="scope.isFirstPage"
                @click="scope.prevPage"
              />
              <q-btn
                icon="chevron_right"
                color="grey-8"
                size="sm"
                round
                dense
                flat
                :disable="scope.isLastPage"
                @click="scope.nextPage"
              />
              <q-btn
                icon="last_page"
                color="grey-8"
                size="sm"
                round
                dense
                flat
                :disable="scope.isLastPage"
                @click="scope.lastPage"
              />
            </div>
          </div>
        </template>
      </q-table>
    </div>
  </div>
</template>

<script>
import { computed, defineComponent, nextTick, ref } from "vue";
import { date, useQuasar } from "quasar";
import { useI18n } from "vue-i18n";

import searchService from "../../services/search";
import HighLight from "../HighLight.vue";
import { byString, deepKeys } from "../../utils/json";
import { PALETTES, settings } from "../../composables/useSettings";
import { escapeLabel } from "../../utils/escape";

export default defineComponent({
  name: "SearchResult",
  components: {
    HighLight,
  },
  props: {
    data: {
      type: Object,
      default: () => ({}),
    },
  },
  emits: ["updated:fields"],
  setup(props, { emit }) {
    // Accessing nested JavaScript objects and arrays by string path
    // https://stackoverflow.com/questions/6491463/accessing-nested-javascript-objects-and-arrays-by-string-path
    const { t } = useI18n();

    // Flatten a hit's _source into field/value pairs for the document column.
    const docPairs = (row) => {
      const src = row && row._source ? row._source : {};
      return deepKeys(src)
        .filter((k) => k !== "@timestamp")
        .map((k) => {
          const v = byString(src, k);
          return [k, typeof v === "object" ? JSON.stringify(v) : String(v)];
        });
    };

    const defaultColumns = () => {
      return [
        {
          name: "@timestamp",
          // All console surfaces show UTC, matching the stored timestamps.
          field: (row) =>
            new Date(row["@timestamp"]).toISOString().replace("T", " ").replace("Z", " UTC"),
          label: t("search.timestamp"),
          align: "left",
          sortable: true,
        },
        {
          name: "_source",
          field: (row) =>
            docPairs(row)
              .map(([k, v]) => `${k}: ${v}`)
              .join("  "),
          label: "_source",
          align: "left",
          sortable: true,
        },
      ];
    };

    const searchTable = ref(null);
    const searchResult = ref([]);
    const resultCount = ref("");
    const resultTotal = ref(0);
    const resultColumns = ref(defaultColumns());
    const queryString = ref("");

    // get the normalized date and time from the dateVal object
    const getDateConsumableDateTime = function (dateVal) {
      if (dateVal.tab == "relative") {
        var period = "";
        var periodValue = 0;

        // quasar does not support arithmetic on weeks. convert to days.
        if (dateVal.selectedRelativePeriod.toLowerCase() == "weeks") {
          period = "days";
          periodValue = dateVal.selectedRelativeValue * 7;
        } else {
          period = dateVal.selectedRelativePeriod.toLowerCase();
          periodValue = dateVal.selectedRelativeValue;
        }
        var subtractObject = '{"' + period + '":' + periodValue + "}";

        var endTimeStamp = new Date();
        var startTimeStamp = date.subtractFromDate(
          endTimeStamp,
          JSON.parse(subtractObject)
        );

        return {
          start_time: startTimeStamp,
          end_time: endTimeStamp,
        };
      } else {
        var start, end;

        if (dateVal.startDate == "" && dateVal.startTime == "") {
          start = new Date();
        } else {
          start = new Date(dateVal.startDate + " " + dateVal.startTime);
        }

        if (dateVal.endDate == "" && dateVal.endTime == "") {
          end = new Date();
        } else {
          end = new Date(dateVal.endDate + " " + dateVal.endTime);
        }

        var rVal = {
          start_time: start,
          end_time: end,
        };
        return rVal;
      }
    };

    // whether enable histogram or not
    const chartKeyFormat = ref("HH:mm:ss");
    const chartHistogram = ref(null);
    const $q = useQuasar();
    const chartTheme = () => {
      const dark = $q.dark.isActive;
      return {
        chart: {
          foreColor: dark ? "#a9b3c1" : "#4f5b6d",
          fontFamily: "Open Sans Variable, Open Sans, sans-serif",
        },
        grid: { borderColor: dark ? "#2a2f38" : "#dfe3e9" },
        title: { style: { color: dark ? "#e3e8ef" : "#1b2230", fontWeight: 600 } },
        tooltip: { theme: dark ? "dark" : "light" },
      };
    };
    // Chart type and colours default from Settings; the toggle above the chart changes the type for this view only.
    const chartType = ref(settings.charts.discoverType);
    const chartTypeOptions = ["bar", "line", "area", "step"].map((v) => ({ value: v, label: t(`ks.settings.type.${v}`) }));
    const chartHeight = computed(() => (settings.charts.height === "compact" ? 130 : 170));
    const typeParts = (type) => ({
      chart: { type: type === "bar" ? "bar" : type === "area" ? "area" : "line" },
      stroke: { curve: type === "step" ? "stepline" : "smooth", width: type === "bar" ? 0 : 2 },
      fill: { opacity: type === "area" ? 0.35 : 1 },
    });
    const applyChartType = (type) => {
      if (chartHistogram.value) {
        chartHistogram.value.updateOptions({ ...typeParts(type), colors: [PALETTES[settings.charts.palette][4]] });
      }
    };

    // The top-values chart counts one field over the rows that were loaded (up to 100), not over every hit.
    const knownFields = ref(["level", "kubernetes.namespace_name", "kubernetes.pod_name", "kubernetes.container_name", "stream"]);
    const topField = ref("kubernetes.namespace_name");
    const topCounts = computed(() => {
      const counts = new Map();
      for (const row of searchResult.value || []) {
        const v = byString(row._source, topField.value);
        if (v !== undefined && v !== null && typeof v !== "object") counts.set(String(v), (counts.get(String(v)) || 0) + 1);
      }
      return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
    });
    const topSeries = computed(() => topCounts.value.map((e) => e[1]));
    const topOptions = computed(() => ({
      chart: { background: "transparent", ...chartTheme().chart },
      labels: topCounts.value.map((e) => escapeLabel(e[0])), // log values reach the chart as HTML: escape them
      colors: [...PALETTES[settings.charts.palette], "#6b7686", "#a9b3c1", "#4c9dff"],
      legend: { position: "right", fontSize: "11px" },
      dataLabels: { enabled: settings.charts.labels },
      stroke: { width: 0 },
      tooltip: chartTheme().tooltip,
      theme: { mode: $q.dark.isActive ? "dark" : "light" },
    }));

    const theme0 = chartTheme();
    const chartOptions = {
      chart: {
        id: "search-summary",
        background: "transparent",
        ...theme0.chart,
        toolbar: {
          show: true,
        },
      },
      grid: {
        ...theme0.grid,
        strokeDashArray: 0,
        padding: { right: 24 },
      },
      tooltip: theme0.tooltip,
      colors: [PALETTES[settings.charts.palette][4]],
      ...typeParts(chartType.value),
      series: [],
      xaxis: {
        type: "numeric",
        labels: {
          show: false,
          rotateAlways: false,
          rotate: 0,
          hideOverlappingLabels: true,
        },
      },
      dataLabels: {
        enabled: settings.charts.labels,
      },
      plotOptions: {
        bar: {
          columnWidth: "90%",
        },
      },
      title: {
        text: "",
      },
      noData: {
        text: "No data available",
      },
    };

    const buildSearch = (queryData) => {
      var req = {
        query: {
          bool: {
            must: [],
          },
        },
        sort: ["-@timestamp"],
        from: 0,
        size: parseInt(maxRecordToReturn.value, 10),
      };

      var timestamps = getDateConsumableDateTime(queryData.time);
      if (timestamps.start_time || timestamps.end_time) {
        if (queryData.time.selectedFullTime) {
          chartKeyFormat.value = "HH:mm:ss";
          req.aggs = {
            histogram: {
              auto_date_histogram: {
                field: "@timestamp",
                buckets: 100,
              },
            },
          };
        } else {
          req.query.bool.must.push({
            range: {
              "@timestamp": {
                gte: timestamps.start_time.toISOString(),
                lt: timestamps.end_time.toISOString(),
                format: "2006-01-02T15:04:05Z07:00",
              },
            },
          });

          req.aggs = {
            histogram: {
              date_histogram: {
                field: "@timestamp",
                calendar_interval: "1s",
              },
            },
          };

          if (timestamps.end_time - timestamps.start_time >= 1000 * 60 * 5) {
            req.aggs.histogram.date_histogram.calendar_interval = "";
            req.aggs.histogram.date_histogram.fixed_interval = "5s";
            chartKeyFormat.value = "HH:mm:ss";
          }
          if (timestamps.end_time - timestamps.start_time >= 1000 * 60 * 10) {
            req.aggs.histogram.date_histogram.calendar_interval = "";
            req.aggs.histogram.date_histogram.fixed_interval = "10s";
            chartKeyFormat.value = "HH:mm:ss";
          }
          if (timestamps.end_time - timestamps.start_time >= 1000 * 60 * 30) {
            req.aggs.histogram.date_histogram.calendar_interval = "";
            req.aggs.histogram.date_histogram.fixed_interval = "30s";
            chartKeyFormat.value = "HH:mm:ss";
          }
          if (timestamps.end_time - timestamps.start_time >= 1000 * 60 * 60) {
            req.aggs.histogram.date_histogram.calendar_interval = "1m";
            req.aggs.histogram.date_histogram.fixed_interval = "";
            chartKeyFormat.value = "HH:mm";
          }
          if (timestamps.end_time - timestamps.start_time >= 1000 * 3600 * 3) {
            req.aggs.histogram.date_histogram.calendar_interval = "";
            req.aggs.histogram.date_histogram.fixed_interval = "5m";
            chartKeyFormat.value = "MM-DD HH:mm";
          }
          if (timestamps.end_time - timestamps.start_time >= 1000 * 3600 * 24) {
            req.aggs.histogram.date_histogram.calendar_interval = "1h";
            req.aggs.histogram.date_histogram.fixed_interval = "";
            chartKeyFormat.value = "MM-DD HH:mm";
          }
          if (timestamps.end_time - timestamps.start_time >= 1000 * 86400 * 7) {
            req.aggs.histogram.date_histogram.calendar_interval = "1d";
            req.aggs.histogram.date_histogram.fixed_interval = "";
            chartKeyFormat.value = "YYYY-MM-DD";
          }
        }
      }

      if (queryData.query == "") {
        req.query.bool.must.push({
          match_all: {},
        });
        return req;
      }

      req.query.bool.must.push({
        query_string: {
          query: queryData.query,
        },
      });

      return req;
    };

    const maxRecordToReturn = ref(100);
    const selectedPerPage = ref("20");
    const perPageOptions = [
      { label: "5", value: 5 },
      { label: "10", value: 10 },
      { label: "20", value: 20 },
      { label: "50", value: 50 },
      { label: "100", value: 100 },
      { label: "All", value: 0 },
    ];
    const pagination = ref({
      rowsPerPage: 20,
    });
    const changePagination = (val) => {
      selectedPerPage.value = val.label;
      pagination.value.rowsPerPage = val.value;
      searchTable.value.setPagination(pagination.value);
    };

    let lastIndexName = "";
    const searchLoading = ref(false);
    const searchData = (indexData, queryData) => {
      if (searchLoading.value) {
        return false;
      }
      searchLoading.value = true;
      try {
        const query = buildSearch(queryData);

        if (!indexData.name) {
          indexData.name = "";
        }

        queryString.value = queryData.query;
        searchService
          .search({ index: indexData.name, query: query })
          .then((res) => {
            if (lastIndexName != "" && lastIndexName != indexData.name) {
              resetColumns(indexData);
            }
            lastIndexName = indexData.name;

            var results = [];
            if (res.data.hits.hits) {
              results = res.data.hits.hits;
              // update index fields
              let fields = {};
              results.forEach((row) => {
                let keys = deepKeys(row._source);
                for (let i in keys) {
                  fields[keys[i]] = {};
                }
              });
              emit("updated:fields", Object.keys(fields));
              knownFields.value = [...new Set([...Object.keys(fields), "level", "kubernetes.namespace_name"])].filter((f) => !f.startsWith("@")).sort();
            }

            nextTick(() => {
              searchResult.value = results;
              resultTotal.value = results.length;
              resultCount.value =
                "Found " +
                res.data.hits.total.value.toLocaleString() +
                " hits in " +
                res.data.took +
                " ms";
              searchLoading.value = false;

              // rerender the chart
              nextTick(() => {
                if (!res.data.aggregations) {
                  console.log("res.data.aggregations is null");
                  return;
                }
                const interval = res.data.aggregations.histogram["interval"];
                if (interval) {
                  if (interval.includes("s")) {
                    chartKeyFormat.value = "HH:mm:ss";
                  } else if (interval.includes("m")) {
                    chartKeyFormat.value = "HH:mm";
                  } else if (interval.includes("h")) {
                    chartKeyFormat.value = "MM-DD HH:mm";
                  } else if (interval.includes("d")) {
                    chartKeyFormat.value = "YYYY-MM-DD";
                  }
                }
                const theme = chartTheme();
                chartHistogram.value.updateOptions({
                  chart: theme.chart,
                  grid: theme.grid,
                  tooltip: theme.tooltip,
                  title: {
                    text: resultCount.value,
                    style: theme.title.style,
                  },
                  xaxis: {
                    type: "numeric",
                    labels: {
                      show: res.data.hits.total.value > 0 ? true : false,
                    },
                  },
                  series: [
                    {
                      name: "Count",
                      data: res.data.aggregations.histogram.buckets.map(
                        (bucket) => {
                          return {
                            x: date.formatDate(
                              bucket.key,
                              chartKeyFormat.value
                            ),
                            y: parseInt(bucket.doc_count, 10),
                          };
                        }
                      ),
                    },
                  ],
                });
              });
            });
          })
          .catch((err) => {
            // handle the errors so as to continue using the applications
            console.log(err.message);
            searchLoading.value = false;
          });
      } catch (e) {
        console.log(e.message);
        searchLoading.value = false;
      }
    };

    const resetColumns = (indexData) => {
      resultColumns.value = defaultColumns();
      if (indexData.columns.length == 0) {
        return;
      }

      // remove _source column
      resultColumns.value.splice(1);

      // add all the selected fields one by one
      for (let i = 0; i < indexData.columns.length; i++) {
        let newCol = {
          name: indexData.columns[i],
          label: indexData.columns[i],
          field: (row) => {
            if (["_id", "_index", "_score"].includes(indexData.columns[i])) {
              return row[indexData.columns[i]];
            } else {
              return byString(row._source, indexData.columns[i]);
            }
          },
          align: "left",
          sortable: true,
        };

        resultColumns.value.push(newCol);
      }
    };

    return {
      chartType,
      chartTypeOptions,
      chartHeight,
      applyChartType,
      knownFields,
      topField,
      topSeries,
      topOptions,
      t,
      searchTable,
      searchData,
      resetColumns,
      resultColumns,
      docPairs,
      searchResult,
      resultTotal,
      resultCount,
      searchLoading,
      selectedPerPage,
      maxRecordToReturn,
      perPageOptions,
      pagination,
      changePagination,
      chartHistogram,
      chartOptions,
      queryString,
    };
  },
});
</script>

<style lang="scss">
.max-result {
  width: 170px;
}
.truncate-lines {
  display: -webkit-box;
  line-clamp: 5;
  -webkit-line-clamp: 5;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.search-list {
  width: 100%;
  .chart {
    width: 100%;
    border-bottom: 1px solid var(--ks-border);
  }
  .q-table__top {
    padding: 5px 0 0 0;
  }
  .q-table thead tr,
  .q-table tbody td {
    height: 38px;
    padding: 6px 12px;
  }
  .q-table__bottom {
    width: 100%;
  }
  .q-table__bottom {
    min-height: 40px;
    padding-top: 0;
    padding-bottom: 0;
  }
  .q-td {
    overflow-wrap: anywhere;
    word-break: normal;
    white-space: pre-wrap;
    .expanded {
      margin: 0;
      white-space: pre-wrap;
      word-wrap: break-word;
      word-break: break-all;
    }
  }
  .ks-doc {
    white-space: normal;
    line-height: 22px;
  }
  .ks-doc__pair {
    margin-right: 12px;
  }
  .ks-doc__key {
    font-weight: 600;
    color: var(--ks-text-2);
    margin-right: 4px;
  }
  .highlight {
    background-color: rgba(227, 179, 65, 0.35);
    color: inherit;
    border-radius: 2px;
  }
}
</style>

<style lang="scss">
.ks-charts { display: grid; grid-template-columns: minmax(0, 2fr) minmax(220px, 1fr); gap: 16px; width: 100%; }
.ks-charts__tools { display: flex; justify-content: flex-end; margin-bottom: 4px; }
.ks-charts__top { min-width: 0; }
.ks-charts__note { font-size: 11px; margin: 4px 0 0; }
@media (max-width: 900px) { .ks-charts { grid-template-columns: 1fr; } }
</style>
