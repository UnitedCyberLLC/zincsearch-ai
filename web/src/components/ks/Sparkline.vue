<template>
  <svg
    class="ks-spark"
    :viewBox="`0 0 ${width} ${height}`"
    :width="width"
    :height="height"
    role="img"
    :aria-label="label"
    preserveAspectRatio="none"
  >
    <line
      v-if="markIndex >= 0"
      :x1="x(markIndex)"
      :x2="x(markIndex)"
      y1="0"
      :y2="height"
      class="ks-spark__mark"
    />
    <defs v-if="fill">
      <linearGradient :id="gradientId" x1="0" x2="0" y1="0" y2="1">
        <stop offset="0%" :stop-color="color" stop-opacity="0.28" />
        <stop offset="100%" :stop-color="color" stop-opacity="0" />
      </linearGradient>
    </defs>
    <polygon
      v-if="fill"
      :points="areaPoints"
      class="ks-spark__area"
      :fill="`url(#${gradientId})`"
    />
    <polyline
      :points="points"
      class="ks-spark__line"
      :style="{ stroke: color, strokeWidth: strokeWidth }"
    />
    <circle
      :cx="x(values.length - 1)"
      :cy="y(values[values.length - 1])"
      r="2.5"
      :style="{ fill: color }"
    />
  </svg>
</template>

<script lang="ts">
import { computed, defineComponent, PropType } from "vue";

let nextId = 0; // each sparkline needs its own gradient id; ids are global in the page

export default defineComponent({
  name: "KsSparkline",
  props: {
    values: { type: Array as PropType<number[]>, required: true },
    color: { type: String, default: "var(--ks-text-2)" },
    width: { type: Number, default: 120 },
    height: { type: Number, default: 24 },
    // Prefab's Sparkline options: a gradient area under the line, the curve between points, the line thickness.
    fill: { type: Boolean, default: true },
    curve: { type: String as PropType<"linear" | "step">, default: "linear" },
    strokeWidth: { type: Number, default: 1.5 },
    // Index where the current change began; drawn as a faint onset marker.
    markIndex: { type: Number, default: -1 },
    label: { type: String, default: "" },
  },
  setup(props) {
    const pad = 3;
    const min = computed(() => Math.min(...props.values));
    const max = computed(() => Math.max(...props.values));
    const x = (i: number) =>
      pad +
      (i * (props.width - pad * 2)) / Math.max(props.values.length - 1, 1);
    const y = (v: number) => {
      const span = max.value - min.value || 1;
      return (
        props.height - pad - ((v - min.value) / span) * (props.height - pad * 2)
      );
    };
    // "step" holds each value until the next point, which suits counts that change in jumps.
    const path = computed(() => {
      const out: string[] = [];
      props.values.forEach((v, i) => {
        if (props.curve === "step" && i > 0)
          out.push(`${x(i)},${y(props.values[i - 1])}`);
        out.push(`${x(i)},${y(v)}`);
      });
      return out;
    });
    const points = computed(() => path.value.join(" "));
    const areaPoints = computed(() => {
      const base = props.height - pad;
      return `${x(0)},${base} ${points.value} ${x(
        props.values.length - 1
      )},${base}`;
    });
    const gradientId = `ks-spark-fill-${nextId++}`;
    return { points, areaPoints, gradientId, x, y };
  },
});
</script>

<style lang="scss">
.ks-spark {
  display: block;
  overflow: visible;
  // In a flex row the chart gives way to the number beside it instead of running out of its panel.
  flex: 0 1 auto;
  min-width: 0;
  max-width: 100%;
}

.ks-spark__line {
  fill: none;
  stroke-width: 1.5;
  stroke-linejoin: round;
  stroke-linecap: round;
}

.ks-spark__mark {
  stroke: var(--ks-border-strong);
  stroke-dasharray: 2 2;
}
</style>
