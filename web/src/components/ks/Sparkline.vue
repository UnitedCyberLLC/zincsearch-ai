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
    <polyline :points="points" class="ks-spark__line" :style="{ stroke: color }" />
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

export default defineComponent({
  name: "KsSparkline",
  props: {
    values: { type: Array as PropType<number[]>, required: true },
    color: { type: String, default: "var(--ks-text-2)" },
    width: { type: Number, default: 120 },
    height: { type: Number, default: 32 },
    // Index where the current change began; drawn as a faint onset marker.
    markIndex: { type: Number, default: -1 },
    label: { type: String, default: "" },
  },
  setup(props) {
    const pad = 3;
    const min = computed(() => Math.min(...props.values));
    const max = computed(() => Math.max(...props.values));
    const x = (i: number) =>
      pad + (i * (props.width - pad * 2)) / Math.max(props.values.length - 1, 1);
    const y = (v: number) => {
      const span = max.value - min.value || 1;
      return props.height - pad - ((v - min.value) / span) * (props.height - pad * 2);
    };
    const points = computed(() =>
      props.values.map((v, i) => `${x(i)},${y(v)}`).join(" ")
    );
    return { points, x, y };
  },
});
</script>

<style lang="scss">
.ks-spark {
  display: block;
  overflow: visible;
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
