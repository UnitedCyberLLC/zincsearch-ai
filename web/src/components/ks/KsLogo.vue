<template>
  <span
    class="ks-logo"
    :class="[`ks-logo--${variant}`, `ks-logo--${state}`, { 'ks-logo--busy': busy }]"
    :style="{ '--ks-logo-size': `${size}px` }"
    role="img"
    :aria-label="label"
  >
    <transition name="ks-swap" mode="out-in">
      <span v-if="variant === 'full'" key="full" class="ks-logo__art" aria-hidden="true" v-html="emblem"></span>
      <span v-else key="mini" class="ks-logo__art ks-logo__art--mini" aria-hidden="true" v-html="mark"></span>
    </transition>
    <transition name="ks-word">
      <span v-if="variant === 'full' && wordmark" class="ks-logo__word" aria-hidden="true">
        <b>KUBE</b>SEARCH
      </span>
    </transition>
  </span>
</template>

<script lang="ts">
import { defineComponent, type PropType } from "vue";
import emblem from "../../assets/brand/kubesearch-emblem.svg?raw";
import mark from "../../assets/brand/kubesearch-mark.svg?raw";
import type { HealthState } from "../../utils/health";

// "full" is the detailed, animated emblem with the wordmark; "mini" is the
// bold, simplified mark used when space is tight. Only the mini mark is tinted
// by system health.
export default defineComponent({
  name: "KsLogo",
  props: {
    variant: { type: String as PropType<"full" | "mini">, default: "full" },
    state: { type: String as PropType<HealthState>, default: "ok" },
    busy: { type: Boolean, default: false },
    wordmark: { type: Boolean, default: true },
    size: { type: Number, default: 30 },
    label: { type: String, default: "KubeSearch AI" },
  },
  setup() {
    return { emblem, mark };
  },
});
</script>

<style lang="scss">
.ks-logo {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  --km-a: #22d3ee;
  --km-b: #8b5cf6;
  --ks-logo-glow: rgba(34, 211, 238, 0.55);
}

.ks-logo--warn {
  --km-a: #f5a524;
  --km-b: #f5a524;
  --ks-logo-glow: rgba(245, 165, 36, 0.5);
}

.ks-logo--crit {
  --km-a: #f31260;
  --km-b: #f31260;
  --ks-logo-glow: rgba(243, 18, 96, 0.55);
}

.ks-logo__art {
  display: block;
  width: var(--ks-logo-size);
  height: var(--ks-logo-size);
  flex: none;

  svg {
    display: block;
    width: 100%;
    height: 100%;
  }
}

.ks-logo__art--mini {
  filter: drop-shadow(0 0 4px var(--ks-logo-glow));
  transition: filter 0.4s ease;
}

.ks-logo__word {
  font-size: 15px;
  font-weight: 400;
  letter-spacing: 0.06em;
  color: var(--ks-action);
  white-space: nowrap;
  overflow: hidden;

  b {
    font-weight: 800;
    color: var(--ks-text);
  }
}

.ks-swap-enter-active,
.ks-swap-leave-active {
  transition: opacity 0.16s ease, transform 0.16s ease;
}
.ks-swap-enter-from,
.ks-swap-leave-to {
  opacity: 0;
  transform: scale(0.85);
}

.ks-word-enter-active,
.ks-word-leave-active {
  transition: opacity 0.16s ease, max-width 0.2s ease;
  max-width: 140px;
}
.ks-word-enter-from,
.ks-word-leave-to {
  opacity: 0;
  max-width: 0;
}

@media (prefers-reduced-motion: reduce) {
  .ks-swap-enter-active,
  .ks-swap-leave-active,
  .ks-word-enter-active,
  .ks-word-leave-active,
  .ks-logo__art--mini {
    transition: none;
  }
}
</style>
