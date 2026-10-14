<template>
  <q-item
    :to="link"
    clickable
    dense
    class="ks-navlink"
    active-class="ks-navlink--active"
  >
    <q-item-section v-if="icon" avatar class="ks-navlink__icon">
      <q-icon :name="icon" size="20px" />
    </q-item-section>

    <q-item-section class="ks-navlink__label">
      {{ title }}
    </q-item-section>

    <q-item-section v-if="badge" side>
      <span class="ks-navlink__badge ks-num">{{ badge }}</span>
    </q-item-section>
  </q-item>
</template>

<script>
import { defineComponent } from "vue";

export default defineComponent({
  name: "MenuLink",
  props: {
    title: {
      type: String,
      required: true,
    },

    caption: {
      type: String,
      default: "",
    },

    link: {
      type: String,
      default: "#",
    },

    icon: {
      type: String,
      default: "",
    },

    badge: {
      type: [String, Number],
      default: "",
    },
  },
});
</script>

<style lang="scss">
.ks-navlink {
  min-height: 36px;
  margin: 1px 8px;
  padding: 0 10px;
  border-radius: var(--ks-radius);
  color: var(--ks-text-2);
  font-weight: 500;
  transition: background-color 150ms ease-out, color 150ms ease-out;

  &:hover {
    color: var(--ks-text);
    background: var(--ks-panel-2);
  }

  .q-focus-helper {
    display: none;
  }
}

.ks-navlink--active {
  color: var(--ks-action);
  background: var(--ks-action-soft);
  font-weight: 600;

  &:hover {
    color: var(--ks-action);
    background: var(--ks-action-soft);
  }
}

.ks-navlink__icon.q-item__section--avatar {
  min-width: 32px;
  padding-right: 0;
  color: inherit;
}

.ks-navlink__badge {
  min-width: 22px;
  height: 20px;
  padding: 0 6px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 12px;
  font-weight: 600;
  color: var(--ks-text);
  background: var(--ks-border);
}
</style>
