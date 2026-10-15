<template>
  <component :is="tree" v-if="tree" />
  <p v-else class="ks-chat-p">{{ fallback }}</p>
</template>

<script lang="ts">
import { createParser, type ElementNode } from "@openuidev/lang-core";
import { computed, defineComponent, h, type VNode } from "vue";
import { library } from "./library";

// Renders an OpenUI Lang program with the allowlisted components of library.ts. A program that names an unknown
// component, passes the wrong kind of value or has no root is not rendered at all; the plain `fallback` text is shown.

const parser = createParser(library.toJSONSchema(), "Stack");

const isNode = (v: unknown): v is ElementNode => !!v && typeof v === "object" && (v as ElementNode).type === "element";

function renderValue(v: unknown): VNode | string | null {
  if (isNode(v)) return renderNode(v);
  if (typeof v === "string") return v;
  return null;
}

function renderNode(node: ElementNode): VNode {
  const def = library.components[node.typeName];
  if (node.typeName === "Stack") {
    const kids = (Array.isArray(node.props.children) ? node.props.children : []) as unknown[];
    return h("div", { class: "ks-chat-stack" }, kids.map((k) => renderValue(k)));
  }
  return h(def.component as never, node.props as never);
}

export function parseProgram(program: string) {
  return parser.parse(program);
}

export default defineComponent({
  name: "OpenUiRender",
  props: { program: { type: String, required: true }, fallback: { type: String, default: "" } },
  setup(p) {
    const tree = computed(() => {
      const r = parser.parse(p.program);
      if (!r.root || r.meta.errors.length || r.meta.unresolved.length) return null;
      return () => renderNode(r.root as ElementNode);
    });
    return { tree };
  },
});
</script>
