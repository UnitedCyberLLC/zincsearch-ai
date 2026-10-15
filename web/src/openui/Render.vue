<template>
  <component :is="tree" v-if="tree" />
  <p v-else class="ks-chat-p">{{ fallback }}</p>
</template>

<script lang="ts">
import {
  createParser,
  createQueryManager,
  createStore,
  evaluate,
  evaluateRoot,
  type ActionPlan,
  type ElementNode,
  type ParseResult,
  type QueryManager,
  type Store,
  type ToolProvider,
} from "@openuidev/lang-core";
import { computed, defineComponent, h, onBeforeUnmount, ref, watch, type PropType, type VNode } from "vue";
import { useRouter } from "vue-router";
import { library } from "./library";
import { toolProvider as defaultTools } from "./tools";

// Renders an OpenUI Lang 1.0 program with the allowlisted components of library.ts, and runs the parts of the language
// that make a program interactive: $state, Query() against an allowlisted tool, and actions. What it refuses:
//  - a program that names an unknown component, passes the wrong kind of value, or has no root: the plain `fallback` shows;
//  - an unknown tool: the query errors and the component shows its default;
//  - an open_url step to anything but one of this app's own paths;
//  - a "continue_conversation" step unless a person clicked: it becomes the user's next, visible, message.

const parser = createParser(library.toJSONSchema(), "Stack");

const isNode = (v: unknown): v is ElementNode => !!v && typeof v === "object" && (v as ElementNode).type === "element";

export const parseProgram = (program: string): ParseResult => parser.parse(program);

/** Only a same-app path may be opened by a program: no scheme, no host, no protocol-relative address, no backslash. */
export const safeAppPath = (u: string): string | null => (/^\/(?!\/)[A-Za-z0-9_\-./?=&%:+*()"~,@!$'#]*$/.test(u) && !u.includes("\\") && u.length <= 500 ? u : null);

export default defineComponent({
  name: "OpenUiRender",
  props: {
    program: { type: String, required: true },
    fallback: { type: String, default: "" },
    tools: { type: Object as PropType<ToolProvider | null>, default: () => defaultTools },
  },
  emits: ["assistant"],
  setup(p, { emit }) {
    const router = useRouter();
    const tick = ref(0);
    const bump = () => (tick.value += 1);

    let store: Store | null = null;
    let qm: QueryManager | null = null;
    let unsubs: (() => void)[] = [];
    let result: ParseResult | null = null;

    const teardown = () => {
      unsubs.forEach((u) => u());
      unsubs = [];
      qm?.dispose();
      store?.dispose();
      store = qm = null;
    };

    const start = (program: string) => {
      teardown();
      const r = parser.parse(program);
      result = !r.root || r.meta.errors.length || r.meta.unresolved.length ? null : r;
      if (!result) return bump();
      store = createStore();
      store.initialize(result.stateDeclarations, {});
      qm = createQueryManager(p.tools ?? null);
      const ctx = { getState: (n: string) => store!.get(n), resolveRef: (n: string) => qm!.getResult(n) };
      const nodes = () =>
        result!.queryStatements.map((q) => ({
          statementId: q.statementId,
          toolName: String(evaluate(q.toolAST, ctx)),
          args: evaluate(q.argsAST, ctx),
          defaults: evaluate(q.defaultsAST, ctx),
          deps: (q.deps ?? []).map((d) => ctx.getState(d)), // lang-core leaves deps out when a query reads no $state
          complete: q.complete,
        }));
      qm.evaluateQueries(nodes());
      unsubs.push(store.subscribe(() => { qm?.evaluateQueries(nodes()); bump(); }), qm.subscribe(bump));
      qm.activate();
      bump();
    };

    watch(() => p.program, start, { immediate: true });
    onBeforeUnmount(teardown);

    const run = (plan: ActionPlan) => {
      for (const step of plan.steps ?? []) {
        if (step.type === "continue_conversation") emit("assistant", String(step.message).slice(0, 500));
        else if (step.type === "open_url") {
          const path = safeAppPath(step.url);
          if (path) router.push(path);
        } else if (step.type === "run") qm?.invalidate([step.statementId]);
        else if (step.type === "reset" && store) for (const t of step.targets) store.set(t, result?.stateDeclarations[t] ?? null);
        // "set" and custom actions are not used by any component here and are ignored.
      }
    };

    const renderValue = (v: unknown): VNode | string | null => (isNode(v) ? renderNode(v) : typeof v === "string" ? v : null);
    const renderNode = (node: ElementNode): VNode => {
      if (node.typeName === "Stack") {
        const kids = (Array.isArray(node.props.children) ? node.props.children : []) as unknown[];
        return h("div", { class: "ks-chat-stack" }, kids.map(renderValue));
      }
      return h(library.components[node.typeName].component as never, { ...node.props, onAct: (plan: ActionPlan) => run(plan) } as never);
    };

    const tree = computed(() => {
      tick.value; // re-evaluate when state or a query result changes
      if (!result || !store || !qm) return null;
      const ctx = { getState: (n: string) => store!.get(n), resolveRef: (n: string) => qm!.getResult(n) };
      const el = evaluateRoot(result, { ctx, library, store });
      return el ? () => renderNode(el) : null;
    });
    return { tree };
  },
});
</script>
