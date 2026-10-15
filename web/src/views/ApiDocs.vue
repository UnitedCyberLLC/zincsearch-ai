<template>
  <q-page class="ks-page ks-apidocs">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.apidocs.title") }}</h1>
        <p class="ks-pagehead__sub"><inline-text :text="doc ? doc.info.description : t('ks.apidocs.subtitle')" /></p>
      </div>
      <div class="ks-apidocs__actions">
        <q-btn outline no-caps color="primary" icon="data_object" href="/api/openapi.json" target="_blank" :label="t('ks.apidocs.openapi')" />
        <q-btn outline no-caps color="primary" icon="description" href="/api/docs.md" target="_blank" :label="t('ks.apidocs.markdown')" />
      </div>
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reload" />

    <div v-if="doc" class="ks-apidocs__layout">
      <nav class="ks-apidocs__toc" :aria-label="t('ks.apidocs.contents')">
        <q-input v-model="filter" dense outlined clearable :placeholder="t('ks.apidocs.filter')" :aria-label="t('ks.apidocs.filter')" class="q-mb-sm" />
        <div v-for="g in groups" :key="g.tag" class="ks-apidocs__tocgroup">
          <a :href="`#tag-${slug(g.tag)}`" class="ks-apidocs__tocgroup-title" @click.prevent="jump(`tag-${slug(g.tag)}`)">{{ g.tag }}</a>
          <ul>
            <li v-for="o in g.ops" :key="o.id"><a :href="`#${o.id}`" @click.prevent="jump(o.id)"><span class="ks-method" :class="`ks-method--${o.method}`">{{ o.method }}</span> <span class="ks-mono">{{ o.path }}</span></a></li>
          </ul>
        </div>
      </nav>

      <div class="ks-apidocs__main">
        <section class="ks-panel ks-apidocs__intro">
          <h2 class="ks-panel__title">{{ t("ks.apidocs.authTitle") }}</h2>
          <ul>
            <li v-for="(s, k) in doc.components.securitySchemes" :key="k"><strong class="ks-mono">{{ k }}</strong>: <inline-text :text="s.description" /></li>
          </ul>
          <p class="ks-muted">{{ t("ks.apidocs.scopeNote") }}</p>
        </section>

        <section v-for="g in groups" :id="`tag-${slug(g.tag)}`" :key="g.tag" class="ks-apidocs__group">
          <h2>{{ g.tag }}</h2>
          <p v-if="g.description" class="ks-muted">{{ g.description }}</p>
          <article v-for="o in g.ops" :id="o.id" :key="o.id" class="ks-panel ks-op" :data-cy="`op-${o.id}`">
            <header class="ks-op__head">
              <span class="ks-method" :class="`ks-method--${o.method}`">{{ o.method }}</span>
              <code class="ks-mono ks-op__path">{{ o.path }}</code>
              <span class="ks-tag" :title="t('ks.apidocs.scopeTitle')">{{ scopeLabel(o.scope) }}</span>
            </header>
            <h3 class="ks-op__summary">{{ o.summary }}</h3>
            <p v-if="o.description" class="ks-op__desc"><inline-text :text="o.description" /></p>

            <template v-if="o.params.length">
              <h4>{{ t("ks.apidocs.parameters") }}</h4>
              <table class="ks-fields"><tbody>
                <tr v-for="p in o.params" :key="p.in + p.name"><td class="ks-mono">{{ p.name }}</td><td class="ks-muted">{{ p.in }}</td><td class="ks-mono">{{ p.type }}<span v-if="p.required"> *</span></td><td>{{ p.description }}</td></tr>
              </tbody></table>
            </template>

            <template v-if="o.bodySchema">
              <h4>{{ t("ks.apidocs.body") }} <span class="ks-mono ks-muted">{{ o.bodyType }}</span></h4>
              <table v-if="o.bodySchema.fields" class="ks-fields"><tbody>
                <tr v-for="f in o.bodySchema.fields" :key="f.name"><td class="ks-mono">{{ f.name }}</td><td class="ks-mono">{{ f.type }}<span v-if="f.required"> *</span></td><td>{{ f.description }}</td></tr>
              </tbody></table>
              <pre v-else-if="o.bodySchema.example" class="ks-code ks-mono">{{ o.bodySchema.example }}</pre>
              <p v-else class="ks-mono">{{ o.bodySchema.type }}</p>
            </template>

            <h4>{{ t("ks.apidocs.responses") }}</h4>
            <ul class="ks-responses">
              <li v-for="r in o.responses" :key="r.code"><span class="ks-mono">{{ r.code }}</span> {{ r.description }}
                <span v-if="r.schema" class="ks-mono ks-muted"> · {{ r.type }} {{ r.schema.type }}</span></li>
            </ul>

            <h4>{{ t("ks.apidocs.example") }}</h4>
            <pre class="ks-code ks-mono" tabindex="0">{{ curl(o, origin) }}</pre>
            <q-btn flat dense no-caps color="primary" icon="content_copy" :label="copied === o.id ? t('ks.integrations.copied') : t('ks.integrations.copy')" @click="copy(o)" />
          </article>
        </section>
      </div>
    </div>
  </q-page>
</template>

<script lang="ts">
import { computed, defineComponent, h, ref } from "vue";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import http from "../services/http";
import { curl, groupByTag, operations, scopeLabel } from "../openapi/model";

// `code` in a description becomes a code span; everything else is text. Never HTML.
const InlineText = defineComponent({
  props: { text: { type: String, default: "" } },
  setup: (p) => () => p.text.split("`").map((part, i) => (i % 2 ? h("code", { class: "ks-mono" }, part) : part)),
});

export default defineComponent({
  name: "PageApiDocs",
  components: { KsState, InlineText },
  setup() {
    const { t } = useI18n();
    const { data: doc, loading, loaded, error, reload } = useAsync(async () => (await http().get("/api/openapi.json")).data as any, null as any);
    const filter = ref("");
    const all = computed(() => (doc.value ? operations(doc.value) : []));
    const groups = computed(() => {
      const f = (filter.value ?? "").toLowerCase().trim();
      const ops = f ? all.value.filter((o) => `${o.method} ${o.path} ${o.summary} ${o.tag}`.toLowerCase().includes(f)) : all.value;
      return groupByTag(doc.value ?? {}, ops);
    });
    const copied = ref("");
    const copy = async (o: { id: string } & Parameters<typeof curl>[0]) => {
      try {
        await navigator.clipboard.writeText(curl(o, window.location.origin));
        copied.value = o.id;
        setTimeout(() => (copied.value = ""), 2000);
      } catch {
        /* the text is selectable on screen */
      }
    };
    const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-");
    const jump = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    return { t, doc, loading, loaded, error, reload, filter, groups, copied, copy, slug, jump, curl, scopeLabel, origin: window.location.origin };
  },
});
</script>

<style lang="scss">
.ks-apidocs__actions { display: flex; gap: 8px; flex: none; flex-wrap: nowrap; .q-btn { white-space: nowrap; } }
.ks-apidocs__layout { display: grid; grid-template-columns: 280px minmax(0, 1fr); gap: 24px; align-items: start; }
.ks-apidocs__toc { position: sticky; top: 64px; max-height: calc(100vh - 80px); overflow: auto; font-size: 12px; }
.ks-apidocs__tocgroup { margin-bottom: 10px; ul { list-style: none; margin: 4px 0 0; padding: 0; } li a { display: block; padding: 2px 0; text-decoration: none; color: var(--ks-text-2); overflow-wrap: anywhere; &:hover { color: var(--ks-action); } } }
.ks-apidocs__tocgroup-title { font-weight: 700; color: var(--ks-text); text-decoration: none; text-transform: uppercase; letter-spacing: 0.04em; font-size: 11px; }
.ks-apidocs__main { min-width: 0; }
.ks-apidocs .ks-code { background: var(--ks-panel-2); border: 1px solid var(--ks-border); border-radius: var(--ks-radius); padding: 10px 12px; margin: 6px 0; overflow-x: auto; max-width: 100%; font-size: 12px; line-height: 1.5; white-space: pre; }
.ks-apidocs__intro { padding: 12px 16px; margin-bottom: 16px; ul { padding-left: 18px; line-height: 22px; } }
.ks-apidocs__group { margin-bottom: 24px; h2 { font-size: 18px; margin: 16px 0 6px; } }
.ks-op { padding: 14px 18px; margin: 12px 0; h4 { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ks-text-3); margin: 14px 0 4px; } }
.ks-op__head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.ks-op__path { overflow-wrap: anywhere; }
.ks-op__summary { margin: 6px 0 2px; font-size: 15px; }
.ks-op__desc { margin: 0; color: var(--ks-text-2); line-height: 1.5; max-width: 80ch; }
.ks-method { font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 4px; border: 1px solid currentColor; }
.ks-method--GET { color: var(--ks-sev-low); } .ks-method--POST { color: var(--ks-action); } .ks-method--PUT, .ks-method--PATCH { color: var(--ks-sev-medium); } .ks-method--DELETE { color: var(--ks-sev-critical); } .ks-method--HEAD { color: var(--ks-text-2); }
.ks-fields { border-collapse: collapse; width: 100%; td { padding: 3px 12px 3px 0; vertical-align: top; border-top: 1px solid var(--ks-border); } }
.ks-responses { margin: 0; padding-left: 18px; line-height: 22px; }
@media (max-width: 900px) { .ks-apidocs__layout { grid-template-columns: 1fr; } .ks-apidocs__toc { position: static; max-height: none; } }
</style>
