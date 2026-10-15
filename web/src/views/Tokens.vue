<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.tokens.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.tokens.subtitle") }}</p>
      </div>
      <q-btn unelevated no-caps color="primary" icon="add" :label="t('ks.tokens.create')" @click="openCreate" />
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reload" />

    <section v-if="loaded" class="ks-panel">
      <q-table flat class="ks-table" :rows="tokens" :columns="cols" row-key="id" :pagination="{ rowsPerPage: 25 }" :no-data-label="t('ks.tokens.none')">
        <template #body-cell-scope="props">
          <q-td :props="props"><span class="ks-tag">{{ props.value }}</span></q-td>
        </template>
        <template #body-cell-actions="props">
          <q-td :props="props" class="text-right">
            <q-btn flat dense no-caps color="negative" :label="t('ks.tokens.revoke')" @click="revoke(props.row)" />
          </q-td>
        </template>
      </q-table>
    </section>

    <q-dialog v-model="createOpen" persistent>
      <q-card class="ks-dialog">
        <q-card-section>
          <h2 class="ks-dialog__title">{{ t("ks.tokens.create") }}</h2>
          <q-input v-model="form.name" outlined dense autofocus :label="t('ks.tokens.name')" :hint="t('ks.tokens.nameHint')" maxlength="80" />
          <q-select v-model="form.scope" outlined dense emit-value map-options :options="scopeOptions" :label="t('ks.tokens.scope')" class="q-mt-md" />
          <q-select v-model="form.days" outlined dense emit-value map-options :options="dayOptions" :label="t('ks.tokens.lifetime')" class="q-mt-md" />
        </q-card-section>
        <q-card-actions align="right">
          <q-btn flat no-caps :label="t('ks.approvals.cancel')" @click="createOpen = false" />
          <q-btn unelevated no-caps color="primary" :label="t('ks.tokens.create')" :disable="!form.name.trim()" :loading="saving" @click="create" />
        </q-card-actions>
      </q-card>
    </q-dialog>

    <q-dialog v-model="secretOpen" persistent>
      <q-card class="ks-dialog">
        <q-card-section>
          <h2 class="ks-dialog__title">{{ t("ks.tokens.secretTitle") }}</h2>
          <p>{{ t("ks.tokens.secretNote") }}</p>
          <code class="ks-secret ks-mono" data-cy="token-secret">{{ secret }}</code>
          <p class="ks-muted q-mt-md">{{ t("ks.tokens.cliHint", { server: origin }) }}</p>
        </q-card-section>
        <q-card-actions align="right">
          <q-btn outline no-caps color="primary" :label="copied ? t('ks.tokens.copied') : t('ks.tokens.copy')" @click="copy" />
          <q-btn unelevated no-caps color="primary" :label="t('ks.tokens.done')" @click="closeSecret" />
        </q-card-actions>
      </q-card>
    </q-dialog>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { defineComponent, reactive, ref } from "vue";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { core, type ApiToken } from "../services/core";

export default defineComponent({
  name: "PageTokens",
  components: { KsState },
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();
    const { data: tokens, loading, loaded, error, reload } = useAsync(() => core.tokens(), [] as ApiToken[]);

    const day = (iso?: string) => (iso ? iso.slice(0, 10) : t("ks.tokens.never"));
    const cols: QTableColumn[] = [
      { name: "name", label: t("ks.tokens.name"), field: "name", align: "left", sortable: true },
      { name: "scope", label: t("ks.tokens.scope"), field: "scope", align: "left", sortable: true },
      { name: "created", label: t("ks.tokens.created"), field: "created_at", align: "left", sortable: true, format: day },
      { name: "expires", label: t("ks.tokens.expires"), field: "expires_at", align: "left", sortable: true, format: day },
      { name: "used", label: t("ks.tokens.lastUsed"), field: "last_used_at", align: "left", format: day },
      { name: "actions", label: "", field: "id", align: "right" },
    ];

    const scopeOptions = [
      { label: t("ks.tokens.scopeRead"), value: "read" },
      { label: t("ks.tokens.scopeApprove"), value: "approve" },
      { label: t("ks.tokens.scopeIngest"), value: "ingest" },
    ];
    const dayOptions = [7, 30, 90, 365].map((n) => ({ label: t("ks.tokens.days", { n }), value: n }));

    const createOpen = ref(false);
    const saving = ref(false);
    const form = reactive({ name: "", scope: "read", days: 30 });
    const openCreate = () => {
      form.name = "";
      form.scope = "read";
      form.days = 30;
      createOpen.value = true;
    };

    const secretOpen = ref(false);
    const secret = ref("");
    const copied = ref(false);
    const create = async () => {
      saving.value = true;
      try {
        const r = await core.createToken(form.name.trim(), form.scope, form.days * 24);
        secret.value = r.token;
        createOpen.value = false;
        secretOpen.value = true;
        copied.value = false;
        await reload();
      } catch (e: any) {
        $q.notify({ message: String(e?.response?.data?.error || t("ks.core.failed")).slice(0, 200), color: "negative", position: "bottom-right" });
      } finally {
        saving.value = false;
      }
    };
    const copy = async () => {
      try {
        await navigator.clipboard.writeText(secret.value);
        copied.value = true;
      } catch {
        /* the text is selectable on screen */
      }
    };
    const closeSecret = () => {
      secret.value = ""; // the secret is gone from the page as soon as it is acknowledged
      secretOpen.value = false;
    };

    const revoke = (row: ApiToken) => {
      $q.dialog({
        title: t("ks.tokens.revokeTitle"),
        message: t("ks.tokens.revokeMessage", { name: row.name }),
        cancel: { flat: true, noCaps: true, label: t("ks.approvals.cancel") },
        ok: { unelevated: true, noCaps: true, color: "negative", label: t("ks.tokens.revoke") },
        persistent: true,
      }).onOk(async () => {
        try {
          await core.revokeToken(row.id);
        } finally {
          await reload();
        }
      });
    };

    return { t, tokens, loading, loaded, error, reload, cols, scopeOptions, dayOptions, createOpen, saving, form, openCreate, create, secretOpen, secret, copied, copy, closeSecret, revoke, origin: window.location.origin };
  },
});
</script>

<style lang="scss">
.ks-dialog {
  min-width: min(520px, 92vw);
}

.ks-dialog__title {
  margin: 0 0 16px;
  font-size: 18px;
  font-weight: 700;
}

.ks-secret {
  display: block;
  padding: 10px 12px;
  border: 1px solid var(--ks-border-strong);
  border-radius: var(--ks-radius);
  background: var(--ks-ground);
  word-break: break-all;
  user-select: all;
}
</style>
