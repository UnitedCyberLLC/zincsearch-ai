<template>
  <q-layout view="hHh lpR fFf">
    <q-page-container>
      <q-page class="ks-login">
        <main class="ks-login__panel">
          <div class="ks-login__brand">
            <ks-logo variant="full" :size="56" :wordmark="false" />
            <h1>{{ t("menu.product") }}</h1>
          </div>
          <p class="ks-login__lede">{{ t("login.lede") }}</p>

          <q-form class="ks-login__form" @submit="onSubmit">
            <q-input
              v-model="id"
              data-cy="login-user-id"
              :label="t('login.userid')"
              outlined
              dense
              autocomplete="username"
              autofocus
            />
            <q-input
              v-model="password"
              data-cy="login-password"
              type="password"
              :label="t('login.password')"
              outlined
              dense
              autocomplete="current-password"
            />
            <q-btn
              data-cy="login-sign-in"
              unelevated
              no-caps
              class="full-width ks-login__submit"
              color="primary"
              type="submit"
              :label="t('login.signIn')"
              :loading="submitting"
            />
          </q-form>
          <p class="ks-login__foot">{{ t("login.foot") }}</p>
        </main>
      </q-page>
    </q-page-container>
  </q-layout>
</template>

<script>
import { defineComponent, ref } from "vue";
import { useStore } from "vuex";
import { useQuasar } from "quasar";
import { useRoute, useRouter } from "vue-router";
import authapi from "../services/auth";
import { safeRedirect } from "../utils/endpoint";
import { useI18n } from "vue-i18n";
import KsLogo from "../components/ks/KsLogo.vue";

export default defineComponent({
  name: "PageLogin",
  components: { KsLogo },

  setup() {
    const store = useStore();
    const router = useRouter();
    const route = useRoute();
    const $q = useQuasar();
    const { t } = useI18n();
    const id = ref("");
    const password = ref("");
    const submitting = ref(false);

    const onSubmit = () => {
      if (id.value == "" || password.value == "") {
        $q.notify({
          position: "top",
          color: "warning",
          textColor: "white",
          icon: "warning",
          message: t("login.missing"),
        });
      } else {
        submitting.value = true;
        // The password is sent once; the server answers with an HttpOnly
        // session cookie and the page keeps no credential at all.
        authapi
          .login({ _id: id.value, password: password.value })
          .then((res) => {
            password.value = "";
            if (res.data.validated) {
              store.dispatch("login", res.data.user);
              router.replace(safeRedirect(route.query.redirect));
            } else {
              $q.notify({
                position: "bottom-right",
                progress: true,
                multiLine: true,
                color: "red-5",
                textColor: "white",
                icon: "warning",
                message: t("login.invalid"),
              });
              store.dispatch("logout");
              submitting.value = false;
            }
          })
          .catch(() => {
            $q.notify({
              position: "bottom-right",
              color: "negative",
              icon: "cloud_off",
              message: t("login.unreachable"),
            });
            submitting.value = false;
          });
      }
    };

    return {
      t,
      id,
      password,
      submitting,
      onSubmit,
    };
  },
});
</script>

<style lang="scss">
.ks-login {
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 24px;
  background: var(--ks-ground);
}

.ks-login__panel {
  width: 100%;
  max-width: 380px;
  padding: 32px;
  background: var(--ks-panel);
  border: 1px solid var(--ks-border);
  border-radius: 8px;
  box-shadow: var(--ks-shadow);
}

.ks-login__brand {
  display: flex;
  align-items: center;
  gap: 10px;

  h1 {
    margin: 0;
    font-size: 20px;
    font-weight: 700;
    line-height: 28px;
  }
}

.ks-login__lede {
  margin: 8px 0 24px;
  color: var(--ks-text-2);
  font-size: 14px;
}

.ks-login__form {
  display: grid;
  gap: 16px;
}

.ks-login__submit {
  height: 40px;
  font-weight: 600;
}

.ks-login__foot {
  margin: 20px 0 0;
  font-size: 12px;
  color: var(--ks-text-3);
}
</style>
