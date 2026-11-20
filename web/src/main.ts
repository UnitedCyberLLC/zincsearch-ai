import { createApp, type Plugin } from "vue";
import { Quasar, Dialog, Notify, Dark } from "quasar";
import VueApexCharts from "vue3-apexcharts";

// Import icon libraries
import "@fontsource-variable/open-sans";
import "@quasar/extras/material-icons/material-icons.css";
// import "@quasar/extras/material-icons-outlined/material-icons-outlined.css";
// import "@quasar/extras/material-icons-round/material-icons-round.css";

// Import Quasar css
import "quasar/src/css/index.sass";
import i18n from "./locales";
import App from "./App.vue";
import router from "./router";
import store from "./store";
import authapi from "./services/auth";
import { apiEndpoint } from "./utils/endpoint";

document.documentElement.dataset.theme =
  localStorage.getItem("ks-theme") === "light" ? "light" : "dark";

const myApp = createApp(App);

myApp
  .use(Quasar, {
    plugins: { Dialog, Notify, Dark },
    config: {
      // SOC consoles run on always-on screens; dark is the default and the
      // operator's choice is remembered.
      dark: localStorage.getItem("ks-theme") !== "light",
    },
  })
  .use(i18n);

// vue3-apexcharts 1.4 types its install() with a required argument that Vue 3.5's use() does not accept.
myApp.use(VueApexCharts as unknown as Plugin);

// createApp(App).mount('#app')
// Resolve the API endpoint and restore the login session (an HttpOnly cookie)
// before mounting, so the router guard already knows who is signed in.
store.dispatch("endpoint", apiEndpoint());
authapi
  .session()
  .then((res) => {
    if (res.status === 200 && res.data && res.data.validated) {
      store.dispatch("login", res.data.user);
    }
  })
  .catch(() => {
    // Server unreachable: fall through to the login page.
  })
  .finally(() => {
    myApp.use(store).use(router).mount("#app");
  });
