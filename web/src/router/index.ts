import { createRouter, createWebHistory } from "vue-router";
import store from "../store/index.js";
import { uiBase } from "../utils/endpoint";

import About from "../views/About.vue";
import Index from "../views/Index.vue";
import Login from "../views/Login.vue";
import Search from "../views/Search.vue";
import Template from "../views/Template.vue";
import User from "../views/User.vue";
import Role from "../views/Role.vue";
import Overview from "../views/Overview.vue";
import Alerts from "../views/Alerts.vue";
import Findings from "../views/Findings.vue";
import Approvals from "../views/Approvals.vue";
import RiskAcceptance from "../views/RiskAcceptance.vue";
import Inventory from "../views/Inventory.vue";
import Ask from "../views/Ask.vue";
import Tokens from "../views/Tokens.vue";
import Integrations from "../views/Integrations.vue";
import Cli from "../views/Cli.vue";
import ApiDocs from "../views/ApiDocs.vue";
import Settings from "../views/Settings.vue";
import { menuEnabled, menuIdForPath } from "../composables/useSettings";

const routes = [
  {
    path: "/",
    component: () => import("../layouts/MainLayout.vue"),
    children: [
      {
        path: "",
        name: "home",
        redirect: "/overview",
      },
      {
        path: "overview",
        name: "overview",
        component: Overview,
      },
      {
        path: "alerts",
        name: "alerts",
        component: Alerts,
        meta: {
          keepAlive: true,
        },
      },
      {
        path: "security",
        name: "findings",
        component: Findings,
      },
      { path: "findings", redirect: (to: { query: Record<string, unknown> }) => ({ path: "/security", query: to.query as Record<string, string> }) },
      {
        path: "approvals",
        name: "approvals",
        component: Approvals,
      },
      {
        path: "inventory",
        name: "inventory",
        component: Inventory,
      },
      {
        path: "risk-acceptance",
        name: "risk-acceptance",
        component: RiskAcceptance,
      },
      {
        path: "ask",
        name: "ask",
        component: Ask,
      },
      {
        path: "observability",
        name: "observability",
        component: () => import("../views/AgentObservability.vue"),
      },
      {
        path: "integrations",
        name: "integrations",
        component: Integrations,
      },
      {
        path: "api-docs",
        name: "api-docs",
        component: ApiDocs,
      },
      {
        path: "settings",
        name: "settings",
        component: Settings,
      },
      {
        path: "cli",
        name: "cli",
        component: Cli,
      },
      {
        path: "tokens",
        name: "tokens",
        component: Tokens,
      },
      {
        path: "search",
        name: "search",
        component: Search,
        meta: {
          keepAlive: true,
        },
      },
      {
        path: "index",
        name: "index",
        component: Index,
        meta: {
          keepAlive: true,
        },
      },
      {
        path: "template",
        name: "template",
        component: Template,
        meta: {
          keepAlive: true,
        },
      },
      {
        path: "user",
        name: "user",
        component: User,
      },
      {
        path: "role",
        name: "role",
        component: Role,
      },
      {
        path: "about",
        name: "about",
        component: About,
      },
    ],
  },
  {
    path: "/login",
    name: "login",
    component: Login,
  },
  // Always leave this as last one,
  // but you can also remove it
  {
    path: "/:catchAll(.*)*",
    component: () => import("../views/Error404.vue"),
  },
];

const router = createRouter({
  history: createWebHistory(uiBase()),
  routes,
});

router.beforeEach((to: any, from: any, next: any) => {
  var isAuthenticated = store.state.user.isLoggedIn;

  if (to.path !== "/login" && !isAuthenticated) {
    // Remember where the user was headed so login can return them there.
    next({
      path: "/login",
      query: to.fullPath && to.fullPath !== "/" ? { redirect: to.fullPath } : {},
    });
  } else {
    // A panel the user switched off in Settings is not reachable by typing its address either.
    const id = menuIdForPath(to.path);
    if (id && !menuEnabled(id)) next({ path: "/overview" });
    else next();
  }
});

export default router;
