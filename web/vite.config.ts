import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";
import vue from "@vitejs/plugin-vue";
import { quasar, transformAssetUrls } from "@quasar/vite-plugin";

// https://vitejs.dev/config/
/**
 * @type {import('vite').UserConfig}
 */
const dep = (name: string): string => {
  try {
    return JSON.parse(readFileSync(`node_modules/${name}/package.json`, "utf8")).version;
  } catch {
    return "unknown";
  }
};

export default defineConfig({
  define: {
    __OPENUI_LANG_CORE_VERSION__: JSON.stringify(dep("@openuidev/lang-core")),
    __VUE_I18N_FULL_INSTALL__: true,
    __VUE_I18N_LEGACY_API__: false,
    __INTLIFY_PROD_DEVTOOLS__: false,
  },
  test: {
    coverage: {
      reporter: ["text", "json", "html"],
    },
    environment: "happy-dom",
    setupFiles: ["./src/test/helpers/no-network.ts"],
    cache: false,
    maxConcurrency: 20,
    update: true,
    // testNamePattern: "DateTime",
    // ...
  },

  server: {
    port: 8080,
    // The console is same-origin in production; in development the API paths
    // are proxied so the session cookie works the same way.
    proxy: {
      "/api": "http://localhost:4080",
      "/es": "http://localhost:4080",
      "/version": "http://localhost:4080",
      "/healthz": "http://localhost:4080",
    },
  },
  base: "./",
  plugins: [
    vue({
      template: { transformAssetUrls },
    }),
    quasar({
      // Absolute: the modern Sass API in Vite 6 no longer resolves a path relative to the project root.
      sassVariables: fileURLToPath(new URL("./src/styles/quasar-variables.sass", import.meta.url)),
    }),
  ],
});
