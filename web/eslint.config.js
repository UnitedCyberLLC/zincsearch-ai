// Flat config (ESLint 9). Same rules as the former .eslintrc.js: the Vue 3 recommended set, Prettier's own
// formatting rules switched off, and Prettier reported as an error.
const vue = require("eslint-plugin-vue");
const prettierPlugin = require("eslint-plugin-prettier");
const prettierConfig = require("eslint-config-prettier");
const tsParser = require("@typescript-eslint/parser");

module.exports = [
  { ignores: ["dist/**", "node_modules/**", "babel.config.js", "eslint.config.js"] },
  ...vue.configs["flat/recommended"],
  { files: ["**/*.ts"], languageOptions: { parser: tsParser } },
  {
    files: ["**/*.{js,ts,vue}"],
    languageOptions: { parserOptions: { parser: tsParser } },
    plugins: { prettier: prettierPlugin },
    rules: { ...prettierConfig.rules, "prettier/prettier": "error" },
  },
];
