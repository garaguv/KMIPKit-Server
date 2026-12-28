import js from "@eslint/js";
import jsxA11y from "eslint-plugin-jsx-a11y";
import react from "eslint-plugin-react";
import reactHooks from "eslint-plugin-react-hooks";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

import { folders } from "./eslint.folders.js";

const code = ["src/**/*.{ts,tsx}", "test/**/*.{ts,tsx}", "scripts/**/*.ts", "vite.config.ts"];

export default defineConfig(
  globalIgnores(["dist", "api", "lint-selftest", "src/api/schema.ts"]),
  // A comment turns no rule off: an exception is written in these two files, where it is seen.
  { linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: "error" } },
  js.configs.recommended,
  { files: ["**/*.js"], languageOptions: { globals: { URL: "readonly" } } },
  {
    files: code,
    extends: [tseslint.configs.strictTypeChecked, tseslint.configs.stylisticTypeChecked],
    languageOptions: {
      parserOptions: {
        project: ["./tsconfig.json", "./tsconfig.node.json"],
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      eqeqeq: "error",
      "no-console": "error",
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-script-url": "error",
      "@typescript-eslint/ban-ts-comment": [
        "error",
        { "ts-expect-error": true, "ts-ignore": true, "ts-nocheck": true },
      ],
      "@typescript-eslint/consistent-type-definitions": ["error", "interface"],
      "@typescript-eslint/consistent-type-imports": "error",
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
    },
  },
  { files: ["scripts/**/*.ts"], rules: { "no-console": "off" } },
  {
    files: ["src/**/*.{ts,tsx}", "test/**/*.{ts,tsx}"],
    extends: [
      react.configs.flat.recommended,
      react.configs.flat["jsx-runtime"],
      reactHooks.configs.flat["recommended-latest"],
      jsxA11y.flatConfigs.strict,
    ],
    // The rules on what is global (fetch, eval…) look through these names.
    languageOptions: {
      globals: Object.fromEntries(
        ["window", "self", "document", "navigator", "setTimeout", "setInterval"].map((name) => [
          name,
          "readonly",
        ]),
      ),
    },
    settings: { react: { version: "19.3" } },
    rules: {
      "react/prop-types": "off",
      "react/button-has-type": "error",
      "react/no-danger": ["error", { customComponentNames: ["*"] }],
      "react/no-array-index-key": "error",
      "react-hooks/exhaustive-deps": "error",
      // What scrolls has to be reached by keyboard: a region with a name (src/ui/Table). And after a tab one goes to
      // what it shows.
      "jsx-a11y/no-noninteractive-tabindex": ["error", { tags: [], roles: ["region", "tabpanel"] }],
    },
  },
  folders,
);
