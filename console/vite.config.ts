import { join } from "node:path";

import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

import { mock } from "./scripts/mock.ts";

export default defineConfig({
  plugins: [react(), mock(join(import.meta.dirname, "api", "examples"))],
  build: {
    // The first of each that has light-dark(), <dialog> and :focus-visible: nothing is rewritten for older ones.
    target: ["chrome125", "edge125", "firefox128", "safari18"],
    // The policy of the console allows no data: address and no script inside the page.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    // The licences of what is in the page go with it.
    license: { fileName: "licenses.md" },
  },
  server: { host: "127.0.0.1" },
  // `npm run preview` serves dist/ under the same policy as the server (decision 0100), with the examples.
  preview: {
    host: "127.0.0.1",
    headers: {
      "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Resource-Policy": "same-origin",
    },
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}", "scripts/**/*.test.ts"],
    setupFiles: ["./test/setup.ts"],
    maxWorkers: 2,
    // The style sheets are left out, but the ones that a test reads as a text.
    css: { include: [/\.css\?raw$/] },
    restoreMocks: true,
    unstubGlobals: true,
  },
});
