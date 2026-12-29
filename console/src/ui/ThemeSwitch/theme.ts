import { useSyncExternalStore } from "react";

import { kept } from "#lib/kept";

/** The theme of the page: tokens.css looks at the attribute, and without it at the system. */
export const theme = kept("theme", ["system", "light", "dark"], "system", (chosen) => {
  if (chosen === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = chosen;
});

const dark = window.matchMedia("(prefers-color-scheme: dark)");
const ofSystem = () => (dark.matches ? "dark" : "light");

function seen() {
  const chosen = theme.now();
  return chosen === "system" ? ofSystem() : chosen;
}

/** The theme that is seen, whoever chose it. */
export const useSeenTheme = () =>
  useSyncExternalStore((listener) => {
    const stop = theme.subscribe(listener);
    dark.addEventListener("change", listener);
    return () => {
      stop();
      dark.removeEventListener("change", listener);
    };
  }, seen);

/** To the other theme. When it is the one of the system, the page goes with the system again. */
export function turnTheme() {
  const other = seen() === "dark" ? "light" : "dark";
  theme.choose(other === ofSystem() ? "system" : other);
}
