import { kept } from "#lib/kept";

/** The theme of the page: tokens.css looks at the attribute, and without it at the system. */
export const theme = kept("theme", ["system", "light", "dark"], "system", (chosen) => {
  if (chosen === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = chosen;
});
