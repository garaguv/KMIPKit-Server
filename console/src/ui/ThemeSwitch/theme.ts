// The one thing the console keeps in the browser.
const key = "theme";

export const themes = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
] as const;
export type Theme = (typeof themes)[number]["value"];

/** The theme that was chosen here before. A browser that keeps nothing has that of the system. */
export function storedTheme(): Theme {
  try {
    const stored = localStorage.getItem(key);
    return themes.find(({ value }) => value === stored)?.value ?? "system";
  } catch {
    return "system";
  }
}

/** Puts a theme on the page: tokens.css looks at the attribute, and without it at the system. */
export function applyTheme(theme: Theme) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}

export function chooseTheme(theme: Theme) {
  applyTheme(theme);
  try {
    localStorage.setItem(key, theme);
  } catch {
    // The browser keeps nothing: it is chosen until the page is closed.
  }
}
