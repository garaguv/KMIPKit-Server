import { useSyncExternalStore } from "react";

import { kept } from "#lib/kept";

/** The languages of the page, each by its own name. English is the source: what the others say is typed from it. */
export const languages = [
  { value: "en", label: "English" },
  { value: "es", label: "Español" },
] as const;

export type Language = (typeof languages)[number]["value"];

/** The first of the languages of a browser that the page has, whatever its country; English if there is none. */
export function preferred(asked: readonly string[]): Language {
  for (const tag of asked) {
    const found = languages.find(({ value }) => value === tag.split("-")[0]?.toLowerCase());
    if (found !== undefined) return found.value;
  }
  return "en";
}

export const language = kept<Language>(
  "language",
  languages.map(({ value }) => value),
  preferred(navigator.languages),
  (value) => {
    document.documentElement.lang = value;
  },
);

/** The language the page is in. What uses it is drawn again when another is chosen. */
export const useLanguage = () => useSyncExternalStore(language.subscribe, language.now);
