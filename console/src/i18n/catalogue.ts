import { type Language, useLanguage } from "./language";

/** A text, or how one is made with what it is given: `found: (keys: number) => …`. They may be in groups. */
export interface Texts {
  readonly [name: string]: string | ((...given: never[]) => string) | Texts;
}

/** Makes the hook that gives the texts of a folder in the language of the page: `const t = useTexts()`. */
export function catalogue<Source extends Texts>(texts: Record<Language, Source>): () => Source {
  return function useTexts() {
    return texts[useLanguage()];
  };
}

/**
 * The text of something with a stable name: a code, a state, the path of a setting. When the catalogue has
 * none, `otherwise`, which is what the server says of it.
 */
export function byName(
  texts: Readonly<Partial<Record<string, string>>>,
  name: string,
  otherwise: string,
): string {
  return (Object.hasOwn(texts, name) ? texts[name] : undefined) ?? otherwise;
}
