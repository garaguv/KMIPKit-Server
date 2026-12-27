import { type Formats, formatsIn } from "#lib/format";

import { catalogue } from "./catalogue";
import type { Language } from "./language";

/** For the texts, which know their language: `const { count } = formats.es`. */
export const formats: Record<Language, Formats> = { en: formatsIn("en"), es: formatsIn("es") };

/** For a component: numbers, dates, sizes and lengths of time in the language of the page. */
export const useFormats = catalogue(formats);
