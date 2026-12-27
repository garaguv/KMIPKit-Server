// src/features/example/texts.es.ts breaks nothing
import { formats } from "#i18n";

import type { en } from "./texts.en";

const { count } = formats.es;

export const es: typeof en = {
  found: (keys) => count(keys, { one: "clave", other: "claves" }),
  title: "Claves",
};
