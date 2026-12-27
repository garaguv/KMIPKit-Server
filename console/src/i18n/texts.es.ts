import { formats } from "./formats";
import type { en } from "./texts.en";

const { duration } = formats.es;

export const es: typeof en = {
  tryAgainIn: (seconds) => `Se puede volver a intentar en ${duration(seconds)}.`,
};
