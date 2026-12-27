import { formats } from "./formats";

const { duration } = formats.en;

export const en = {
  tryAgainIn: (seconds: number) => `Try again in ${duration(seconds)}.`,
};
