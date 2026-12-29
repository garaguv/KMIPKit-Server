import { inUnits, type NumberKind, type Unit } from "./units";

/** They are written the same in every language, and `Intl` does not know them. */
const binary: Partial<Record<Unit, string>> = { kibibyte: "KiB", mebibyte: "MiB", gibibyte: "GiB" };

/** The forms of a word for the numbers of a language: `one` and `other` in English; Spanish may have `many`. */
export type Forms = { other: string } & Partial<Record<Intl.LDMLPluralRule, string>>;

/** How a language writes what is not a text. */
export function formatsIn(language: string) {
  const numbers = new Intl.NumberFormat(language);
  const plurals = new Intl.PluralRules(language);
  const instants = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "long" });
  const dates = new Intl.DateTimeFormat(language, { dateStyle: "medium" });
  const days = new Intl.DateTimeFormat(language, { dateStyle: "full" });
  const zones = new Intl.DateTimeFormat(language, { timeZoneName: "short" });
  const times = new Intl.DateTimeFormat(language, { timeStyle: "medium" });
  const parts = new Intl.NumberFormat(language, { style: "percent" });
  const lists = new Intl.ListFormat(language);
  // In numbers, and not "yesterday": 30 hours ago may be of another day.
  const relative = new Intl.RelativeTimeFormat(language);
  const justNow = new Intl.RelativeTimeFormat(language, { numeric: "auto" }).format(0, "second");
  const inUnit = (unit: string, maximumFractionDigits: number, short = false) =>
    new Intl.NumberFormat(language, {
      style: "unit",
      unit,
      unitDisplay: short || (unit.endsWith("byte") && unit !== "byte") ? "short" : "long",
      maximumFractionDigits,
    });

  return {
    /** 1200 → "1,200". */
    number: (value: number) => numbers.format(value),

    /** A number and its thing, in the form that goes with it: `count(3, { one: "key", other: "keys" })`. */
    count: (value: number, forms: Forms) =>
      `${numbers.format(value)} ${forms[plurals.select(value)] ?? forms.other}`,

    /** Some words, one after another: "read, use and destroy". */
    list: (words: readonly string[]) => lists.format(words),

    /** A part of the whole, from 0 to 1: 0.37 → "37%". */
    percent: (part: number) => parts.format(part),

    /** Bytes, in the unit that says them best, each a thousand of the one before: 2500000 → "2.5 MB". */
    size: (bytes: number) => {
      const units = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"];
      const step = Math.min(
        units.length - 1,
        Math.max(0, Math.floor(Math.log10(Math.max(1, bytes)) / 3)),
      );
      return inUnit(units[step] ?? "byte", 1).format(bytes / 1000 ** step);
    },

    /** Seconds, in the one unit that says them best: "2.5 milliseconds", "45 seconds", "8 hours". */
    duration: (seconds: number) => {
      if (seconds > 0 && seconds < 1) return inUnit("millisecond", 1).format(seconds * 1000);
      if (seconds < 90) return inUnit("second", 1).format(seconds);
      if (seconds < 90 * 60) return inUnit("minute", 0).format(seconds / 60);
      if (seconds < 36 * 3600) return inUnit("hour", 0).format(seconds / 3600);
      return inUnit("day", 0).format(seconds / 86_400);
    },

    /** The same of less than a minute and in a few letters, for the scale of a chart: "2.5 ms", "10 sec". */
    brief: (seconds: number) =>
      seconds > 0 && seconds < 1
        ? inUnit("millisecond", 1, true).format(seconds * 1000)
        : inUnit("second", 1, true).format(seconds),

    /**
     * The value of a setting, whole, in the largest unit in which it is exact: 90 seconds are "90 seconds" and 1048576
     * bytes "1 MiB". `duration` and `size` round, which is for what is measured.
     */
    exact: (value: number, kind: NumberKind) => {
      const { count, unit } = inUnits(value, kind);
      if (unit === "one") return numbers.format(count);
      const name = binary[unit];
      return name === undefined
        ? inUnit(unit, 0).format(count)
        : `${numbers.format(count)} ${name}`;
    },

    /** An instant as the server writes it (RFC 3339), in the time of whoever looks, which it says. */
    dateTime: (instant: string) => instants.format(new Date(instant)),

    /** The day alone of an instant, for a row of a list: "Dec 27, 2026". */
    date: (instant: string) => dates.format(new Date(instant)),

    /** The day of an instant, for the title of what happened in it, and in whose time: "Sunday, December 27, 2026 (UTC)". */
    day: (instant: string) => {
      const date = new Date(instant);
      const zone = zones.formatToParts(date).find(({ type }) => type === "timeZoneName");
      return `${days.format(date)} (${zone?.value ?? ""})`;
    },

    /** The time alone of an instant, under the title of its day. */
    time: (instant: string) => times.format(new Date(instant)),

    /** How far an instant is from `now`, which is that of `Date.now()`: "3 minutes ago", "in 2 hours". */
    ago: (instant: string, now: number) => {
      const seconds = (new Date(instant).getTime() - now) / 1000;
      const far = Math.abs(seconds);
      const say = (unit: Intl.RelativeTimeFormatUnit, length: number) =>
        relative.format(Math.sign(seconds) * Math.round(far / length), unit);
      // The clock of the server and that of the browser are never the same.
      if (far < 5) return justNow;
      if (far < 90) return say("second", 1);
      if (far < 90 * 60) return say("minute", 60);
      if (far < 36 * 3600) return say("hour", 3600);
      if (far < 60 * 86_400) return say("day", 86_400);
      if (far < 730 * 86_400) return say("month", 30.44 * 86_400);
      return say("year", 365.25 * 86_400);
    },
  };
}

export type Formats = ReturnType<typeof formatsIn>;
