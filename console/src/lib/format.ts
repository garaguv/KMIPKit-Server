/** The forms of a word for the numbers of a language: `one` and `other` in English; Spanish may have `many`. */
export type Forms = { other: string } & Partial<Record<Intl.LDMLPluralRule, string>>;

/** How a language writes what is not a text. */
export function formatsIn(language: string) {
  const numbers = new Intl.NumberFormat(language);
  const plurals = new Intl.PluralRules(language);
  const instants = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "long" });
  const inUnit = (unit: string, maximumFractionDigits: number) =>
    new Intl.NumberFormat(language, {
      style: "unit",
      unit,
      unitDisplay: unit.endsWith("byte") && unit !== "byte" ? "short" : "long",
      maximumFractionDigits,
    });

  return {
    /** 1200 → "1,200". */
    number: (value: number) => numbers.format(value),

    /** A number and its thing, in the form that goes with it: `count(3, { one: "key", other: "keys" })`. */
    count: (value: number, forms: Forms) =>
      `${numbers.format(value)} ${forms[plurals.select(value)] ?? forms.other}`,

    /** Bytes, in the unit that says them best, each a thousand of the one before: 2500000 → "2.5 MB". */
    size: (bytes: number) => {
      const units = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"];
      const step = Math.min(
        units.length - 1,
        Math.max(0, Math.floor(Math.log10(Math.max(1, bytes)) / 3)),
      );
      return inUnit(units[step] ?? "byte", 1).format(bytes / 1000 ** step);
    },

    /** Seconds, in the one unit that says them best: "45 seconds", "2 minutes", "8 hours". */
    duration: (seconds: number) => {
      if (seconds < 90) return inUnit("second", 0).format(seconds);
      if (seconds < 90 * 60) return inUnit("minute", 0).format(seconds / 60);
      if (seconds < 36 * 3600) return inUnit("hour", 0).format(seconds / 3600);
      return inUnit("day", 0).format(seconds / 86_400);
    },

    /** An instant as the server writes it (RFC 3339), in the time of whoever looks, which it says. */
    dateTime: (instant: string) => instants.format(new Date(instant)),
  };
}

export type Formats = ReturnType<typeof formatsIn>;
