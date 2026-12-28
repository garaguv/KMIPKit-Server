/** What a number counts, as the `kind` of a setting: a `duration` is in seconds and a `size` in bytes. */
export type NumberKind = "integer" | "duration" | "size";

/** The units a person writes in, and how many of the first each one is. */
const units = {
  integer: { one: 1 },
  duration: { second: 1, minute: 60, hour: 3600, day: 86_400 },
  size: { byte: 1, kibibyte: 1024, mebibyte: 1024 ** 2, gibibyte: 1024 ** 3 },
} as const;

export type Unit = "one" | keyof (typeof units)["duration"] | keyof (typeof units)["size"];

export const unitsOf = (kind: NumberKind) => Object.keys(units[kind]) as Unit[];

export const factorOf = (kind: NumberKind, unit: Unit) =>
  (units[kind] as Partial<Record<Unit, number>>)[unit] ?? 1;

/** A number in the largest unit in which it is whole: 900 seconds are 15 minutes, and 90 are 90 seconds. */
export function inUnits(value: number, kind: NumberKind): { count: number; unit: Unit } {
  const [first = "one", ...larger] = unitsOf(kind);
  const unit =
    value === 0 ? first : (larger.findLast((it) => value % factorOf(kind, it) === 0) ?? first);
  return { count: value / factorOf(kind, unit), unit };
}
