import { type KmipField, type KmipValue, type KmipValues } from "./kmip";

/** What an attribute does to its object for ever: it ends what the object does, it limits it, or nobody changes it again. */
export type OneWay =
  "activates" | "deactivates" | "fixed" | "limits" | "notExtractable" | "sensitive" | "stops";

/** What the description says of an attribute. */
type Described = KmipField & { change: string; delete: boolean };

/** The dates that move an object, or stop it, once they come: KMIP 3.0, 4.1, 4.20, 4.46 and 4.47. */
const whenItComes: Readonly<Partial<Record<string, OneWay>>> = {
  ActivationDate: "activates",
  DeactivationDate: "deactivates",
  ProcessStartDate: "fixed",
  ProtectStopDate: "stops",
};

/**
 * What there is no way back from, if an attribute is given a value: the rules of KMIP 3.0, section 4, for those that a client
 * writes, and what the server says of the rest. A date that is still to come can be changed until then.
 */
export function oneWayOf(
  { tag, change, delete: mayGo }: Described,
  value: KmipValue | undefined,
  now = Date.now(),
): OneWay | undefined {
  if (value === undefined || tag === null) return undefined;
  const moves = whenItComes[tag];
  if (moves !== undefined) {
    const at = value instanceof Date ? value.getTime() : Date.parse(String(value));
    return at <= now ? moves : undefined;
  }
  if (tag === "Sensitive") return value === true ? "sensitive" : undefined;
  if (tag === "Extractable") return value === false ? "notExtractable" : undefined;
  if (tag === "UsageLimits") return "limits";
  return change === "never" && !mayGo ? "fixed" : undefined;
}

/** The same of the attributes that a request gives to an object that there is already. */
export const oneWaysIn = (
  attributes: readonly Described[],
  { NewAttribute: given }: KmipValues,
): OneWay[] =>
  Object.entries((given ?? {}) as KmipValues).flatMap(([tag, value]) => {
    const described = attributes.find((it) => it.tag === tag);
    return (described && oneWayOf(described, value)) ?? [];
  });

/** Those that ask for the same care as to deactivate the object. To activate it is what one wants, and a limit can be raised. */
export const isGrave = (way: OneWay) => way !== "activates" && way !== "limits";
