import { attribute, type ObjectDetail } from "./operations";

/** What an object goes through. The first is that it was made, and the rest are the states of KMIP. */
export type Step = "made" | "active" | "deactivated" | "compromised" | "destroyed";

const time = (at: string) => Date.parse(at);
const earliest = (...dates: (string | undefined)[]) =>
  dates.filter((it) => it !== undefined).sort((one, other) => time(one) - time(other))[0];

/**
 * The life of an object by its state and its dates: what it went through, where it is and what is left, by the
 * transitions of KMIP 3.0 (section 4.67), which are those of NIST SP 800-57. What is past is only what its dates say: one
 * that was compromised or destroyed before it was active was never active. A step with no date has none.
 */
export function lifeOf(object: ObjectDetail): {
  steps: { step: Step; at: string | undefined }[];
  now: number;
} {
  const date = (tag: string) => {
    const value = attribute(object, tag);
    return typeof value === "string" ? value : undefined;
  };
  const { state } = object;
  const compromised = { step: "compromised", at: date("CompromiseDate") } as const;
  const destroyed = { step: "destroyed", at: date("DestroyDate") } as const;
  // Whichever of the two comes first deactivates it.
  const stopped = earliest(date("ProtectStopDate"), date("DeactivationDate"));

  const made = { step: "made", at: object.initial_date ?? undefined } as const;
  const active = { step: "active", at: date("ActivationDate") } as const;
  const deactivated = { step: "deactivated", at: stopped } as const;
  const usual = [made, active, deactivated, destroyed];

  // One that left the usual way did it at the first of these: a date that came later moved it no more.
  const left = earliest(compromised.at, destroyed.at);
  const until = left === undefined ? Date.now() : time(left);
  const came = (at: string | undefined) => at !== undefined && time(at) <= until;
  const before = [
    made,
    ...(came(active.at) ? [active, ...(came(stopped) ? [deactivated] : [])] : []),
  ];
  // It may be known that it was compromised after it was destroyed.
  const isLate = left !== undefined && left === destroyed.at && left !== compromised.at;

  switch (state) {
    case "PreActive":
      return { steps: usual, now: 0 };
    case "Active":
      return { steps: usual, now: 1 };
    case "Deactivated":
      return { steps: usual, now: 2 };
    case "Compromised":
      return { steps: [...before, compromised, destroyed], now: before.length };
    case "Destroyed":
      return { steps: [...before, destroyed], now: before.length };
    case "DestroyedCompromised":
      return {
        steps: [...before, ...(isLate ? [destroyed, compromised] : [compromised, destroyed])],
        now: before.length + 1,
      };
    default:
      // A state that KMIP adds: that it was made is all that is known.
      return { steps: [made], now: 0 };
  }
}
