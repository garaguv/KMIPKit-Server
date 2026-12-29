import { expect, test } from "vitest";

import { example } from "#test";

import { lifeOf } from "./steps";
import type { ObjectDetail } from "./operations";

const day = (number: number) => `2026-03-${String(number).padStart(2, "0")}T00:00:00+00:00`;

/** The steps of an object that was made on the 1st, each with its day. The one of now is between brackets. */
function life(state: string, dates: Record<string, number> = {}) {
  const { steps, now } = lifeOf({
    ...example("getObject"),
    state: state as ObjectDetail["state"],
    initial_date: day(1),
    attributes: Object.entries(dates).map(([tag, at]) => ({
      tag,
      type: "DateTime",
      value: day(at),
    })),
  });
  return steps
    .map(({ step, at }, index) => {
      const said = at === undefined ? step : `${step} ${Number(at.slice(8, 10))}`;
      return index === now ? `[${said}]` : said;
    })
    .join(", ");
}

const ActivationDate = 2;

test.each<[string, Record<string, number>, string]>([
  ["PreActive", {}, "[made 1], active, deactivated, destroyed"],
  [
    "PreActive",
    { ActivationDate, DeactivationDate: 9 },
    "[made 1], active 2, deactivated 9, destroyed",
  ],
  ["Active", { ActivationDate }, "made 1, [active 2], deactivated, destroyed"],
  [
    "Active",
    { ActivationDate, ProtectStopDate: 7, DeactivationDate: 9 },
    "made 1, [active 2], deactivated 7, destroyed",
  ],
  [
    "Deactivated",
    { ActivationDate, DeactivationDate: 5 },
    "made 1, active 2, [deactivated 5], destroyed",
  ],
  [
    "Compromised",
    { ActivationDate, DeactivationDate: 5, CompromiseDate: 6 },
    "made 1, active 2, deactivated 5, [compromised 6], destroyed",
  ],
  [
    "Destroyed",
    { ActivationDate, DeactivationDate: 5, DestroyDate: 6 },
    "made 1, active 2, deactivated 5, [destroyed 6]",
  ],
  [
    "DestroyedCompromised",
    { ActivationDate, CompromiseDate: 6, DestroyDate: 7 },
    "made 1, active 2, compromised 6, [destroyed 7]",
  ],
])("the life of an object that is %s, with the dates %j", (state, dates, said) => {
  expect(life(state, dates)).toBe(said);
});

test("what had not come when it was compromised or destroyed never came", () => {
  expect(life("Compromised", { ActivationDate: 8, DeactivationDate: 9, CompromiseDate: 3 })).toBe(
    "made 1, [compromised 3], destroyed",
  );
  expect(life("Compromised", { ActivationDate, DeactivationDate: 9, CompromiseDate: 3 })).toBe(
    "made 1, active 2, [compromised 3], destroyed",
  );
  expect(life("Destroyed", { ActivationDate: 8, DestroyDate: 3 })).toBe("made 1, [destroyed 3]");
  // A Deactivation Date moves nothing that was not active.
  expect(life("Destroyed", { DeactivationDate: 2, DestroyDate: 3 })).toBe("made 1, [destroyed 3]");
});

test("one that was destroyed first is known later to be compromised", () => {
  expect(
    life("DestroyedCompromised", {
      ActivationDate,
      DeactivationDate: 4,
      DestroyDate: 5,
      CompromiseDate: 6,
    }),
  ).toBe("made 1, active 2, deactivated 4, destroyed 5, [compromised 6]");
});

test("with no date of the step there is none, and nothing is invented", () => {
  expect(life("Deactivated")).toBe("made 1, active, [deactivated], destroyed");
  expect(life("Compromised", { ActivationDate })).toBe(
    "made 1, active 2, [compromised], destroyed",
  );
  expect(life("DestroyedCompromised")).toBe("made 1, compromised, [destroyed]");
  expect(life("Lost", { ActivationDate })).toBe("[made 1]");
});
