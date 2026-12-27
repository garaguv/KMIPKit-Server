import { expect, test } from "vitest";

import { act, renderAlone } from "#test";

import { byName } from "./catalogue";
import { type Failure, type FailureText, useFailureText } from "./failure";
import { language } from "./language";

const failure = (message: string, more: Partial<Failure> = {}) =>
  Object.assign(new Error(message), more);

/** Says a failure in a language. */
function said(error: unknown, inLanguage: "en" | "es" = "en") {
  let text: FailureText | undefined;
  function Sample() {
    const say = useFailureText();
    text = say(error);
    return null;
  }
  act(() => {
    language.choose(inLanguage);
  });
  renderAlone(<Sample />);
  return text;
}

test("a name that the catalogue has is translated, and for another the server speaks", () => {
  const states = { Active: "Activa" };
  expect(byName(states, "Active", "Active")).toBe("Activa");
  expect(byName(states, "Compromised", "Compromised")).toBe("Compromised");
  expect(byName(states, "constructor", "constructor")).toBe("constructor");
});

test("a known code is said in the language of the page, with what the server says of this time", () => {
  const down = failure("PostgreSQL: connection refused", { code: "catalogue_unavailable" });
  expect(said(down)).toEqual({
    text: "The catalogue of the server does not answer.",
    detail: "PostgreSQL: connection refused",
  });
  expect(said(down, "es")).toEqual({
    text: "El catálogo del servidor no responde.",
    detail: "PostgreSQL: connection refused",
  });
});

test("when the server says no more than the code, it is said once, and when to try again", () => {
  const slow = failure("too many wrong passwords", { code: "too_many_attempts", retryAfter: 120 });
  expect(said(slow, "es")).toEqual({
    text: "Demasiados intentos. Se puede volver a intentar en 2 minutos.",
    detail: undefined,
  });
});

test("a code that is new to the page is said as the server says it", () => {
  expect(said(failure("the moon is full", { code: "full_moon" }), "es")).toEqual({
    text: "the moon is full",
    detail: undefined,
  });
  expect(said(failure("", { code: "full_moon" }))?.text).toBe("full_moon");
});

test("what is not of the server has only its message", () => {
  expect(said(failure("Something broke."))).toEqual({ text: "Something broke." });
  expect(said("a text")).toEqual({ text: "a text" });
});
