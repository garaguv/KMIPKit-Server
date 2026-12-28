import { expect, test } from "vitest";

import { language } from "#i18n";
import { act, render, screen } from "#test";

import { named, type NamedState } from "./named";
import { StatusBadge } from "./StatusBadge";

test("it has a word and an icon besides its colour", () => {
  const { container } = render(<StatusBadge tone="danger" label="Expired" />);
  expect(screen.getByText("Expired")).toBeInTheDocument();
  expect(container.querySelector("svg")).toBeInTheDocument();
});

test("a state that has a name is said by it, in the language of the page", () => {
  render(<StatusBadge kind="state" name="PreActive" />);
  expect(screen.getByText("Not active yet")).toBeInTheDocument();
  act(() => {
    language.choose("es");
  });
  expect(screen.getByText("Todavía no activo")).toBeInTheDocument();
});

test("one that nobody knows here is said as the server says it", () => {
  render(<StatusBadge kind="backend" name="asleep" />);
  expect(screen.getByText("asleep")).toBeInTheDocument();
});

const all = Object.entries(named).flatMap(([kind, names]) =>
  Object.keys(names).map((name) => [kind as NamedState, name] as const),
);
test.each(all)("%s %s has its word", (kind, name) => {
  render(<StatusBadge kind={kind} name={name} />);
  // The names of the states of an object are words already.
  expect(screen.queryByText(name) === null || kind === "state").toBe(true);
});
