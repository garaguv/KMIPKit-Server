import { expect, test } from "vitest";

import { language } from "#i18n";
import { act, render, screen, userEvent } from "#test";

import { named, type NamedState } from "./named";
import { StatusBadge } from "./StatusBadge";

test("it has a word and an icon besides its colour", () => {
  const { container } = render(<StatusBadge tone="danger" label="Expired" />);
  expect(screen.getByText("Expired")).toBeInTheDocument();
  expect(container.querySelector("svg")).toBeInTheDocument();
});

test("a state that has a name is said by it, in the language of the page", () => {
  render(<StatusBadge kind="run" name="running" />);
  expect(screen.getByText("Under way")).toBeInTheDocument();
  act(() => {
    language.choose("es");
  });
  expect(screen.getByText("En curso")).toBeInTheDocument();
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

test("the state of an object says what it means, in the language of the page", async () => {
  language.choose("es");
  const { rerender } = render(<StatusBadge kind="state" name="PreActive" explained="here" />);
  await userEvent.tab();
  expect(screen.getByRole("tooltip")).toHaveTextContent(/^Está hecho y todavía no se usa/);
  // In a row the keyboard goes on, and one that the page does not know has nothing to say.
  rerender(<StatusBadge kind="state" name="PreActive" explained="in-passing" />);
  expect(screen.queryByRole("button")).toBeNull();
  rerender(<StatusBadge kind="state" name="Archived" explained="here" />);
  expect(screen.queryByRole("button")).toBeNull();
});
