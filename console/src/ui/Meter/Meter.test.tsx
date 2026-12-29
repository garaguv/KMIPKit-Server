import { expect, test } from "vitest";

import { expectAccessible, render, screen } from "#test";

import { Meter } from "./Meter";

test.each([
  [0.79, null],
  [0.8, "Filling up"],
  [0.9, "Nearly full"],
])("how full it is has a word from 80 %% on: %s", async (part, word) => {
  const { container } = render(<Meter label="Memory" value="much" part={part} hint="of all" />);
  expect(screen.getByText("Memory")).toBeInTheDocument();
  expect(screen.queryByRole("img")?.getAttribute("aria-label") ?? null).toBe(word);
  expect(container.querySelector("rect")).toHaveAttribute("width", `${part * 100}%`);
  await expectAccessible(container);
});

test("what nobody knows has no bar", () => {
  const { container } = render(<Meter label="Memory" value="Not known here" />);
  expect(container.querySelector("svg")).toBeNull();
});
