import { expect, test } from "vitest";

import { render, screen } from "#test";

import { StatusBadge } from "./StatusBadge";

test("it has a word and an icon besides its colour", () => {
  const { container } = render(<StatusBadge tone="danger" label="Compromised" />);
  expect(screen.getByText("Compromised")).toBeInTheDocument();
  expect(container.querySelector("svg")).toBeInTheDocument();
});
