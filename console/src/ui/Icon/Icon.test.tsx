import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Icon } from "./Icon";

test("with a label it is an image with a name", () => {
  render(<Icon name="objects" label="A key" />);
  expect(screen.getByRole("img", { name: "A key" })).toBeInTheDocument();
});

test("without one a screen reader does not see it", () => {
  const { container } = render(<Icon name="objects" />);
  expect(screen.queryByRole("img")).toBeNull();
  expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
});
