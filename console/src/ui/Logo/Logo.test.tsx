import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Logo } from "./Logo";

test("it has the name that the server gives, and the mark says nothing", () => {
  const { container } = render(<Logo product="Example KMS" />);
  expect(screen.getByText("Example KMS")).toBeInTheDocument();
  expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
});

test("before there is a name it is the mark alone", () => {
  const { container } = render(<Logo />);
  expect(container).toHaveTextContent("");
  expect(container.querySelector("svg")).toBeInTheDocument();
});
