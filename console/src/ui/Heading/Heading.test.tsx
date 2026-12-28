import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Heading } from "./Heading";

test("each level is the heading of that level", () => {
  render(
    <>
      <Heading level={1}>Page</Heading>
      <Heading level={2}>Part</Heading>
    </>,
  );
  expect(screen.getByRole("heading", { level: 1, name: "Page" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { level: 2, name: "Part" })).not.toHaveAttribute("tabindex");
});

test("the heading of the page takes the focus from a program, and not from the keyboard", () => {
  render(<Heading level={1}>Page</Heading>);
  const heading = screen.getByRole("heading");
  heading.focus();
  expect(heading).toHaveFocus();
  expect(heading).toHaveAttribute("tabindex", "-1");
});
