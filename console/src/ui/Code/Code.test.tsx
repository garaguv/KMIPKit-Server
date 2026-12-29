import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { Code } from "./Code";

test("in a text it is code", () => {
  render(<Code>console.address</Code>);
  expect(screen.getByRole("code")).toHaveTextContent("console.address");
});

test("quiet, it is code all the same", () => {
  render(<Code quiet>UniqueIdentifier</Code>);
  expect(screen.getByRole("code")).toHaveTextContent("UniqueIdentifier");
});

test("a block keeps its lines, has a name and is reached by keyboard", async () => {
  render(
    <Code block label="The configuration">
      {"a: 1\nb: 2"}
    </Code>,
  );
  const block = screen.getByRole("region", { name: "The configuration" });
  expect(block.textContent).toBe("a: 1\nb: 2");
  await userEvent.tab();
  expect(block).toHaveFocus();
});
