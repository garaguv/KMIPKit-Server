import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Text } from "./Text";

test("it is a paragraph, and inside another it is not", () => {
  render(
    <Text>
      Out{" "}
      <Text inline muted>
        in
      </Text>
    </Text>,
  );
  expect(screen.getByRole("paragraph")).toHaveTextContent("Out in");
  expect(screen.getByText("in").tagName).toBe("SPAN");
});

test("what the server says is marked as English", () => {
  render(<Text fromServer>the catalogue is not available</Text>);
  expect(screen.getByRole("paragraph")).toHaveAttribute("lang", "en");
});

test("a text of the server is text, whatever it says", () => {
  render(<Text>{"<b>bold</b>"}</Text>);
  expect(screen.getByRole("paragraph")).toHaveTextContent("<b>bold</b>");
});
