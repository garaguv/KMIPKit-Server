import { useState } from "react";
import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

import { Tabs } from "./Tabs";

const parts = ["Attributes", "Links", "Trail"];

function Sample({ first = "Attributes" }: { first?: string }) {
  const [value, setValue] = useState(first);
  return (
    <Tabs
      label="Parts of the object"
      value={value}
      onChange={setValue}
      tabs={parts.map((part) => ({ value: part, label: part, content: `The ${part}.` }))}
    />
  );
}
const tab = (name: string) => screen.getByRole("tab", { name });

test("one is chosen, and only what it has is drawn", () => {
  render(<Sample />);
  expect(screen.getByRole("tablist", { name: "Parts of the object" })).toBeInTheDocument();
  expect(tab("Attributes")).toHaveAttribute("aria-selected", "true");
  expect(tab("Links")).toHaveAttribute("aria-selected", "false");
  expect(screen.getByRole("tabpanel", { name: "Attributes" })).toHaveTextContent("The Attributes.");
  expect(screen.queryByText("The Links.")).toBeNull();
});

test("the arrows go round without choosing, and Enter chooses", async () => {
  render(<Sample />);
  await userEvent.tab();
  expect(tab("Attributes")).toHaveFocus();
  await userEvent.keyboard("{ArrowLeft}");
  expect(tab("Trail")).toHaveFocus();
  await userEvent.keyboard("{ArrowRight}{ArrowRight}");
  expect(tab("Links")).toHaveFocus();
  expect(screen.getByRole("tabpanel")).toHaveTextContent("The Attributes.");
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("tabpanel", { name: "Links" })).toHaveTextContent("The Links.");
  await userEvent.keyboard("{End}");
  expect(tab("Trail")).toHaveFocus();
  await userEvent.keyboard("{Home}");
  expect(tab("Attributes")).toHaveFocus();
  await userEvent.keyboard("{ArrowRight}{Tab}");
  expect(screen.getByRole("tabpanel")).toHaveFocus();
});

test("with a value that none has, as one written in the address, it is the first", () => {
  render(<Sample first="Nothing" />);
  expect(tab("Attributes")).toHaveAttribute("aria-selected", "true");
});
