import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Button } from "../Button/Button";
import { Section } from "./Section";

test("it is a region with the name of its title", () => {
  render(
    <Section title="Links" description="What it is tied to." actions={<Button label="Refresh" />}>
      <p>Nothing</p>
    </Section>,
  );
  const section = screen.getByRole("region", { name: "Links" });
  expect(section).toHaveTextContent("What it is tied to.");
  expect(screen.getByRole("heading", { level: 2, name: "Links" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Refresh" })).toBeInTheDocument();
});
