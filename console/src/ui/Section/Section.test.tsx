import { expect, test } from "vitest";

import { render, screen, userEvent } from "#test";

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

test("when the button that was pressed goes away, another of them has the focus", async () => {
  const section = (isGoing: boolean) => (
    <Section
      title="The comparison"
      actions={
        <>
          <Button label="Refresh" />
          {isGoing && <Button label="Stop" />}
          <Button label="Compare now" />
        </>
      }
    >
      <p>Nothing</p>
    </Section>
  );
  const { rerender } = render(section(true));
  await userEvent.click(screen.getByRole("button", { name: "Stop" }));
  rerender(section(false));
  expect(screen.getByRole("button", { name: "Compare now" })).toHaveFocus();
  // It is taken from nobody: here it stays where it is.
  screen.getByRole("button", { name: "Refresh" }).focus();
  rerender(section(true));
  expect(screen.getByRole("button", { name: "Refresh" })).toHaveFocus();
});
