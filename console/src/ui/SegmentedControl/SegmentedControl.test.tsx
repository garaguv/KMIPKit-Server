import { useState } from "react";
import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent } from "#test";

import { SegmentedControl } from "./SegmentedControl";

function Sample() {
  const [value, setValue] = useState("a");
  return (
    <SegmentedControl
      label="Shown"
      options={[
        { value: "a", label: "The hour" },
        { value: "b", label: "The day" },
      ]}
      value={value}
      onChange={setValue}
    />
  );
}

test("all are in sight, and the keyboard changes it at once", async () => {
  const { container } = render(<Sample />);
  expect(screen.getByRole("group", { name: "Shown" })).toBeInTheDocument();
  expect(screen.getByRole("radio", { name: "The hour" })).toBeChecked();
  await userEvent.tab();
  await userEvent.keyboard("{ArrowRight}");
  expect(screen.getByRole("radio", { name: "The day" })).toBeChecked();
  await expectAccessible(container);
});
