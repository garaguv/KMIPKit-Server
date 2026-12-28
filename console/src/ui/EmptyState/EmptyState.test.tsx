import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Button } from "../Button/Button";
import { EmptyState } from "./EmptyState";

test("it says that there is nothing, and what to do", () => {
  render(
    <EmptyState
      title="No client is enrolled"
      description="They are in the configuration."
      actions={<Button label="See it" />}
    />,
  );
  expect(screen.getByText("No client is enrolled")).toBeInTheDocument();
  expect(screen.getByText("They are in the configuration.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "See it" })).toBeInTheDocument();
});
