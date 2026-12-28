import { expect, test } from "vitest";

import { render, screen } from "#test";

import { Secret } from "./Secret";

test("it says that it is set, and from where", () => {
  render(<Secret set from="clients[2].users[0].password_hash" />);
  expect(screen.getByText(/Set, and not shown/)).toBeInTheDocument();
  expect(screen.getByText("clients[2].users[0].password_hash")).toBeInTheDocument();
});

test("it says that there is none", () => {
  render(<Secret set={false} />);
  expect(screen.getByText("Not set")).toBeInTheDocument();
});
