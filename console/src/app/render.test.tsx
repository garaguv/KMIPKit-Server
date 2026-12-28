import { expect, test } from "vitest";
import { useParams } from "react-router";

import { render, screen } from "#test";

function Name() {
  return useParams().name ?? "no name";
}

test("a screen that reads a name in its address has it in a test that says its route", () => {
  render(<Name />, { at: "/clients/a%2Fb%20c?part=users", route: "/clients/:name" });
  expect(screen.getByText("a/b c")).toBeInTheDocument();
});

test("a test that says no route draws the screen wherever it is", () => {
  render(<Name />, { at: "/clients/reports" });
  expect(screen.getByText("no name")).toBeInTheDocument();
});
