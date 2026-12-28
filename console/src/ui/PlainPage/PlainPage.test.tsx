import { expect, test } from "vitest";

import { render, screen, waitFor } from "#test";

import { PlainPage } from "./PlainPage";

test("it is a whole page, with the name of the product", async () => {
  render(
    <PlainPage product="Example KMS" title="Sign in">
      <p>Inside</p>
    </PlainPage>,
  );
  expect(screen.getByRole("main")).toHaveTextContent("Inside");
  expect(screen.getByText("Example KMS")).toBeInTheDocument();
  await waitFor(() => {
    expect(document.title).toBe("Sign in · Example KMS");
  });
});

test("without a name yet, it says none", () => {
  render(
    <PlainPage title="Looking for the server">
      <p>Inside</p>
    </PlainPage>,
  );
  expect(screen.getByRole("heading", { name: "Looking for the server" })).toBeInTheDocument();
});
