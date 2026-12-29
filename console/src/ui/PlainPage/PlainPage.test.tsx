import { expect, test } from "vitest";

import { render, screen, userEvent, waitFor } from "#test";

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

test("the language and the theme are beside its title", async () => {
  render(
    <PlainPage plate product="Example KMS" title="Sign in">
      <p>Inside</p>
    </PlainPage>,
  );
  const beside = screen.getByRole("heading", { name: "Sign in" }).parentElement;
  const flag = screen.getByRole("button", { name: "Language: English" });
  const sun = screen.getByRole("button", { name: "Change to the dark theme" });
  expect(beside).toContainElement(flag);
  expect(beside).toContainElement(sun);
  await userEvent.click(sun);
  expect(document.documentElement.dataset.theme).toBe("dark");
});

test("without a name yet, it says none", () => {
  render(
    <PlainPage title="Looking for the server">
      <p>Inside</p>
    </PlainPage>,
  );
  expect(screen.getByRole("heading", { name: "Looking for the server" })).toBeInTheDocument();
});
