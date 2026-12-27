import { expect, test } from "vitest";

import { render, screen, waitFor } from "#test";

import { ProductContext } from "../product";
import { PageHeader } from "./PageHeader";

test("it is the heading of the page and the title of the window", async () => {
  render(
    <ProductContext value="Example KMS">
      <PageHeader title="Objects" description="What the server keeps." />
    </ProductContext>,
  );
  expect(screen.getByRole("heading", { level: 1, name: "Objects" })).toBeInTheDocument();
  expect(screen.getByText("What the server keeps.")).toBeInTheDocument();
  await waitFor(() => {
    expect(document.title).toBe("Objects · Example KMS");
  });
});
