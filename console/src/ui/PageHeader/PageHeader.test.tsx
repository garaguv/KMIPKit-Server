import { expect, test } from "vitest";

import { render, screen, waitFor } from "#test";

import { ProductContext } from "../product";
import { StatusBadge } from "../StatusBadge/StatusBadge";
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

test("how the thing is goes beside the title, and is not a part of it", () => {
  render(
    <PageHeader
      title="payroll"
      facts={<p>Of app</p>}
      status={<StatusBadge kind="state" name="Active" />}
    />,
  );
  expect(screen.getByText("Of app")).toBeInTheDocument();
  expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/^payroll$/);
  expect(screen.getByText("Active")).toBeInTheDocument();
});
