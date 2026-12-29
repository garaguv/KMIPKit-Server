import { expect, test, vi } from "vitest";

import { render, screen, userEvent, within } from "#test";

import { ObjectTable } from "./ObjectTable";

const known = {
  names: ["payroll"],
  state: "Active",
  key_gone: true,
  object_type: "SymmetricKey",
  algorithm: "AES",
  length: 256,
  curve: null,
  certificate_type: null,
  secret_data_type: null,
  owner: "app",
  initial_date: null,
} as const;

test("a row says its name and its identifier, how it is and what it is, and goes to its page", () => {
  render(<ObjectTable caption="Objects" objects={[{ id: "a/7", known }]} />);
  const [, row = document.body] = screen.getAllByRole("row");
  for (const said of ["payroll", "Active", "Without its key", "Symmetric key", "· AES-256", "app"])
    expect(within(row).getByText(said)).toBeInTheDocument();
  expect(within(row).getByRole("link", { name: /payroll.*a\/7/ })).toHaveAttribute(
    "href",
    "/objects/a%2F7",
  );
  expect(within(row).getByRole("button", { name: "Copy a/7" })).toBeInTheDocument();
});

test("one of which only the identifier came says so, and the owner of all is not said in each", () => {
  render(<ObjectTable caption="Objects" ofOneOwner objects={[{ id: "7" }]} />);
  expect(screen.queryByRole("columnheader", { name: "Owner" })).toBeNull();
  expect(screen.getAllByText("Not known yet")).toHaveLength(3);
  expect(screen.getByRole("link", { name: "7" })).toBeInTheDocument();
});

test("a name or an owner of 300 letters is cut, and is whole in its tooltip", () => {
  const [name, owner] = ["n".repeat(300), "o".repeat(300)];
  render(
    <ObjectTable
      caption="Objects"
      objects={[{ id: "7", known: { ...known, names: [name], owner } }]}
    />,
  );
  for (const long of [name, owner])
    expect(screen.getByTitle(long).textContent.length).toBeLessThanOrEqual(64);
});

test("what a cell says is made a filter, by the value of the server and not by its word", async () => {
  const onFilter = vi.fn();
  render(<ObjectTable caption="Objects" objects={[{ id: "7", known }]} onFilter={onFilter} />);
  await userEvent.click(screen.getByRole("button", { name: "Only Type: Symmetric key" }));
  await userEvent.click(screen.getByRole("button", { name: "Without State: Active" }));
  await userEvent.click(screen.getByRole("button", { name: "Only Owner: app" }));
  expect(onFilter.mock.calls).toEqual([
    [{ field: "object_type", op: "is", values: ["SymmetricKey"] }],
    [{ field: "state", op: "is_not", values: ["Active"] }],
    [{ field: "owner", op: "is", values: ["app"] }],
  ]);
});
