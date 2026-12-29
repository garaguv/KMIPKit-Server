import { expect, test, vi } from "vitest";

import { expectAccessible, render, screen, userEvent, where, within } from "#test";

import { Button } from "../Button/Button";
import { Identifier } from "../Identifier/Identifier";
import { Table, type TableColumn } from "./Table";

const columns: TableColumn<{ id: string; bits: number }>[] = [
  { key: "id", label: "Object", cell: ({ id }) => id },
  { key: "bits", label: "Bits", align: "end", cell: ({ bits }) => bits },
];
const rows = [
  { id: "one", bits: 128 },
  { id: "two", bits: 256 },
];

test("it is a table with its caption, its columns and a header in each row", () => {
  const said = vi.spyOn(console, "error");
  render(<Table caption="The keys" columns={columns} rows={rows} rowKey={({ id }) => id} />);
  const table = screen.getByRole("table", { name: "The keys" });
  expect(
    within(table)
      .getAllByRole("columnheader")
      .map((it) => it.textContent),
  ).toEqual(["Object", "Bits"]);
  const row = within(table).getByRole("row", { name: "two 256" });
  expect(within(row).getByRole("rowheader")).toHaveTextContent("two");
  expect(within(row).getByRole("cell")).toHaveTextContent("256");
  // React says here what it cannot tell apart.
  expect(said).not.toHaveBeenCalled();
});

test("the keyboard reaches one that is wider than its place, to scroll it", async () => {
  vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(900);
  vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(300);
  render(
    <Table
      caption="The keys"
      captionHidden
      columns={columns}
      rows={rows}
      rowKey={({ id }) => id}
    />,
  );
  await userEvent.tab();
  expect(screen.getByRole("region", { name: "The keys" })).toHaveFocus();
});

test("the keyboard goes to the screen of a row by its first cell, and to its actions", async () => {
  const { container } = render(
    <Table
      caption="The keys"
      columns={[{ key: "id", label: "Object", cell: ({ id }) => <Identifier>{id}</Identifier> }]}
      rows={rows}
      rowKey={({ id }) => id}
      rowTo={({ id }) => `/objects/${id}`}
      rowActions={({ id }) => <Button label={`Copy ${id}`} />}
    />,
  );
  expect(screen.getByRole("columnheader", { name: "Actions" })).toBeInTheDocument();
  const row = screen.getByRole("row", { name: /^two/ });
  expect(within(row).getByRole("rowheader")).toContainElement(
    within(row).getByRole("link", { name: "two" }),
  );
  await expectAccessible(container);
  // It fits, so there is nothing to stop at before its rows.
  await userEvent.tab();
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Copy one" })).toHaveFocus();
  await userEvent.tab();
  await userEvent.keyboard("{Enter}");
  expect(where()).toBe("/objects/two");
});

test("what there is none of is said, and a 0 is a number", () => {
  render(
    <Table
      caption="The keys"
      columns={[
        ...columns.slice(0, 1),
        { key: "none", label: "Algorithm", cell: () => null },
        { key: "zero", label: "Uses", cell: () => 0 },
      ]}
      rows={rows.slice(0, 1)}
      rowKey={({ id }) => id}
    />,
  );
  const [none, zero] = screen.getAllByRole("cell");
  expect(within(none ?? document.body).getByText("None")).toBeInTheDocument();
  expect(zero?.textContent).toBe("0");
});

test("rows go under the title of their group, which is said once", () => {
  render(
    <Table
      caption="The keys"
      columns={columns}
      rows={[...rows, { id: "three", bits: 256 }]}
      rowKey={({ id }) => id}
      groupOf={({ bits }) => `Of ${bits} bits`}
    />,
  );
  expect(screen.getAllByRole("row").map((it) => it.textContent)).toEqual([
    "ObjectBits",
    "Of 128 bits",
    "one128",
    "Of 256 bits",
    "two256",
    "three256",
  ]);
});
