import { expect, test } from "vitest";

import { render, screen, userEvent, within } from "#test";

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
});

test("the keyboard reaches it, to scroll", async () => {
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
