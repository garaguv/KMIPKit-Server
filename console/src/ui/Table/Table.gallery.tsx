import { Code } from "../Code/Code";
import type { GalleryEntry } from "../gallery";
import { Link } from "../Link/Link";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { Table, type TableColumn } from "./Table";

interface Key {
  id: string;
  algorithm: string;
  bits: number;
  active: boolean;
}

const rows: Key[] = [
  { id: "7f1c7f0e", algorithm: "AES", bits: 256, active: true },
  { id: "9b2e01aa", algorithm: "RSA", bits: 3072, active: true },
  { id: "c044d1f3", algorithm: "3DES", bits: 168, active: false },
];
const columns: TableColumn<Key>[] = [
  {
    key: "id",
    label: "Object",
    cell: ({ id }) => (
      <Link to={`/objects/${id}`}>
        <Code>{id}</Code>
      </Link>
    ),
  },
  { key: "algorithm", label: "Algorithm", cell: ({ algorithm }) => algorithm },
  { key: "bits", label: "Bits", align: "end", cell: ({ bits }) => bits },
  {
    key: "state",
    label: "State",
    cell: ({ active }) =>
      active ? (
        <StatusBadge tone="success" label="Active" />
      ) : (
        <StatusBadge tone="neutral" label="Deactivated" />
      ),
  },
];

export const gallery: GalleryEntry = {
  component: "Table",
  about:
    "Rows of the same kind of thing. With one thing and its values it is a KeyValueList. It goes inside a DataView.",
  samples: [
    {
      title: "With its caption",
      show: () => (
        <Table caption="Three keys" columns={columns} rows={rows} rowKey={({ id }) => id} />
      ),
    },
    {
      title: "With the caption hidden, under a title that says the same",
      show: () => (
        <Table
          caption="Three keys, again"
          captionHidden
          columns={columns}
          rows={rows}
          rowKey={({ id }) => id}
        />
      ),
    },
  ],
};
