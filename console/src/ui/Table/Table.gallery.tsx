import { CopyButton } from "../CopyButton/CopyButton";
import type { GalleryEntry } from "../gallery";
import { Identifier } from "../Identifier/Identifier";
import { Inline } from "../Inline/Inline";
import { Menu } from "../Menu/Menu";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { Table, type TableColumn } from "./Table";

interface Key {
  id: string;
  algorithm: string | null;
  bits: number;
  state: string;
}

const rows: Key[] = [
  { id: "7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11", algorithm: "AES", bits: 256, state: "Active" },
  { id: "9b2e01aa-90c3-4bd2-8f5e-77a1c02d6e54", algorithm: "RSA", bits: 3072, state: "Active" },
  { id: "c044d1f3-5a27-4f0b-b6de-0e93a81c75d2", algorithm: null, bits: 168, state: "Deactivated" },
];
const columns: TableColumn<Key>[] = [
  { key: "id", label: "Object", cell: ({ id }) => <Identifier>{id}</Identifier> },
  { key: "algorithm", label: "Algorithm", hideNarrow: true, cell: ({ algorithm }) => algorithm },
  { key: "bits", label: "Bits", align: "end", cell: ({ bits }) => bits },
  {
    key: "state",
    label: "State",
    cell: ({ state }) => <StatusBadge kind="state" name={state} />,
  },
];
const many = Array.from({ length: 60 }, (_, at) => ({ line: at + 1, square: (at + 1) ** 2 }));

export const gallery: GalleryEntry = {
  component: "Table",
  about:
    "Rows of the same kind of thing. With one thing and its values it is a KeyValueList. It goes inside a DataView.",
  samples: [
    {
      title:
        "Each row goes to its screen, and has its actions. The algorithm is not in a narrow window",
      show: () => (
        <Table
          caption="Keys, each with its screen"
          columns={columns}
          rows={rows}
          rowKey={({ id }) => id}
          rowTo={({ id }) => `/objects/${id}`}
          rowActions={({ id }) => (
            <Inline gap="tiny">
              <CopyButton label={`Copy ${id}`} text={id} />
              <Menu
                label={`Actions of ${id}`}
                iconOnly
                items={[
                  { label: "Activate", onPress: () => undefined },
                  { label: "Destroy", tone: "danger", onPress: () => undefined },
                ]}
              />
            </Inline>
          )}
        />
      ),
    },
    {
      title: "In groups, each with its title, and as long as it is",
      show: () => (
        <Table
          caption="Three keys, by their state"
          columns={columns}
          rows={rows}
          rowKey={({ id }) => id}
          groupOf={({ state }) => state}
          whole
        />
      ),
    },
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
    {
      title: "Longer than the window: it scrolls, and the titles of its columns stay",
      show: () => (
        <Table
          caption="Sixty rows"
          columns={[
            { key: "line", label: "Line", cell: ({ line }) => line },
            { key: "square", label: "Square", align: "end", cell: ({ square }) => square },
          ]}
          rows={many}
          rowKey={({ line }) => String(line)}
        />
      ),
    },
  ],
};
