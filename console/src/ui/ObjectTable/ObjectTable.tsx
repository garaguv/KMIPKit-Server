import { cipherOf } from "#lib/cipher";
import type { StableName } from "#lib/sentence";
import { objectPath } from "#lib/tenant";

import { CopyButton } from "../CopyButton/CopyButton";
import { Inline } from "../Inline/Inline";
import { Moment } from "../Moment/Moment";
import { Name } from "../Name/Name";
import { ObjectName } from "../ObjectName/ObjectName";
import { Stack } from "../Stack/Stack";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { Table, type TableColumn } from "../Table/Table";
import { TenantName } from "../TenantName/TenantName";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";

/** An object of a list, as the server gives it. */
export interface ObjectRow {
  id: string;
  /** The tenant it is of: another may have the same identifier. Without it, `default`. */
  tenant?: string | undefined;
  /** It is a user, a group or a credential of its client, or is no more: it has no page to go to. */
  isElsewhere?: boolean | undefined;
  /** What is known of it besides. Without it only its identifier is: the rest is said to be on its way. */
  known?:
    | {
        names: readonly string[];
        state: StableName;
        key_gone: boolean;
        object_type: string;
        algorithm: string | null;
        length: number | null;
        owner: string;
        initial_date: string | null;
      }
    | undefined;
}

export interface ObjectTableProps {
  /** What the list has: "Objects". A title over it says it too, so only a screen reader says this. */
  caption: string;
  objects: readonly ObjectRow[];
  /** There are several tenants: each owner has its own under it. */
  ofTenants?: boolean | undefined;
  /** All of them are of one client, which is said over the list. */
  ofOneOwner?: boolean | undefined;
}

/** Objects, each with its mark, its names, its state and what it is. The row goes to its page. */
export function ObjectTable({
  caption,
  objects,
  ofTenants = false,
  ofOneOwner = false,
}: ObjectTableProps) {
  const t = useTexts();
  type Known = NonNullable<ObjectRow["known"]>;
  const column = (
    key: string,
    label: string,
    cell: (object: Known, tenant?: string) => ReturnType<TableColumn<ObjectRow>["cell"]>,
    hideNarrow = false,
  ): TableColumn<ObjectRow> => ({
    key,
    label,
    hideNarrow,
    cell: ({ known, tenant, isElsewhere = false }) =>
      known === undefined ? (
        <Text muted>{isElsewhere ? t.objectTable.elsewhere : t.objectTable.unknown}</Text>
      ) : (
        cell(known, tenant)
      ),
  });
  return (
    <Table
      caption={caption}
      captionHidden
      rows={objects}
      rowKey={({ id, tenant = "" }) => `${tenant} ${id}`}
      rowTo={({ id, tenant, isElsewhere }) =>
        isElsewhere === true ? undefined : objectPath(id, tenant)
      }
      rowActions={({ id }) => <CopyButton label={t.identifier.copy(id)} text={id} />}
      columns={[
        {
          key: "name",
          label: t.objectTable.name,
          cell: ({ id, known }) => <ObjectName id={id} names={known?.names} state={known?.state} />,
        },
        column("state", t.objectTable.state, ({ state, key_gone }) => (
          <Inline gap="medium">
            <StatusBadge kind="state" name={state} />
            {key_gone && <StatusBadge tone="warning" label={t.objectTable.keyGone} />}
          </Inline>
        )),
        column("type", t.objectTable.type, (object) => {
          const cipher = cipherOf(object);
          return (
            <Stack gap="none">
              <Text>{object.object_type}</Text>
              {cipher !== null && (
                <Text size="small" muted>
                  {cipher}
                </Text>
              )}
            </Stack>
          );
        }),
        ...(ofOneOwner
          ? []
          : [
              column("owner", t.objectTable.owner, ({ owner }, tenant) => (
                <Stack gap="none">
                  <Text>
                    <Name>{owner}</Name>
                  </Text>
                  {ofTenants && <TenantName>{tenant}</TenantName>}
                </Stack>
              )),
            ]),
        column(
          "made",
          t.objectTable.made,
          ({ initial_date }) => initial_date && <Moment at={initial_date} dateOnly />,
          true,
        ),
      ]}
    />
  );
}
