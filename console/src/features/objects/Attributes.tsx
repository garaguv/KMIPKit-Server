import { useState } from "react";

import { useSendKmip } from "#api";
import { kmipAttributes, type KmipItem, type KmipValue, type KmipValues } from "#lib/kmip";
import {
  Button,
  ConfirmDialog,
  EmptyState,
  Inline,
  KmipFields,
  Menu,
  NoWayBack,
  SearchInput,
  Stack,
  Table,
  Text,
  useToast,
} from "#ui";

import { isGrave, oneWaysIn } from "#lib/oneWay";
import { defaultTenant } from "#lib/tenant";

import { AttributeValue } from "./AttributeValue";
import { groupOf, groups, has } from "./groups";
import type { OfferedProps } from "./ObjectActions";
import { addable, isChangeable, isOf, type ObjectDetail } from "./operations";
import { useTexts } from "./texts";

type Change = "AddAttribute" | "ModifyAttribute" | "DeleteAttribute";

interface Asked {
  change: Change;
  /** The value that is changed or taken out. */
  item?: KmipItem;
}

export interface AttributesProps {
  object: ObjectDetail;
  /** The tags whose value is not drawn. */
  secrets: ReadonlySet<string>;
  /** What may be done with them. Without it they are only read. */
  offers: Pick<OfferedProps, "kmip" | "description"> | undefined;
}

/** The attributes of the object, by what they are about and with their names in KMIP, and what the client who is here may do with each. */
export function Attributes({ object, secrets, offers }: AttributesProps) {
  const t = useTexts();
  // Each question is another dialog, with what it begins with.
  const [asked, setAsked] = useState<Asked & { time: number }>();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const rows = object.attributes
    .map((item, at) => ({ item, key: String(at), group: groupOf(item.tag) }))
    .filter(({ item }) => has(item, text, secrets));
  const ask = (question: Asked) => {
    setAsked({ ...question, time: (asked?.time ?? 0) + 1 });
    setOpen(true);
  };
  const may = (change: Change) => offers?.kmip.operations.includes(change) === true;
  // The server refuses what is asked of an object of another client, as if it were not there.
  const isTheirs = offers !== undefined && !isOf(object, offers.kmip);
  const isAddable =
    offers !== undefined && may("AddAttribute") && addable(object, offers.description).length > 0;

  function actionsOf(item: KmipItem) {
    const described = offers?.description.attributes.find(({ tag }) => tag === item.tag);
    if (described === undefined) return [];
    return [
      ...(may("ModifyAttribute") && isChangeable(object, described, item)
        ? [{ label: t.attribute.change.action, change: "ModifyAttribute" as const }]
        : []),
      ...(may("DeleteAttribute") && described.delete
        ? [{ label: t.attribute.remove.action, change: "DeleteAttribute" as const }]
        : []),
    ].map(({ label, change }) =>
      isTheirs
        ? {
            label,
            why:
              object.tenant === defaultTenant
                ? t.refusals.notTheirs
                : t.otherTenant.refusal(object.tenant),
          }
        : {
            label,
            onPress: () => {
              ask({ change, item });
            },
          },
    );
  }

  return (
    <Stack>
      <Inline justify="between" align="end">
        <SearchInput label={t.attribute.find} value={text} onChange={setText} />
        {isAddable && (
          <Button
            label={t.attribute.add.action}
            icon="plus"
            disabled={isTheirs}
            onPress={() => {
              ask({ change: "AddAttribute" });
            }}
          />
        )}
      </Inline>
      {rows.length === 0 ? (
        <EmptyState {...t.attribute.none} />
      ) : (
        <Table
          caption={t.attributesAre}
          captionHidden
          rows={groups.flatMap((it) => rows.filter(({ group }) => group === it))}
          rowKey={({ key }) => key}
          groupOf={({ group }) => t.groups[group]}
          whole
          columns={[
            { key: "tag", label: t.name, cell: ({ item }) => item.tag },
            {
              key: "value",
              label: t.value,
              cell: ({ item }) => <AttributeValue item={item} secrets={secrets} />,
            },
          ]}
          rowActions={
            offers &&
            (({ item }) => {
              const items = actionsOf(item);
              return (
                items.length > 0 && <Menu iconOnly label={t.actionsOf(item.tag)} items={items} />
              );
            })
          }
        />
      )}
      {asked !== undefined && offers !== undefined && (
        <AttributeDialog
          key={asked.time}
          {...{ object, secrets, asked, open }}
          description={offers.description}
          onClose={() => {
            setOpen(false);
          }}
        />
      )}
    </Stack>
  );
}

interface AttributeDialogProps extends Omit<OfferedProps, "kmip"> {
  secrets: ReadonlySet<string>;
  asked: Asked;
  open: boolean;
  onClose: () => void;
}

/** What an attribute is worth, as it goes in `Current Attribute`: one value, though it may have several. */
function currentOf(description: OfferedProps["description"], item: KmipItem): KmipValues {
  const value = kmipAttributes(description, [item])[item.tag];
  const many = description.attributes.find(({ tag }) => tag === item.tag)?.many === true;
  return { [item.tag]: many && Array.isArray(value) ? (value[0] as KmipValue) : value };
}

function AttributeDialog({
  object,
  description,
  secrets,
  asked: { change, item },
  open,
  onClose,
}: AttributeDialogProps) {
  const t = useTexts();
  const send = useSendKmip();
  const toast = useToast();
  const current = item && currentOf(description, item);
  const [values, setValues] = useState<KmipValues>(
    change === "ModifyAttribute" ? { NewAttribute: current } : {},
  );
  const says = {
    AddAttribute: t.attribute.add,
    ModifyAttribute: t.attribute.change,
    DeleteAttribute: t.attribute.remove,
  }[change];
  const attributes =
    item === undefined
      ? addable(object, description)
      : description.attributes.filter(({ tag }) => tag === item.tag);
  // A Delete Attribute has none: what it takes out is its Current Attribute.
  const fields = description.operations
    .find(({ name }) => name === change)
    ?.request.filter(({ tag }) => tag === "NewAttribute");

  const ways = oneWaysIn(attributes, values);

  return (
    <ConfirmDialog
      open={open}
      onClose={onClose}
      title={says.title(item?.tag ?? "")}
      {...(ways.some(isGrave) && {
        tone: "danger",
        name: object.names[0] ?? object.id,
        id: object.id,
      })}
      confirmLabel={says.action}
      onConfirm={async () => {
        await send(change, {
          UniqueIdentifier: object.id,
          ...(current && { CurrentAttribute: current }),
          ...values,
        });
        const [tag = ""] = Object.keys(current ?? (values.NewAttribute as KmipValues));
        toast({ tone: "success", title: says.done(tag) });
      }}
    >
      <Stack gap="medium">
        {change === "DeleteAttribute" && item !== undefined && (
          <>
            <AttributeValue item={item} secrets={secrets} />
            <Text>{t.attribute.removed}</Text>
          </>
        )}
        <KmipFields
          kmip={{ ...description, attributes }}
          fields={fields ?? []}
          of={`${change}.request`}
          value={values}
          onChange={setValues}
        />
        <NoWayBack ways={ways} />
        <Text size="small" muted>
          {t.byKmip(change)}
        </Text>
      </Stack>
    </ConfirmDialog>
  );
}
