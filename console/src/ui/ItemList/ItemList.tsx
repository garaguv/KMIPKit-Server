import type { ReactNode } from "react";

import { classes } from "../classes";
import type { FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { FieldGroup } from "../Field/FieldGroup";
import { IconButton } from "../IconButton/IconButton";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import { AddItem, type AddOptions } from "./AddItem";
import styles from "./ItemList.module.css";
import { useRows } from "./rows";

/** What the control of an item takes: it goes whole on it. */
export interface ItemControl<Item> {
  label: string;
  /** Without `title` the number is enough for who sees it. */
  labelHidden: boolean;
  value: Item;
  onChange: (value: Item) => void;
  /** That of the list and the number of the item: `plugin.libraries_sha256[2]`. */
  path: string | undefined;
}

export interface ItemListProps<Item> extends Omit<FieldOptions, "required">, AddOptions<Item> {
  value: readonly Item[];
  onChange: (value: Item[]) => void;
  /** The name of an item, over its control. Without it, it is that of the list and its number. */
  title?: ((item: Item, at: number) => string) | undefined;
  /** The order means something: each can be moved up and down. */
  ordered?: boolean | undefined;
  /** Draws the control of an item: `(item) => <TextInput {...item} />`. */
  children: (item: ItemControl<Item>) => ReactNode;
}

/** A list where each item is one control, whatever it is. When each is several, it is a BlockList. */
export function ItemList<Item>({
  value,
  onChange,
  title,
  ordered = false,
  children,
  addLabel,
  blank,
  choices,
  ...group
}: ItemListProps<Item>) {
  const t = useTexts();
  const { list, adder, rows, add, remove, move } = useRows(value, onChange, group.path);
  return (
    <FieldGroup {...group} onlyHere>
      {rows.length === 0 ? (
        <Text muted>{t.itemList.none}</Text>
      ) : (
        <ul ref={list} className={styles.list}>
          {rows.map(({ key, item, at, set }) => {
            const label = title?.(item, at) ?? t.itemList.item(group.label, at + 1);
            return (
              <li key={key} className={classes(styles.item, title === undefined && styles.center)}>
                <div className={styles.control}>
                  {children({
                    label,
                    labelHidden: title === undefined,
                    value: item,
                    onChange: set,
                    path: group.path === undefined ? undefined : `${group.path}[${at}]`,
                  })}
                </div>
                <div className={field.line}>
                  {ordered && (
                    <>
                      <IconButton
                        icon="arrow-up"
                        size="small"
                        label={t.itemList.up(label)}
                        disabled={at === 0}
                        onPress={() => {
                          move(at, -1);
                        }}
                      />
                      <IconButton
                        icon="arrow-down"
                        size="small"
                        label={t.itemList.down(label)}
                        disabled={at === rows.length - 1}
                        onPress={() => {
                          move(at, 1);
                        }}
                      />
                    </>
                  )}
                  <IconButton
                    icon="close"
                    size="small"
                    label={t.itemList.remove(label)}
                    onPress={() => {
                      remove(at);
                    }}
                  />
                </div>
              </li>
            );
          })}
        </ul>
      )}
      <AddItem addLabel={addLabel} blank={blank} choices={choices} adder={adder} onAdd={add} />
    </FieldGroup>
  );
}
