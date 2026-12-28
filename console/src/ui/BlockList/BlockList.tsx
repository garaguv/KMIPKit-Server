import { type ReactNode, use } from "react";

import { Button } from "../Button/Button";
import { Disclosure } from "../Disclosure/Disclosure";
import type { FieldOptions } from "../Field/Field";
import { FieldGroup } from "../Field/FieldGroup";
import { FormContext } from "../Form/findings";
import { AddItem, type AddOptions } from "../ItemList/AddItem";
import styles from "../ItemList/ItemList.module.css";
import { useRows } from "../ItemList/rows";
import { Nothing } from "../Nothing";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";

/** What there is of a block to draw its controls. */
export interface BlockControl<Block> {
  value: Block;
  onChange: (value: Block) => void;
  /** That of the list and the number of the block: `clients[1]`. */
  path: string | undefined;
}

export interface BlockListProps<Block> extends Omit<FieldOptions, "required">, AddOptions<Block> {
  value: readonly Block[];
  onChange: (value: Block[]) => void;
  /** The name of a block, from one of its fields. An empty one is said to have no name. */
  title: (block: Block) => string;
  /** What is seen of a block while it is closed, in a line. */
  description?: ((block: Block) => string) | undefined;
  /** What the button that takes one out says, and asks: "Remove the client". */
  removeLabel: string;
  /** What is lost when one is taken out. */
  removed: string;
  /** Draws the controls of a block. */
  children: (block: BlockControl<Block>) => ReactNode;
}

/** A list where each item is several controls. Each opens and closes. It goes in a Form. */
export function BlockList<Block>({
  value,
  onChange,
  title,
  description,
  removeLabel,
  removed,
  children,
  addLabel,
  blank,
  choices,
  ...group
}: BlockListProps<Block>) {
  const t = useTexts();
  const { ask } = use(FormContext);
  const { list, adder, rows, added, add, remove } = useRows(value, onChange, group.path);
  return (
    <FieldGroup {...group} onlyHere>
      {rows.length === 0 ? (
        <Text muted>
          <Nothing />
        </Text>
      ) : (
        <ul ref={list} className={styles.list}>
          {rows.map(({ key, item, at, set }) => {
            const name = title(item);
            const path = group.path === undefined ? undefined : `${group.path}[${at}]`;
            return (
              <li key={key}>
                <Disclosure
                  title={name === "" ? t.blockList.noName(at + 1) : name}
                  description={description?.(item)}
                  open={added.has(key)}
                  path={path}
                >
                  {children({ value: item, onChange: set, path })}
                  <Button
                    label={removeLabel}
                    icon="close"
                    size="small"
                    onPress={() => {
                      ask({
                        title: t.blockList.remove(removeLabel, name),
                        children: <Text>{removed}</Text>,
                        confirmLabel: removeLabel,
                        onConfirm: () => {
                          remove(at);
                        },
                      });
                    }}
                  />
                </Disclosure>
              </li>
            );
          })}
        </ul>
      )}
      <AddItem addLabel={addLabel} blank={blank} choices={choices} adder={adder} onAdd={add} />
    </FieldGroup>
  );
}
