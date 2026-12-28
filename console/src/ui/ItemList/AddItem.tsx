import { type RefObject, useState } from "react";

import { Button } from "../Button/Button";
import field from "../Field/Field.module.css";
import { Select, type SelectOption } from "../Select/Select";

export interface AddOptions<Item> {
  /** What the button that adds one says, with a verb: "Add a client". */
  addLabel: string;
  /** Makes the one that is added: of what was chosen, if there are `choices`. */
  blank: (choice: string) => Item;
  /** What may be added, when it is not always the same: the attributes that are left. */
  choices?: readonly SelectOption<string>[] | undefined;
}

/** The button that adds something to a list, with what it adds. Only for ItemList and BlockList. */
export function AddItem<Item>({
  addLabel,
  blank,
  choices,
  adder,
  onAdd,
}: AddOptions<Item> & { adder: RefObject<HTMLDivElement | null>; onAdd: (item: Item) => void }) {
  const [asked, setAsked] = useState("");
  // The one that was chosen may have been added, and not be there any more.
  const chosen = choices?.find(({ value }) => value === asked) ?? choices?.[0];
  return (
    <div ref={adder} className={field.line}>
      {choices !== undefined && chosen !== undefined && (
        <Select
          label={addLabel}
          labelHidden
          options={choices}
          value={chosen.value}
          onChange={setAsked}
        />
      )}
      <Button
        label={addLabel}
        icon="plus"
        size="small"
        disabled={choices?.length === 0}
        onPress={() => {
          onAdd(blank(chosen?.value ?? ""));
        }}
      />
    </div>
  );
}
