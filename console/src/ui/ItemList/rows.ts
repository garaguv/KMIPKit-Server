import { use, useEffect, useRef, useState } from "react";

import { FormContext } from "../Form/findings";

/** What stays the same for an item while others are put, taken out or moved: its place does not. */
function fit(keys: readonly number[], length: number): number[] {
  const fitted = keys.slice(0, length);
  while (fitted.length < length) fitted.push(Math.max(-1, ...fitted) + 1);
  return fitted;
}

/**
 * The rows of a list that a person changes: a key for each, what puts, takes out and moves one, and where the
 * focus goes then. `list` is the <ul>, and `adder` what has the button that adds.
 */
export function useRows<Item>(
  value: readonly Item[],
  onChange: (value: Item[]) => void,
  path: string | undefined,
) {
  const list = useRef<HTMLUListElement>(null);
  const adder = useRef<HTMLDivElement>(null);
  const focusOn = useRef<() => HTMLElement | null | undefined>(undefined);
  const { forget } = use(FormContext);
  const [kept, setKept] = useState(() => fit([], value.length));
  const [added, setAdded] = useState<ReadonlySet<number>>(new Set());
  // The list was changed from outside.
  const keys = kept.length === value.length ? kept : fit(kept, value.length);

  // What was pressed may no longer be there, and the keyboard would begin again from the top of the page.
  useEffect(() => {
    focusOn.current?.()?.focus();
    focusOn.current = undefined;
  });

  function change(next: Item[], nextKeys: number[], focus: () => HTMLElement | null | undefined) {
    focusOn.current = focus;
    setKept(nextKeys);
    onChange(next);
    if (path !== undefined) forget(path);
  }

  return {
    list,
    adder,
    rows: value.map((item, at) => ({
      key: keys[at] ?? at,
      item,
      at,
      set: (next: Item) => {
        onChange(value.with(at, next));
      },
    })),
    /** The keys of those that were put here. */
    added,
    add: (item: Item) => {
      const next = fit(keys, value.length + 1);
      setAdded(new Set([...added, ...next.slice(-1)]));
      change([...value, item], next, () =>
        list.current?.lastElementChild?.querySelector("input, select, textarea, button"),
      );
    },
    remove: (at: number) => {
      change(value.toSpliced(at, 1), keys.toSpliced(at, 1), () =>
        adder.current?.querySelector("select, button"),
      );
    },
    /** One place up (-1) or down (1). */
    move: (at: number, by: -1 | 1) => {
      const swapped = <It>(all: readonly It[]) => {
        const [one] = all.slice(at, at + 1);
        return one === undefined ? [...all] : all.toSpliced(at, 1).toSpliced(at + by, 0, one);
      };
      // The same button of the same item or, if it got to the end, the other one.
      change(swapped(value), swapped(keys), () => {
        const buttons = list.current?.children[at + by]?.lastElementChild;
        const [up, down] = Array.from(buttons?.querySelectorAll("button") ?? []);
        const [same, other] = by === -1 ? [up, down] : [down, up];
        return same?.disabled === true ? other : same;
      });
    },
  };
}
