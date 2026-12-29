import { type KeyboardEvent, type ReactNode, useId } from "react";

import { classes } from "../classes";
import styles from "./Tabs.module.css";

export interface Tab<Value extends string> {
  value: Value;
  label: string;
  /** What is seen when it is chosen. Until then it is not drawn, so it asks the server for nothing. */
  content: ReactNode;
}

/** The keyboard of a list of tabs, that is one stop for Tab: `next` is the key that goes to the next one. */
export function moveInTabs(
  event: KeyboardEvent<HTMLButtonElement>,
  next: "ArrowRight" | "ArrowDown",
) {
  const list = event.currentTarget.closest("[role=tablist]");
  const all = Array.from(list?.querySelectorAll<HTMLElement>("[role=tab]") ?? []);
  const at = all.indexOf(event.currentTarget);
  const before = next === "ArrowRight" ? "ArrowLeft" : "ArrowUp";
  const to = { [next]: at + 1, [before]: at - 1, Home: 0, End: -1 }[event.key];
  if (to === undefined) return;
  event.preventDefault();
  all.at(to % all.length)?.focus();
}

export interface TabsProps<Value extends string> {
  /** What the parts are of: "Parts of the object". */
  label: string;
  tabs: readonly Tab<Value>[];
  /** The one that is seen. A screen keeps it in the address, with `useSearchParams`, for it to be there after a reload. */
  value: Value;
  onChange: (value: Value) => void;
}

/**
 * The parts of one thing, one at a time. The arrows go from one to another and Enter chooses it: the arrows
 * alone would ask the server for each part they pass by, and each question is written in the audit trail.
 */
export function Tabs<Value extends string>({ label, tabs, value, onChange }: TabsProps<Value>) {
  const id = useId();
  const chosen = tabs.find((tab) => tab.value === value) ?? tabs[0];

  return (
    <div className={styles.tabs}>
      <div role="tablist" aria-label={label} className={styles.list}>
        {tabs.map((tab) => {
          const isChosen = tab === chosen;
          return (
            <button
              key={tab.value}
              id={`${id}${tab.value}`}
              type="button"
              role="tab"
              aria-selected={isChosen}
              aria-controls={isChosen ? `${id}panel` : undefined}
              tabIndex={isChosen ? 0 : -1}
              className={classes(styles.tab, isChosen && styles.chosen)}
              onClick={() => {
                onChange(tab.value);
              }}
              onKeyDown={(event) => {
                moveInTabs(event, "ArrowRight");
              }}
            >
              {tab.label}
            </button>
          );
        })}
      </div>
      {chosen !== undefined && (
        <div
          key={chosen.value}
          id={`${id}panel`}
          role="tabpanel"
          aria-labelledby={`${id}${chosen.value}`}
          tabIndex={0}
        >
          {chosen.content}
        </div>
      )}
    </div>
  );
}
