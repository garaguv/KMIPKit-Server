import { type KeyboardEvent, type ReactNode, useId, useRef } from "react";

import { classes } from "../classes";
import styles from "./Tabs.module.css";

export interface Tab<Value extends string> {
  value: Value;
  label: string;
  /** What is seen when it is chosen. Until then it is not drawn, so it asks the server for nothing. */
  content: ReactNode;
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
  const list = useRef<HTMLDivElement>(null);
  const chosen = tabs.find((tab) => tab.value === value) ?? tabs[0];

  function onKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    const all = Array.from(list.current?.querySelectorAll<HTMLElement>("[role=tab]") ?? []);
    const at = all.indexOf(event.currentTarget);
    const next = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: -1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    all.at(next % all.length)?.focus();
  }

  return (
    <div className={styles.tabs}>
      <div ref={list} role="tablist" aria-label={label} className={styles.list}>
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
              onKeyDown={onKeyDown}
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
