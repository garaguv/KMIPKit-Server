import type { ReactNode } from "react";

import { IconButton } from "../IconButton/IconButton";
import { useTexts } from "../texts";
import styles from "./CellFilter.module.css";

export interface CellFilterProps {
  /** What the cell says, in words: "Type: Symmetric key". */
  what: string;
  /** Leaves in the list what is so, or what is not. */
  onFilter: (isIt: boolean) => void;
  children: ReactNode;
}

/** The value of a cell, which can be made a filter of its list with the mouse over it or the focus in it. */
export function CellFilter({ what, onFilter, children }: CellFilterProps) {
  const t = useTexts();
  return (
    <span className={styles.cell}>
      {children}
      <span className={styles.buttons}>
        <IconButton
          icon="plus"
          size="small"
          label={t.cellFilter.only(what)}
          onPress={() => {
            onFilter(true);
          }}
        />
        <IconButton
          icon="minus"
          size="small"
          label={t.cellFilter.without(what)}
          onPress={() => {
            onFilter(false);
          }}
        />
      </span>
    </span>
  );
}
