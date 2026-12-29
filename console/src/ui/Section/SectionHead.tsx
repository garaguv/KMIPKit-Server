import type { ReactNode } from "react";

import { Text } from "../Text/Text";
import styles from "./Section.module.css";

export interface SectionHeadProps {
  description?: string | undefined;
  actions?: ReactNode;
  /** Before the heading and its line. */
  mark?: ReactNode;
  /** The heading. */
  children: ReactNode;
}

/** The title of a page, of a section or of a card, with its line and its actions. Only for ui/. */
export function SectionHead({ description, actions, mark, children }: SectionHeadProps) {
  return (
    <div className={styles.head}>
      <div className={styles.named}>
        {mark}
        <div className={styles.titles}>
          {children}
          {description !== undefined && <Text muted>{description}</Text>}
        </div>
      </div>
      {actions !== undefined && <div className={styles.actions}>{actions}</div>}
    </div>
  );
}
