import type { ReactNode } from "react";

import { Text } from "../Text/Text";
import styles from "./EmptyState.module.css";

export interface EmptyStateProps {
  /** That there is nothing: "No client is enrolled". */
  title: string;
  /** What would be here, and what to do for it to be. */
  description: string;
  /** The button or the link that does it. */
  actions?: ReactNode;
}

/** A view of data that has none. DataView puts it. */
export function EmptyState({ title, description, actions }: EmptyStateProps) {
  return (
    <div className={styles.empty}>
      <Text strong>{title}</Text>
      <Text muted>{description}</Text>
      {actions !== undefined && <div className={styles.actions}>{actions}</div>}
    </div>
  );
}
