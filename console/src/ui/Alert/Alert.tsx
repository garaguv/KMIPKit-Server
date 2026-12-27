import type { ReactNode } from "react";

import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { states } from "../states";
import type { StateTone } from "../vocabulary";
import styles from "./Alert.module.css";

export interface AlertProps {
  tone: Exclude<StateTone, "neutral">;
  /** What happens, in a sentence. */
  title: string;
  /** What it means, or what to do. */
  children?: ReactNode;
  /** Buttons or links to do it. */
  actions?: ReactNode;
  /** It appears because of what the user did: a screen reader says it at once. */
  announce?: boolean | undefined;
}

/** Something to know before going on, in the page and until it is over. What is said once is a toast. */
export function Alert({ tone, title, children, actions, announce = false }: AlertProps) {
  return (
    <div className={classes(styles.alert, styles[tone])} role={announce ? "alert" : undefined}>
      <Icon name={states[tone].icon} label={states[tone].word} />
      <div className={styles.text}>
        <p className={styles.title}>{title}</p>
        {children !== undefined && <div className={styles.more}>{children}</div>}
      </div>
      {actions !== undefined && <div className={styles.actions}>{actions}</div>}
    </div>
  );
}
