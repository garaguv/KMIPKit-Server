import type { ReactNode } from "react";

import { still } from "#lib/visible";

import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { stateIcons } from "../states";
import { useTexts } from "../texts";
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
  /** In a box of its colour: only for what stops the server, or what one came to do. If all shout, none is heard. */
  filled?: boolean | undefined;
  /** The answer for which the screen is opened, in large letters and before anything else. One in each screen. */
  lead?: boolean | undefined;
  /** It appears because of what the user did: a screen reader says it at once. */
  announce?: boolean | undefined;
}

/** Something to know before going on, in the page and until it is over. What is said once is a toast. */
export function Alert({
  tone,
  title,
  children,
  actions,
  filled = false,
  lead = false,
  announce = false,
}: AlertProps) {
  const t = useTexts();
  return (
    <div
      className={classes(styles.alert, styles[tone], filled && styles.filled, lead && styles.lead)}
      role={announce ? "alert" : undefined}
    >
      <Icon name={stateIcons[tone]} label={t.states[tone]} size={lead ? "large" : "medium"} />
      <div className={styles.text}>
        <p className={styles.title}>{still(title)}</p>
        {children !== undefined && children !== false && (
          <div className={styles.more}>{children}</div>
        )}
      </div>
      {actions !== undefined && <div className={styles.actions}>{actions}</div>}
    </div>
  );
}
