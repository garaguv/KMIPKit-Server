import { type ReactNode, useState } from "react";

import { classes } from "../classes";
import { Dialog } from "../Dialog/Dialog";
import styles from "./EnvironmentLabel.module.css";

export interface EnvironmentLabelProps {
  /** What this server is for, in two or three words: "Not for production". */
  label: string;
  /** `warning` when it must not be trusted with anything real. */
  tone: "neutral" | "warning";
  /** The title of what it opens. */
  title: string;
  /** What has to be known of it, whole. */
  children: ReactNode;
}

/** What the server is for, always in sight in the bar. Pressed, it says all that has to be known of it. */
export function EnvironmentLabel({ label, tone, title, children }: EnvironmentLabelProps) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        title={title}
        className={classes(styles.label, styles[tone])}
        onClick={() => {
          setOpen(true);
        }}
      >
        {label}
      </button>
      <Dialog
        open={open}
        onClose={() => {
          setOpen(false);
        }}
        title={title}
      >
        {children}
      </Dialog>
    </>
  );
}
