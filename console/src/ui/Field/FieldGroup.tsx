import { type ReactNode, type Ref, useId } from "react";

import { classes } from "../classes";
import hidden from "../VisuallyHidden.module.css";
import type { FieldOptions } from "./Field";
import styles from "./Field.module.css";
import { useRefused } from "./refused";
import { useUnder } from "./under";

export interface FieldGroupProps extends Omit<FieldOptions, "unfinished"> {
  /** The group is one choice: RadioGroup. */
  choice?: boolean | undefined;
  /** What is inside has places of its own, and what the server says of them is there. */
  onlyHere?: boolean;
  ref?: Ref<HTMLDivElement>;
  children: ReactNode;
}

/** The label, the hint and the error of several controls that are one thing. Only for ui/. */
export function FieldGroup({
  label,
  hint,
  error,
  required = false,
  labelHidden = false,
  path,
  actions,
  choice = false,
  onlyHere = false,
  ref,
  children,
}: FieldGroupProps) {
  const id = useId();
  const { why, onInvalidCapture } = useRefused("group");
  const { invalid, describedBy, under } = useUnder({ hint, error: error ?? why, path, onlyHere });
  return (
    <div
      ref={ref}
      role={choice ? "radiogroup" : "group"}
      aria-labelledby={id}
      aria-describedby={describedBy}
      {...(choice && { "aria-required": required, "aria-invalid": invalid })}
      data-path={path}
      // The summary of what is wrong takes the focus here, and so does what changes what it shows.
      tabIndex={path === undefined && ref === undefined ? undefined : -1}
      className={classes(styles.field, styles.group)}
      onInvalidCapture={onInvalidCapture}
    >
      <div className={styles.head}>
        <span
          id={id}
          className={labelHidden ? hidden.hidden : classes(styles.label, styles.strong)}
        >
          {label}
          {required && <span aria-hidden> *</span>}
        </span>
        {actions}
      </div>
      {/* Before what may be long. */}
      {under}
      {children}
    </div>
  );
}
