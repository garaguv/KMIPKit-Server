import { type ReactNode, useId } from "react";

import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./Field.module.css";

/** What every control of a form takes, and passes on to its Field. */
export interface FieldOptions {
  label: string;
  /** What to write, or what it changes, under the control. */
  hint?: string | undefined;
  /** What is wrong with what is written, and how to mend it. */
  error?: string | undefined;
  /** The browser does not send the form without it. */
  required?: boolean | undefined;
  /** The label is only said by a screen reader: for a control whose place says what it is. */
  labelHidden?: boolean | undefined;
}

/** What Field gives to its control: it goes whole on the HTML element. */
export interface FieldControl {
  id: string;
  required: boolean;
  "aria-describedby": string | undefined;
  "aria-invalid": true | undefined;
}

export interface FieldProps extends FieldOptions {
  /** The control goes before its label, in the same line: Checkbox and Switch. */
  beside?: boolean | undefined;
  children: (control: FieldControl) => ReactNode;
}

/**
 * The label, the hint and the error of a control, tied to it by their ids. A screen uses the controls
 * that are made with it (TextInput, Select…); it is for who writes another.
 */
export function Field({
  label,
  hint,
  error,
  required = false,
  labelHidden = false,
  beside = false,
  children,
}: FieldProps) {
  const id = useId();
  const hintId = `${id}hint`;
  const errorId = `${id}error`;
  const described = [hint !== undefined && hintId, error !== undefined && errorId].filter(Boolean);
  return (
    <div className={classes(styles.field, beside ? styles.beside : styles.under)}>
      <label htmlFor={id} className={styles.label}>
        {labelHidden ? <VisuallyHidden>{label}</VisuallyHidden> : label}
        {/* The control says to a screen reader that it is required. */}
        {required && <span aria-hidden> *</span>}
      </label>
      {children({
        id,
        required,
        "aria-describedby": described.length === 0 ? undefined : described.join(" "),
        "aria-invalid": error === undefined ? undefined : true,
      })}
      {hint !== undefined && (
        <p id={hintId} className={styles.hint}>
          {hint}
        </p>
      )}
      {error !== undefined && (
        <p id={errorId} className={styles.error}>
          <Icon name="danger" />
          {error}
        </p>
      )}
    </div>
  );
}
