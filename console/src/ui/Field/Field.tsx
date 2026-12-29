import { type ReactNode, useId } from "react";

import { classes } from "../classes";
import hidden from "../VisuallyHidden.module.css";
import styles from "./Field.module.css";
import { type Control, useRefused } from "./refused";
import { useUnder } from "./under";

/** What every control of a form takes, and passes on to its Field. */
export interface FieldOptions {
  label: string;
  /** What to write, or what it changes, under the control. */
  hint?: string | undefined;
  /**
   * What is wrong with what is written, and how to mend it. The browser does not send the form with it, so it
   * goes away as soon as it is mended; that of a group of controls is only said. What the server says is put by
   * `path`, and stops nothing.
   */
  error?: string | undefined;
  /** Why the form cannot be sent yet though nothing is wrong. It is said if it is tried. */
  unfinished?: string | undefined;
  /** The browser does not send the form without it. */
  required?: boolean | undefined;
  /** The label is only said by a screen reader: for a control whose place says what it is. */
  labelHidden?: boolean | undefined;
  /**
   * The place of what it has, as the server writes it: `clients[1].name`. What the server says of it, or of
   * something inside of it, is shown here.
   */
  path?: string | undefined;
  /** Small buttons beside the label: to leave out what is written, so that the default holds. */
  actions?: ReactNode;
}

/** What Field gives to its control: it goes whole on the HTML element. */
export interface FieldControl {
  id: string;
  ref: (element: Control | null) => void;
  required: boolean;
  "aria-describedby": string | undefined;
  "aria-invalid": true | undefined;
  "data-path": string | undefined;
}

export interface FieldProps extends FieldOptions {
  /** What is drawn before the label and says nothing more: the KeyMark of an object. */
  mark?: ReactNode;
  /** The control goes before its label, in the same line: Checkbox and Switch. */
  beside?: boolean | undefined;
  /** As wide as a line of a text: what has several. */
  wide?: boolean | undefined;
  /** What goes with it has places of its own, and what the server says of them is there. */
  onlyHere?: boolean | undefined;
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
  unfinished,
  required = false,
  labelHidden = false,
  mark,
  beside = false,
  wide = false,
  onlyHere = false,
  path,
  actions,
  children,
}: FieldProps) {
  const id = useId();
  const { why, onInvalidCapture } = useRefused("field");
  const { invalid, describedBy, under } = useUnder({ hint, error: error ?? why, path, onlyHere });
  const name = (
    <label
      htmlFor={id}
      className={labelHidden ? hidden.hidden : classes(styles.label, !beside && styles.strong)}
    >
      {mark !== undefined && <span className={styles.mark}>{mark}</span>}
      {label}
      {/* The control says to a screen reader that it is required. */}
      {required && <span aria-hidden> *</span>}
    </label>
  );
  return (
    <div
      className={classes(styles.field, beside ? styles.beside : styles.under, wide && styles.wide)}
      onInvalidCapture={onInvalidCapture}
    >
      {actions === undefined ? (
        name
      ) : (
        <div className={styles.head}>
          {name}
          {actions}
        </div>
      )}
      {children({
        id,
        ref: (element) => element?.setCustomValidity(error ?? unfinished ?? ""),
        required,
        "aria-describedby": describedBy,
        "aria-invalid": invalid || undefined,
        "data-path": path,
      })}
      {under}
    </div>
  );
}
