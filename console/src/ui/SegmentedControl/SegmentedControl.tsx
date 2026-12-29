import { type ReactNode, useId } from "react";

import styles from "./SegmentedControl.module.css";

export interface Segment<Value extends string> {
  value: Value;
  label: string;
  /** What is drawn before its label: an Icon, a flag. */
  mark?: ReactNode;
}

export interface SegmentedControlProps<Value extends string> {
  /** What is chosen. */
  label: string;
  options: readonly Segment<Value>[];
  value: Value;
  /** It is done at once: there is nothing to send. */
  onChange: (value: Value) => void;
}

/** One of two to four short words, all in sight, that changes the page at once. In a form it is a RadioGroup or a Select. */
export function SegmentedControl<Value extends string>({
  label,
  options,
  value,
  onChange,
}: SegmentedControlProps<Value>) {
  const name = useId();
  return (
    <fieldset className={styles.group}>
      <legend className={styles.label}>{label}</legend>
      <div className={styles.track}>
        {options.map(({ value: own, label: word, mark }) => (
          <label key={own} className={styles.segment}>
            <input
              type="radio"
              name={name}
              className={styles.input}
              checked={own === value}
              onChange={() => {
                onChange(own);
              }}
            />
            {mark}
            {word}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
