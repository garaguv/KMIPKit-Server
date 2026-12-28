import type { ReactNode } from "react";

import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import styles from "./Switch.module.css";

export interface SwitchProps extends FieldOptions {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean | undefined;
  /** What there is to say of what is on. It is there only while it is. */
  children?: ReactNode;
}

/**
 * On or off, that counts at once: what is inside of it comes and goes. A yes or no that waits for its form to
 * be sent is a Checkbox.
 */
export function Switch({ checked, onChange, disabled = false, children, ...options }: SwitchProps) {
  const control = (
    <Field {...options} beside onlyHere={checked && children !== undefined}>
      {(control) => (
        <input
          {...control}
          type="checkbox"
          role="switch"
          className={styles.switch}
          disabled={disabled}
          checked={checked}
          onChange={(event) => {
            onChange(event.target.checked);
          }}
        />
      )}
    </Field>
  );
  if (children === undefined) return control;
  return (
    <div className={field.whole}>
      {control}
      {checked && (
        <div role="group" aria-label={options.label} className={field.inside}>
          {children}
        </div>
      )}
    </div>
  );
}
