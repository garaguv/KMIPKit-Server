import { classes } from "../classes";
import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import styles from "./TextInput.module.css";

export interface TextInputProps extends FieldOptions {
  value: string;
  /** Takes what is written now. */
  onChange: (value: string) => void;
  type?: "text" | "search" | "password" | undefined;
  /** What a password manager puts here. Without it the browser proposes nothing. */
  autoComplete?: "username" | "current-password" | undefined;
  /** An identifier or a value, that is read letter by letter. */
  code?: boolean | undefined;
  disabled?: boolean | undefined;
}

/** A line of text. */
export function TextInput({
  value,
  onChange,
  type = "text",
  autoComplete,
  code = false,
  disabled = false,
  ...options
}: TextInputProps) {
  return (
    <Field {...options}>
      {(control) => (
        <input
          {...control}
          type={type}
          name={autoComplete}
          autoComplete={autoComplete ?? "off"}
          autoCapitalize="none"
          spellCheck={false}
          className={classes(field.box, code && styles.code)}
          disabled={disabled}
          value={value}
          onChange={(event) => {
            onChange(event.target.value);
          }}
        />
      )}
    </Field>
  );
}
