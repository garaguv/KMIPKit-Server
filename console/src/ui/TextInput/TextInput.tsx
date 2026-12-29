import { useId } from "react";

import { classes } from "../classes";
import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { useForgotten } from "../forgotten";
import { useTexts } from "../texts";
import { type TextLimits, wrongIn } from "./kinds";
import styles from "./TextInput.module.css";

export interface TextInputProps extends FieldOptions, TextLimits {
  value: string;
  /** Takes what is written now, right or wrong. */
  onChange: (value: string) => void;
  type?: "text" | "password" | undefined;
  /** What a password manager puts here. Without it the browser proposes nothing. */
  autoComplete?: "username" | "current-password" | "new-password" | undefined;
  /** Values to offer. Any other is taken too: what has to be one of them is a Select. */
  known?: readonly { value: string; label?: string | undefined }[] | undefined;
  /** An identifier or a value, that is read letter by letter. What has a `kind` is. */
  code?: boolean | undefined;
  disabled?: boolean | undefined;
}

/** A line of text. */
export function TextInput({
  value,
  onChange,
  type = "text",
  autoComplete,
  known,
  kind,
  pattern,
  maxBytes,
  code = kind !== undefined,
  disabled = false,
  ...options
}: TextInputProps) {
  const t = useTexts();
  const listId = useId();
  useForgotten(() => {
    if (type === "password" && value !== "") onChange("");
  });
  return (
    <Field
      {...options}
      error={wrongIn(value, { kind, pattern, maxBytes }, t.textInput) ?? options.error}
    >
      {(control) => (
        <>
          <input
            {...control}
            type={type}
            name={autoComplete}
            autoComplete={autoComplete ?? "off"}
            autoCapitalize="none"
            spellCheck={false}
            list={known === undefined ? undefined : listId}
            className={classes(field.box, code && styles.code)}
            disabled={disabled}
            value={value}
            onChange={(event) => {
              onChange(event.target.value);
            }}
          />
          {known !== undefined && (
            <datalist id={listId}>
              {known.map((it) => (
                <option key={it.value} value={it.value} label={it.label} />
              ))}
            </datalist>
          )}
        </>
      )}
    </Field>
  );
}
