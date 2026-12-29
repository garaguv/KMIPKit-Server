import { useRef } from "react";

import { classes } from "../classes";
import { Field, type FieldOptions } from "../Field/Field";
import field from "../Field/Field.module.css";
import { IconButton } from "../IconButton/IconButton";
import { useTexts } from "../texts";
import styles from "./SearchInput.module.css";

export interface SearchInputProps extends Omit<FieldOptions, "required"> {
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean | undefined;
  /** It looks in the page, though it is inside of a Form: Enter does not send it. */
  apart?: boolean | undefined;
  /** Enter looks for it, and does not send the Form that it is inside of. */
  onSearch?: (() => void) | undefined;
}

/** What to look for, with a button that empties it. When the server is the one that looks, it goes in Filters. */
export function SearchInput({
  value,
  onChange,
  disabled = false,
  apart = false,
  onSearch,
  ...options
}: SearchInputProps) {
  const t = useTexts();
  const box = useRef<HTMLDivElement>(null);
  return (
    <Field {...options}>
      {(control) => (
        <div ref={box} className={styles.box}>
          <input
            {...control}
            type="search"
            // The id of no form: it is of none.
            form={apart ? "" : undefined}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            className={classes(field.box, styles.input)}
            disabled={disabled}
            value={value}
            onKeyDown={(event) => {
              if (event.key !== "Enter" || onSearch === undefined) return;
              event.preventDefault();
              onSearch();
            }}
            onChange={(event) => {
              onChange(event.target.value);
            }}
          />
          {value !== "" && !disabled && (
            <div className={styles.clear}>
              <IconButton
                icon="close"
                size="small"
                label={t.searchInput.clear(options.label)}
                onPress={() => {
                  onChange("");
                  // The button goes away, and the keyboard goes on from here.
                  box.current?.querySelector("input")?.focus();
                }}
              />
            </div>
          )}
        </div>
      )}
    </Field>
  );
}
