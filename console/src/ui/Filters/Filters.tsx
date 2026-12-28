import { type ReactNode, useEffect, useRef } from "react";

import { Button } from "../Button/Button";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import styles from "./Filters.module.css";

export interface FiltersProps {
  /** By what the list that is seen was filtered: the name of each filter, and what it was given. */
  applied: readonly { label: string; value: string }[];
  /** Takes all of them away. */
  onClear: () => void;
  /**
   * Asks the server with what is written, when the button or Enter are pressed: each time leaves a line in the
   * audit trail. Without it each filter counts as it is changed, for a list that is here whole.
   */
  onSubmit?: (() => void) | undefined;
  /** The controls. */
  children: ReactNode;
}

/** The filters of a list, in a row, with what is filtered said in words. */
export function Filters({ applied, onClear, onSubmit, children }: FiltersProps) {
  const t = useTexts();
  const form = useRef<HTMLFormElement>(null);
  const pressed = useRef(false);
  const any = applied.length > 0;
  useEffect(() => {
    // The button goes away with the filters, and takes the focus of who pressed it.
    if (!any && pressed.current && document.activeElement === document.body)
      form.current?.querySelector<HTMLElement>("input, select")?.focus();
    pressed.current = false;
  }, [any]);

  return (
    <form
      ref={form}
      role="search"
      aria-label={t.filters.label}
      className={styles.filters}
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit?.();
      }}
    >
      <div className={styles.controls}>
        {children}
        {onSubmit !== undefined && (
          <div className={styles.submit}>
            <Button submit icon="search" label={t.filters.submit} />
          </div>
        )}
      </div>
      <div className={styles.applied}>
        {/* A screen reader says it when it changes. */}
        <div role="status">
          {any && (
            <Text size="small" muted>
              {t.filters.applied(applied.map(({ label, value }) => `${label}: ${value}`))}
            </Text>
          )}
        </div>
        {any && (
          <Button
            label={t.filters.clear}
            icon="close"
            size="small"
            onPress={() => {
              pressed.current = true;
              onClear();
            }}
          />
        )}
      </div>
    </form>
  );
}
