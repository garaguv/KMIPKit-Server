import { type ReactNode, useEffect, useRef } from "react";

import { Button } from "../Button/Button";
import { Disclosure } from "../Disclosure/Disclosure";
import { Icon } from "../Icon/Icon";
import { useTexts } from "../texts";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./Filters.module.css";

export interface FiltersProps {
  /** By what the list that is seen was filtered: the name of each filter, what it was given, and what takes that one away. */
  applied: readonly { label: string; value: string; onRemove?: (() => void) | undefined }[];
  /** Takes all of them away. */
  onClear: () => void;
  /**
   * Asks the server with what is written, when the button or Enter are pressed: each time leaves a line in the
   * audit trail. Without it each filter counts as it is changed, for a list that is here whole.
   */
  onSubmit?: (() => void) | undefined;
  /** The controls that are seldom used, which open apart, and how many of them the list was filtered by. */
  more?: { inUse: number; controls: ReactNode } | undefined;
  /** The controls that are always seen: three or four. */
  children: ReactNode;
}

/** The filters of a list, in a row, and what is filtered, which is taken away one by one or whole. */
export function Filters({ applied, onClear, onSubmit, more, children }: FiltersProps) {
  const t = useTexts();
  const form = useRef<HTMLFormElement>(null);
  const chips = useRef<HTMLDivElement>(null);
  const pressed = useRef(false);
  const said = applied.map(({ label, value }) => `${label}: ${value}`);
  useEffect(() => {
    // What was pressed goes away with its filter, and takes the focus of who pressed it.
    if (pressed.current && document.activeElement === document.body)
      (
        chips.current?.querySelector("button") ??
        form.current?.querySelector<HTMLElement>("input, select")
      )?.focus();
    pressed.current = false;
  }, [applied.length]);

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
      {more !== undefined && (
        <div className={styles.more}>
          <Disclosure title={t.filters.more(more.inUse)} open={more.inUse > 0}>
            <div className={styles.controls}>{more.controls}</div>
          </Disclosure>
        </div>
      )}
      {/* A screen reader says it when it changes. */}
      <div role="status" className={styles.said}>
        {applied.length > 0 && <VisuallyHidden>{t.filters.applied(said)}</VisuallyHidden>}
      </div>
      {applied.length > 0 && (
        <div ref={chips} className={styles.applied}>
          {applied.map(({ label, onRemove }, index) =>
            onRemove === undefined ? (
              <span key={label} className={styles.chip}>
                {said[index]}
              </span>
            ) : (
              <button
                key={label}
                type="button"
                aria-label={t.filters.remove(said[index] ?? "")}
                className={styles.chip}
                onClick={() => {
                  pressed.current = true;
                  onRemove();
                }}
              >
                <span>{said[index]}</span>
                <Icon name="close" />
              </button>
            ),
          )}
          <Button
            label={t.filters.clear}
            tone="quiet"
            size="small"
            onPress={() => {
              pressed.current = true;
              onClear();
            }}
          />
        </div>
      )}
    </form>
  );
}
