import { type ReactNode, use, useEffect, useMemo, useRef, useState } from "react";

import { cut, visible } from "#lib/visible";

import { Button } from "../Button/Button";
import { errorsOf, FormContext } from "../Form/findings";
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
  /** Why the list did not come: what the server finds wrong in a filter is said at the control with its `path`. */
  error?: Error | null | undefined;
  /** The controls that are always seen: three or four. */
  children: ReactNode;
}

/** The filters of a list, in a row, and what is filtered, which is taken away one by one or whole. */
export function Filters({ applied, onClear, onSubmit, more, error, children }: FiltersProps) {
  const t = useTexts();
  const around = use(FormContext);
  const wrong = useMemo(() => ({ ...around, errors: errorsOf(error) }), [around, error]);
  const form = useRef<HTMLFormElement>(null);
  const chips = useRef<HTMLDivElement>(null);
  const apart = useRef<HTMLDivElement>(null);
  const pressed = useRef(false);
  // It opens when one of them comes into use, and after that it is of whoever uses the page.
  const isUsed = more !== undefined && more.inUse > 0;
  const [rest, setRest] = useState({ open: isUsed, isUsed });
  // They are not drawn until they are opened: some ask the server for the names that they offer.
  const [wasOpen, setWasOpen] = useState(rest.open);
  if (rest.open && !wasOpen) setWasOpen(true);
  if (rest.isUsed !== isUsed) setRest({ open: isUsed || rest.open, isUsed });
  const said = applied.map(({ label, value }) => `${label}: ${cut(visible(value))}`);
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
    <FormContext value={wrong}>
      <form
        ref={form}
        role="search"
        aria-label={t.filters.label}
        className={styles.filters}
        // The browser goes to what is wrong at once, before React draws: it has to be seen by then.
        onInvalidCapture={() => {
          if (apart.current !== null) apart.current.hidden = false;
          setRest({ ...rest, open: true });
        }}
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit?.();
        }}
      >
        <div className={styles.controls}>
          {children}
          <div className={styles.buttons}>
            {onSubmit !== undefined && <Button submit icon="search" label={t.filters.submit} />}
            {more !== undefined && (
              <Button
                label={t.filters.more(more.inUse)}
                tone="quiet"
                icon="chevron-down"
                expanded={rest.open}
                onPress={() => {
                  setRest({ ...rest, open: !rest.open });
                }}
              />
            )}
          </div>
        </div>
        {more !== undefined && (
          <div ref={apart} hidden={!rest.open}>
            {wasOpen && <div className={styles.controls}>{more.controls}</div>}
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
    </FormContext>
  );
}
