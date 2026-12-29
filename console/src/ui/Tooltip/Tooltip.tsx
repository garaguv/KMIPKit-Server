import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { Link as RouterLink } from "react-router";

import type { ConsolePath } from "#lib/path";

import { classes } from "../classes";
import { place } from "../popover";
import styles from "./Tooltip.module.css";

export interface TooltipProps {
  /** What is said of it, in a sentence. What has to be read is in the page, and not here. */
  hint: string;
  /** It looks as the text around it until it is pointed at or has the focus: where every row has one. */
  quiet?: boolean | undefined;
  /** Only the mouse shows it, and the keyboard does not stop in it: in the rows of a table, for what another place says to all. */
  passing?: boolean | undefined;
  /** What it explains: a word, or with `to` anything that goes somewhere when it is pressed, as a StatusBadge that takes to why it is so. */
  children: ReactNode;
  to?: ConsolePath | undefined;
}

/** A word with an explanation that the mouse, the focus or a finger on it shows. Escape hides it. */
export function Tooltip({ hint, children, quiet = false, passing = false, to }: TooltipProps) {
  const id = useId();
  const word = useRef<HTMLSpanElement>(null);
  const tip = useRef<HTMLSpanElement>(null);
  const [open, setOpen] = useState(false);
  const show = () => {
    setOpen(true);
  };
  const hide = () => {
    setOpen(false);
  };
  useEffect(() => {
    if (!open || tip.current === null || word.current === null) return undefined;
    const popover = tip.current;
    popover.togglePopover(true);
    place(popover, word.current);
    // The mouse shows it and the focus may be anywhere.
    const onKey = ({ key }: KeyboardEvent) => {
      if (key === "Escape") hide();
    };
    document.addEventListener("keydown", onKey);
    // It does not go with the page.
    window.addEventListener("scroll", hide, { capture: true });
    return () => {
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("scroll", hide, { capture: true });
      popover.togglePopover(false);
    };
  }, [open]);

  return (
    <span className={styles.around} onPointerEnter={show} onPointerLeave={hide}>
      <span ref={word} aria-describedby={passing ? id : undefined}>
        {passing ? (
          children
        ) : to === undefined ? (
          <button
            type="button"
            aria-describedby={id}
            className={classes(styles.word, quiet && styles.quiet)}
            onFocus={show}
            onBlur={hide}
            onClick={show}
          >
            {children}
          </button>
        ) : (
          <RouterLink
            to={to}
            aria-describedby={id}
            className={styles.goes ?? ""}
            onFocus={show}
            onBlur={hide}
            onClick={hide}
          >
            {children}
          </RouterLink>
        )}
      </span>
      <span ref={tip} id={id} role="tooltip" popover="manual" className={styles.tip}>
        {hint}
      </span>
    </span>
  );
}
