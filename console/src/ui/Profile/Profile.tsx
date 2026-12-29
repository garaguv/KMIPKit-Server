import { type ReactNode, type ToggleEvent, useId, useRef } from "react";

import { classes } from "../classes";
import { Name } from "../Name/Name";
import { place } from "../popover";
import { useTexts } from "../texts";
import { faceOf, initialsOf } from "./face";
import styles from "./Profile.module.css";

export interface ProfileProps {
  /** The name of who is here. Its face is made from it. */
  name: string;
  /** Whose user it is, under the name. */
  of: string;
  /** What it opens: what they may do, their choices, and how to leave. `close` is for what opens a dialog, which goes outside. */
  children: (close: () => void) => ReactNode;
}

/** Who is here, at the foot of the navigation, and over it what is theirs. */
export function Profile({ name, of, children }: ProfileProps) {
  const t = useTexts();
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);

  function onToggle({ currentTarget, newState }: ToggleEvent<HTMLDivElement>) {
    if (newState !== "open" || button.current === null) return;
    place(currentTarget, button.current);
    currentTarget.focus({ preventScroll: true });
  }

  return (
    <>
      <button
        ref={button}
        type="button"
        aria-haspopup="dialog"
        popoverTarget={id}
        title={t.profile}
        className={styles.profile}
      >
        <span aria-hidden className={classes(styles.face, styles[faceOf(name)])}>
          {initialsOf(name)}
        </span>
        <span className={styles.who}>
          <span className={styles.name}>
            <Name>{name}</Name>
          </span>
          <span className={styles.of}>
            <Name>{of}</Name>
          </span>
        </span>
      </button>
      <div
        id={id}
        role="dialog"
        aria-label={t.profile}
        tabIndex={-1}
        popover="auto"
        className={styles.panel}
        // Before it is seen, and again when it has a size.
        onBeforeToggle={({ currentTarget }) => {
          if (button.current !== null) place(currentTarget, button.current);
        }}
        onToggle={onToggle}
      >
        {children(() => {
          // The focus goes back to the button.
          document.getElementById(id)?.togglePopover(false);
        })}
      </div>
    </>
  );
}
