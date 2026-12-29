import { type ReactNode, useEffect, useLayoutEffect, useRef } from "react";

import { classes } from "../classes";
import styles from "./Modal.module.css";

export type ModalProps = {
  open: boolean;
  /** The browser closed it, with Escape. */
  onClose: () => void;
  /** In the middle of the page; near its top, for what grows and shrinks while one writes; or at its left, from top to bottom. */
  place: "middle" | "top" | "side";
  children: ReactNode;
} & ({ "aria-label": string } | { "aria-labelledby": string });

function toTitleIfLost() {
  if (document.activeElement === document.body)
    document.querySelector("h1")?.focus({ preventScroll: true });
}

/**
 * A <dialog> of the browser over the page: it keeps the focus inside, gives it back to what had it, and
 * Escape closes it. Only for ui/: Dialog, Jump, and the navigation of a phone.
 */
export function Modal({ open, onClose, place, children, ...name }: ModalProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  /** What had the focus back, until something else has it. */
  const opener = useRef<Element>(null);
  // Before the page is drawn, so that a dialog that goes away still gives the focus back.
  useLayoutEffect(() => {
    const element = dialog.current;
    if (!open || element === null) return undefined;
    element.showModal();
    return () => {
      element.close();
      // What opened it may be gone, as the button of a change that is done: one goes on from the title of the page.
      toTitleIfLost();
      opener.current = document.activeElement;
    };
  }, [open]);
  // Or it goes later, when the answer of what was done is drawn.
  useEffect(() => {
    if (open || opener.current?.isConnected !== false) return;
    opener.current = null;
    toTitleIfLost();
  });
  return (
    <dialog
      ref={dialog}
      {...name}
      className={classes(styles.modal, styles[place])}
      onClose={() => {
        // When the page closed it, `open` is false already; and this comes late, when it may be open again.
        if (open && dialog.current?.open === false) onClose();
      }}
    >
      {open && children}
    </dialog>
  );
}
