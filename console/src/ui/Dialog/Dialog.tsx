import { type ReactNode, useId } from "react";

import { Heading } from "../Heading/Heading";
import { IconButton } from "../IconButton/IconButton";
import { useTexts } from "../texts";
import styles from "./Dialog.module.css";
import { Modal } from "./Modal";

export interface DialogProps {
  /** It stays in the page while it is closed, so that the focus goes back to what opened it. */
  open: boolean;
  /** Asked for with Escape or with the button that closes it. The page answers with `open={false}`. */
  onClose: () => void;
  title: string;
  /** Buttons at the end. With a Form inside they are those of the form. */
  actions?: ReactNode;
  children: ReactNode;
}

/** Something to finish or to leave before going on with the page. To confirm an action, ConfirmDialog. */
export function Dialog({ open, onClose, title, actions, children }: DialogProps) {
  const id = useId();
  const t = useTexts();
  return (
    <Modal open={open} onClose={onClose} place="middle" aria-labelledby={id}>
      <div className={styles.inside}>
        <Heading level={2} id={id}>
          {title}
        </Heading>
        {children}
        {actions !== undefined && <div className={styles.actions}>{actions}</div>}
        {/* The last, so that the first focus is of what the dialog asks. */}
        <div className={styles.close}>
          <IconButton icon="close" label={t.close} onPress={onClose} />
        </div>
      </div>
    </Modal>
  );
}
