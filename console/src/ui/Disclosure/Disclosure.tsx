import { type ReactNode, useState } from "react";

import { useUnder } from "../Field/under";
import { useErrorsIn } from "../Form/findings";
import { Icon } from "../Icon/Icon";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { useTexts } from "../texts";
import styles from "./Disclosure.module.css";

export interface DisclosureProps {
  title: string;
  /** What it is, in a line. It is seen while it is closed too. */
  description?: string | undefined;
  /** It begins open. After that it is of whoever uses the page. */
  open?: boolean | undefined;
  /** Its place in what is sent, as the server writes it: `clients[1]`. */
  path?: string | undefined;
  /** It is open now, whoever opened it: to keep in the address which one is. */
  onOpen?: (() => void) | undefined;
  children: ReactNode;
}

/** What is wrong with what is written in a part, by what the browser knows. */
const wrongIn = (part: Element) =>
  Array.from(
    part.querySelectorAll<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(
      "input, select, textarea",
    ),
  ).filter((it) => !it.validity.valid).length;

/** A part that opens and closes, for what is not always looked at. Its head says if something inside is wrong. */
export function Disclosure({
  title,
  description,
  open = false,
  path,
  onOpen,
  children,
}: DisclosureProps) {
  const t = useTexts();
  const errors = useErrorsIn(path);
  const { under } = useUnder({ hint: undefined, error: undefined, path, onlyHere: true });
  const [now, setNow] = useState({ open, opened: open, wrong: 0 });
  const wrong = errors.length + (now.open ? 0 : now.wrong);
  return (
    <details
      open={open}
      className={styles.part}
      onToggle={(event) => {
        // That of a part inside of this one comes here too.
        if (event.target !== event.currentTarget) return;
        const { open: isOpen } = event.currentTarget;
        const inside = isOpen ? 0 : wrongIn(event.currentTarget);
        setNow({ open: isOpen, opened: true, wrong: inside });
        if (isOpen) onOpen?.();
      }}
    >
      <summary className={styles.head} data-path={path}>
        <Icon name="chevron-right" />
        <span className={styles.titles}>
          <span className={styles.title}>{title}</span>
          {description !== undefined && <span className={styles.description}>{description}</span>}
        </span>
        {wrong > 0 && <StatusBadge tone="danger" label={t.disclosure.wrong(wrong)} />}
      </summary>
      {/* What was never opened is not drawn, which matters with a hundred of them. What is wrong inside has to
          be there, to go to it. */}
      {(now.opened || errors.length > 0) && (
        <div className={styles.inside}>
          {under}
          {children}
        </div>
      )}
    </details>
  );
}
