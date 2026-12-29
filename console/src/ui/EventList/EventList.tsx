import { type ReactNode, useState } from "react";

import { Icon } from "../Icon/Icon";
import { Identifier } from "../Identifier/Identifier";
import { InsideLinkContext } from "../insideLink";
import { KeyMark } from "../KeyMark/KeyMark";
import { Moment } from "../Moment/Moment";
import styles from "./EventList.module.css";

export interface EventItem {
  /** What tells it from the others: the number of the line. */
  key: string;
  at: string;
  /** What was done, by its name: "Signature Verify". */
  title: string;
  /** Who did it: the client and its user, or the server by itself. In a list where nobody is known, as what is open in the journal, no room is kept for it. */
  who?: string | null | undefined;
  /** The identifier of the object it was done to, if it was to one: it goes after its KeyMark. In a list of one thing nobody has it, and there is no room kept for it. */
  about?: string | null | undefined;
  /** How it ended: a StatusBadge. */
  status?: ReactNode;
  /** The rest, when it is opened: a KeyValueList most often. */
  details: ReactNode;
}

export interface EventListProps {
  /** What happened, and to what: "The audit trail of this object". */
  label: string;
  /** In the order in which the server gives them. */
  items: readonly EventItem[];
}

/** Things that happened, a line for each with who, what, to what and how it ended. Each one opens. */
export function EventList({ label, items }: EventListProps) {
  const ofMany = items.some(({ about }) => typeof about === "string");
  const bySomebody = items.some(({ who }) => typeof who === "string");
  return (
    <ol aria-label={label} className={styles.list}>
      {items.map(({ key, ...item }) => (
        <li key={key} className={styles.item}>
          <Event {...item} ofMany={ofMany} bySomebody={bySomebody} />
        </li>
      ))}
    </ol>
  );
}

function Event({
  at,
  title,
  who,
  about,
  status,
  details,
  ofMany,
  bySomebody,
}: Omit<EventItem, "key"> & { ofMany: boolean; bySomebody: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <details
      onToggle={(event) => {
        setOpen(event.currentTarget.open);
      }}
    >
      <summary className={styles.line}>
        <Icon name="chevron-right" />
        {/* The line is pressed whole. */}
        <InsideLinkContext value>
          <Moment at={at} />
          <span className={styles.title}>{title}</span>
          {ofMany && (
            <span className={styles.about}>
              {typeof about === "string" && (
                <>
                  <KeyMark identifier={about} />
                  <Identifier>{about}</Identifier>
                </>
              )}
            </span>
          )}
          {bySomebody && <span className={styles.who}>{who}</span>}
          <span>{status}</span>
        </InsideLinkContext>
      </summary>
      {open && <div className={styles.details}>{details}</div>}
    </details>
  );
}
