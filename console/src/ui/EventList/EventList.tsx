import { type ReactNode, useState } from "react";

import { useFormats } from "#i18n";

import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { InsideLinkContext } from "../insideLink";
import { Moment } from "../Moment/Moment";
import { Name } from "../Name/Name";
import { ObjectName } from "../ObjectName/ObjectName";
import { TenantName } from "../TenantName/TenantName";
import styles from "./EventList.module.css";

export interface EventItem {
  /** What tells it from the others: the number of the line. */
  key: string;
  at: string;
  /** What was done, by its name: "Signature Verify". */
  title: string;
  /** Who did it: the client and its user, or the server by itself. In a list where nobody is known, as what is open in the journal, no room is kept for it. */
  who?: string | null | undefined;
  /** Its tenant, in a server with several: under who did it or, where nobody is known, under its object. */
  tenant?: string | undefined;
  /** The Unique Identifier of the object it was done to, which has its KeyMark, if it was to something. In a list of one thing nobody has it, and there is no room kept for it. */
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
  /** Each day has its title, and each line only its hour: for a log. It is a heading of level 2. */
  byDay?: boolean | undefined;
}

/** Things that happened, a line for each with when, who, what, to what and how it ended. Each one opens. */
export function EventList({ label, items, byDay = false }: EventListProps) {
  const { day } = useFormats();
  const days = items.map(({ at }) =>
    byDay && !Number.isNaN(Date.parse(at)) ? day(at) : undefined,
  );
  const ofMany = items.some(({ about }) => typeof about === "string");
  const bySomebody = items.some(({ who }) => typeof who === "string");
  return (
    <ol aria-label={label} className={classes(styles.list, byDay && styles.byDay)}>
      {items.map(({ key, ...item }, index) => (
        <li key={key} className={styles.item}>
          {days[index] !== undefined && days[index] !== days[index - 1] && (
            <h2 className={styles.day}>{days[index]}</h2>
          )}
          <Event {...item} {...{ byDay, ofMany, bySomebody }} />
        </li>
      ))}
    </ol>
  );
}

function Event({
  at,
  title,
  who,
  tenant,
  about,
  status,
  details,
  byDay,
  ofMany,
  bySomebody,
}: Omit<EventItem, "key"> & { byDay: boolean; ofMany: boolean; bySomebody: boolean }) {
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
          <Moment at={at} timeOnly={byDay} />
          {bySomebody && (
            <span className={styles.who}>
              {typeof who === "string" && <Name>{who}</Name>}
              {tenant !== undefined && <br />}
              <TenantName>{tenant}</TenantName>
            </span>
          )}
          <span className={styles.title}>{title}</span>
          {ofMany && (
            <span className={styles.about}>
              {typeof about === "string" && (
                <ObjectName id={about} tenant={bySomebody ? undefined : tenant} />
              )}
            </span>
          )}
          <span>{status}</span>
        </InsideLinkContext>
      </summary>
      {open && <div className={styles.details}>{details}</div>}
    </details>
  );
}
