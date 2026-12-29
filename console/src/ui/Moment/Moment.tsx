import { useEffect, useState } from "react";

import { useFormats } from "#i18n";

import { classes } from "../classes";
import { Identifier } from "../Identifier/Identifier";
import { Tooltip } from "../Tooltip/Tooltip";
import styles from "./Moment.module.css";

export interface MomentProps {
  /** When, as the server gives it: RFC 3339, in UTC. */
  at: string;
  /** Also as the server wrote it, to its last decimal and to be copied: in the details of one thing. In a list the mouse shows it. */
  exact?: boolean | undefined;
  /** Its day, and under it how long ago: in a row of a list. Whole, it is shown to who points at it or takes the focus to it, and is said by a screen reader. */
  dateOnly?: boolean | undefined;
  /** Only its time: under a title that says the day. */
  timeOnly?: boolean | undefined;
}

/** A moment: its date in the language and in the time of whoever looks, and how long ago it was, or how long is left. */
export function Moment({ at, exact = false, dateOnly = false, timeOnly = false }: MomentProps) {
  const { date, dateTime, time } = useFormats();
  // The dates of an object are as KMIP or a client wrote them.
  if (Number.isNaN(Date.parse(at))) return <span lang="en">{at}</span>;
  if (dateOnly)
    return (
      <span className={classes(styles.moment, styles.short)}>
        <time dateTime={at}>
          <Tooltip quiet hint={dateTime(at)}>
            {date(at)}
          </Tooltip>
        </time>
        <Ago key={at} at={at} />
      </span>
    );
  return (
    <span className={styles.moment}>
      <time dateTime={at} title={at}>
        {timeOnly ? time(at) : dateTime(at)}
      </time>
      {!timeOnly && <Ago key={at} at={at} />}
      {exact && <Identifier>{at}</Identifier>}
    </span>
  );
}

/** It goes on while the page is open. With another moment it is another one, and looks at the clock again. */
function Ago({ at }: { at: string }) {
  const { ago } = useFormats();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => {
      setNow(Date.now());
    }, 15_000);
    return () => {
      clearInterval(timer);
    };
  }, []);
  return <span className={styles.ago}>{ago(at, now)}</span>;
}
