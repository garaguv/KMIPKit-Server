import { useEffect, useState } from "react";

import { useFormats } from "#i18n";

import { Identifier } from "../Identifier/Identifier";
import styles from "./Moment.module.css";

export interface MomentProps {
  /** When, as the server gives it: RFC 3339, in UTC. */
  at: string;
  /** Also as the server wrote it, to its last decimal and to be copied: in the details of one thing. In a list the mouse shows it. */
  exact?: boolean | undefined;
  /** Only its time: under a title that says the day. */
  timeOnly?: boolean | undefined;
}

/** A moment: its date in the language and in the time of whoever looks, and how long ago it was, or how long is left. */
export function Moment({ at, exact = false, timeOnly = false }: MomentProps) {
  const { dateTime, time } = useFormats();
  // The dates of an object are as KMIP or a client wrote them.
  if (Number.isNaN(Date.parse(at))) return <span lang="en">{at}</span>;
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
