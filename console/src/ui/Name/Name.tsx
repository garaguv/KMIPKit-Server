import { cut, visible } from "#lib/visible";

import styles from "./Name.module.css";

export interface NameProps {
  /** On the page of what it names. In a list a long one is cut, and is whole in its tooltip. */
  whole?: boolean | undefined;
  /** As it came. What is not seen in it, as a new line or a mark of direction, is written. */
  children: string;
}

/** A name, or any text, that somebody from outside wrote: of an object, a client, a user, a certificate. */
export function Name({ whole = false, children }: NameProps) {
  const seen = visible(children);
  const shown = whole ? seen : cut(seen);
  return (
    <bdi className={styles.name} title={shown === seen ? undefined : seen}>
      {shown}
    </bdi>
  );
}
