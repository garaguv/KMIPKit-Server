import { visible } from "#lib/visible";

import { useTexts } from "../texts";
import styles from "./Code.module.css";

export interface CodeProps {
  /** Several lines, as they are, with a scroll of its own. It needs a `label`. */
  block?: boolean | undefined;
  /** With no box and less seen: the name in KMIP, or the place in the file, of what has a word that is read. */
  quiet?: boolean | undefined;
  /** What the block is, for a screen reader: "The configuration". */
  label?: string | undefined;
  children: string;
}

/** What is copied letter by letter: an identifier, a fingerprint, a value, the name of a setting. */
export function Code({ block = false, quiet = false, label, children }: CodeProps) {
  const t = useTexts();
  if (!block)
    return <code className={quiet ? styles.quiet : styles.inline}>{visible(children)}</code>;
  return (
    // It scrolls, so the keyboard has to reach it.
    <div role="region" aria-label={label ?? t.code} tabIndex={0} className={styles.block}>
      <pre>
        <code className={styles.code}>{children}</code>
      </pre>
    </div>
  );
}
