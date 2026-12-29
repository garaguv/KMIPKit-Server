import { useTexts } from "../texts";
import styles from "./Code.module.css";

export interface CodeProps {
  /** Several lines, as they are, with a scroll of its own. It needs a `label`. */
  block?: boolean | undefined;
  /** What the block is, for a screen reader: "The configuration". */
  label?: string | undefined;
  /** Without its box, for the name that a thing has in KMIP, said beside its word: the word is what is read. */
  quiet?: boolean | undefined;
  children: string;
}

/** What is copied letter by letter: an identifier, a fingerprint, a value, the name of a setting. */
export function Code({ block = false, label, quiet = false, children }: CodeProps) {
  const t = useTexts();
  if (!block) return <code className={quiet ? styles.quiet : styles.inline}>{children}</code>;
  return (
    // It scrolls, so the keyboard has to reach it.
    <div role="region" aria-label={label ?? t.code} tabIndex={0} className={styles.block}>
      <pre>
        <code className={styles.code}>{children}</code>
      </pre>
    </div>
  );
}
