import { type DiffLine, diffPlaces } from "#lib/diff";

import { classes } from "../classes";
import { CopyButton } from "../CopyButton/CopyButton";
import { useTexts } from "../texts";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./Diff.module.css";

export interface DiffProps {
  /** What changes: "The change of the file". */
  label: string;
  /** What `diff -U0` writes: only the lines that change. In the place of a secret the server puts `<secret>`. */
  diff: string;
}

const signs = { removed: "-", added: "+" };

/** What a change does to a file: the lines it takes out and those it puts in, with their numbers. It is copied as it came. */
export function Diff({ label, diff }: DiffProps) {
  const t = useTexts();
  return (
    <div className={styles.diff}>
      <div className={styles.head}>
        <span className={styles.label}>{label}</span>
        <CopyButton label={t.diff.copy} text={diff} />
      </div>
      {/* It scrolls, so the keyboard has to reach it. */}
      <div role="region" aria-label={label} tabIndex={0} className={styles.lines}>
        {diffPlaces(diff).map((lines) => (
          <ul key={keyOf(lines[0])} className={styles.place}>
            {lines.map((line) => (
              <li key={keyOf(line)} className={classes(styles.line, styles[line.kind])}>
                <span aria-hidden className={styles.number}>
                  {line.number}
                </span>
                <span aria-hidden>{signs[line.kind]}</span>
                <VisuallyHidden>{t.diff[line.kind](line.number)}</VisuallyHidden>
                <code>{line.text}</code>
              </li>
            ))}
          </ul>
        ))}
      </div>
    </div>
  );
}

const keyOf = (line: DiffLine | undefined) => `${line?.kind ?? ""}${line?.number ?? 0}`;
