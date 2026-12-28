import { classes } from "../classes";
import styles from "./Skeleton.module.css";

export interface SkeletonProps {
  /** What it stands for: lines of text, the rows of a table, or the cards of a Grid. */
  shape?: "text" | "table" | "cards" | undefined;
}

const parts = { text: [1, 2, 3], table: [1, 2, 3, 4, 5, 6], cards: [1, 2, 3] };

/** The place of what is coming, so that the page does not jump. DataView puts it, and says it aloud. */
export function Skeleton({ shape = "text" }: SkeletonProps) {
  return (
    <div aria-hidden className={classes(styles.skeleton, styles[shape])}>
      {parts[shape].map((part) => (
        <div key={part} className={styles.part} />
      ))}
    </div>
  );
}
