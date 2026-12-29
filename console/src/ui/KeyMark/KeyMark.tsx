import type { StableName } from "#lib/sentence";

import { classes } from "../classes";
import { drawingOf, materialOf } from "./blade";
import styles from "./KeyMark.module.css";

export interface KeyMarkProps {
  /** The Unique Identifier of the object, which cuts the blade: never a part of the key. */
  identifier: string;
  /** Its state, as the server gives it: the metal. A StatusBadge says it in words, near. Without it, it is not known here. */
  state?: StableName | undefined;
  /** `large` is that of its own page. */
  size?: "medium" | "large" | undefined;
}

/**
 * The blade of an object, by which it is known at a glance in a list, on its page and in an answer. The same
 * identifier has always the same one. A screen reader says nothing of it: the identifier and the state are said.
 */
export function KeyMark({ identifier, state, size = "medium" }: KeyMarkProps) {
  const material = state === undefined ? "unknown" : materialOf(state);
  return (
    <svg
      aria-hidden
      viewBox="0 0 46 16"
      className={classes(styles.mark, styles[size], styles[material])}
    >
      <path d={drawingOf(identifier, material === "broken")} />
    </svg>
  );
}
