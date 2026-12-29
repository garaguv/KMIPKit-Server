import type { ReactNode } from "react";

import { still } from "#lib/visible";

import type { HeadingLevel } from "../vocabulary";
import styles from "./Heading.module.css";

export interface HeadingProps {
  /** How deep it is. No level is jumped; the 1 is of PageHeader. */
  level: HeadingLevel;
  /** To name a region with it (`aria-labelledby`), made with `useId`. */
  id?: string | undefined;
  children: ReactNode;
}

const sizes = { 1: styles.one, 2: styles.two, 3: styles.three, 4: styles.four };

/** The title of a part of the page. */
export function Heading({ level, id, children }: HeadingProps) {
  const Tag = `h${level}` as const;
  return (
    // The shell takes the focus to the heading of the page when the route changes.
    <Tag id={id} className={sizes[level]} tabIndex={level === 1 ? -1 : undefined}>
      {typeof children === "string" ? still(children) : children}
    </Tag>
  );
}
