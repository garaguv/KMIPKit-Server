import type { ReactNode } from "react";

import { Heading } from "../Heading/Heading";
import { SectionHead } from "../Section/SectionHead";
import type { HeadingLevel } from "../vocabulary";
import styles from "./Card.module.css";

export interface CardProps {
  title: string;
  /** What it is, in a line. */
  description?: string | undefined;
  /** Buttons at the right of the title. */
  actions?: ReactNode;
  /** One more than that of what it is inside. */
  level?: Exclude<HeadingLevel, 1> | undefined;
  children: ReactNode;
}

/** A thing in a box, with its title: one among others, in a Grid most often. */
export function Card({ title, description, actions, level = 2, children }: CardProps) {
  return (
    <div className={styles.card}>
      <SectionHead description={description} actions={actions}>
        <Heading level={level}>{title}</Heading>
      </SectionHead>
      {children}
    </div>
  );
}
