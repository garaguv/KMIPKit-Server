import { type ReactNode, useId } from "react";

import { Heading } from "../Heading/Heading";
import type { HeadingLevel } from "../vocabulary";
import { SectionHead } from "./SectionHead";
import styles from "./Section.module.css";

export interface SectionProps {
  title: string;
  /** What this part is, in a line. */
  description?: string | undefined;
  /** Buttons at the right of the title. */
  actions?: ReactNode;
  /** One more than that of what it is inside. */
  level?: Exclude<HeadingLevel, 1> | undefined;
  children: ReactNode;
}

/** A part of a page with its title. In a box of its own it is a Card. */
export function Section({ title, description, actions, level = 2, children }: SectionProps) {
  const id = useId();
  return (
    <section aria-labelledby={id} className={styles.section}>
      <SectionHead description={description} actions={actions}>
        <Heading level={level} id={id}>
          {title}
        </Heading>
      </SectionHead>
      {children}
    </section>
  );
}
