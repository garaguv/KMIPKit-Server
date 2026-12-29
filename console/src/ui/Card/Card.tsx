import type { ReactNode } from "react";

import type { ConsolePath } from "#lib/path";

import { classes } from "../classes";
import { Heading } from "../Heading/Heading";
import { Icon, type IconName } from "../Icon/Icon";
import { Link } from "../Link/Link";
import { SectionHead } from "../Section/SectionHead";
import type { HeadingLevel } from "../vocabulary";
import styles from "./Card.module.css";

export interface CardProps {
  title: string;
  /** What it is, in a line. */
  description?: string | undefined;
  /** Buttons at the right of the title. */
  actions?: ReactNode;
  /** It goes to a screen, and is pressed whole: its title is the link, and nothing else in it is pressed. */
  to?: ConsolePath | undefined;
  /** Over the title of one that goes to a screen: what is done there. */
  icon?: IconName | undefined;
  /** One more than that of what it is inside. */
  level?: Exclude<HeadingLevel, 1> | undefined;
  children?: ReactNode;
}

/** A thing in a box, with its title: one among others, in a Grid most often. */
export function Card({ title, description, actions, to, icon, level = 2, children }: CardProps) {
  return (
    <div className={classes(styles.card, to !== undefined && styles.goes)}>
      {icon !== undefined && <Icon name={icon} size="large" />}
      <SectionHead description={description} actions={actions}>
        <Heading level={level}>{to === undefined ? title : <Link to={to}>{title}</Link>}</Heading>
      </SectionHead>
      {children}
    </div>
  );
}
