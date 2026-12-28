import type { ReactNode } from "react";
import { Link as RouterLink } from "react-router";

import { type ConsolePath, isConsolePath } from "#lib/path";

import { InsideLinkContext } from "../insideLink";
import styles from "./Link.module.css";

export interface LinkProps {
  /** A path of the console: `/objects/${encodeURIComponent(id)}`. */
  to: ConsolePath;
  children: ReactNode;
}

/** Goes to another screen of the console, and nowhere else: what is not a path of it is only a text. */
export function Link({ to, children }: LinkProps) {
  if (!isConsolePath(to)) return <span>{children}</span>;
  return (
    <RouterLink to={to} className={styles.link}>
      <InsideLinkContext value>{children}</InsideLinkContext>
    </RouterLink>
  );
}
