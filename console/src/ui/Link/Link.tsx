import type { ReactNode } from "react";
import { Link as RouterLink } from "react-router";

import { type ConsolePath, isConsolePath } from "#lib/path";

import button from "../Button/Button.module.css";
import { classes } from "../classes";
import { InsideLinkContext } from "../insideLink";
import styles from "./Link.module.css";

export interface LinkProps {
  /** A path of the console: `/objects/${encodeURIComponent(id)}`. */
  to: ConsolePath;
  /** It is drawn as a Button: for the screen where the thing of this one is worked with. */
  asButton?: boolean | undefined;
  children: ReactNode;
}

/** Goes to another screen of the console, and nowhere else: what is not a path of it is only a text. */
export function Link({ to, asButton = false, children }: LinkProps) {
  if (!isConsolePath(to)) return <span>{children}</span>;
  return (
    <RouterLink
      to={to}
      className={
        asButton
          ? classes(button.button, button.neutral, button.medium, styles.button)
          : styles.link
      }
    >
      <InsideLinkContext value>{children}</InsideLinkContext>
    </RouterLink>
  );
}
