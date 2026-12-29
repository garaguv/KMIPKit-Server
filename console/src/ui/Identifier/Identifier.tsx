import { use } from "react";

import type { ConsolePath } from "#lib/path";
import { visible } from "#lib/visible";

import { CopyButton } from "../CopyButton/CopyButton";
import { InsideLinkContext } from "../insideLink";
import { Link } from "../Link/Link";
import { useTexts } from "../texts";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./Identifier.module.css";

export interface IdentifierProps {
  /** The screen of what it names: `/objects/${encodeURIComponent(id)}`. */
  to?: ConsolePath | undefined;
  /** What tells a thing from the others, letter by letter: an identifier, a fingerprint, the path of a setting. */
  children: string;
}

/** How many letters are always seen at its end. It is what tells apart two that begin in the same way. */
const end = 12;

/**
 * The name of a thing for a program, with a button that copies it. When it does not fit it is cut in the middle:
 * a screen reader says it whole, and the mouse shows it. Inside of a link it has no button.
 */
export function Identifier({ to, children }: IdentifierProps) {
  const t = useTexts();
  const inside = use(InsideLinkContext);
  const seen = visible(children);
  const letters = Array.from(seen);
  const cut = Math.max(Math.ceil(letters.length / 2), letters.length - end);
  const drawn = (
    <>
      <VisuallyHidden>{seen}</VisuallyHidden>
      <code aria-hidden title={seen} className={styles.text}>
        <span className={styles.start}>{letters.slice(0, cut).join("")}</span>
        <span className={styles.end}>{letters.slice(cut).join("")}</span>
      </code>
    </>
  );
  return (
    <span className={styles.identifier}>
      {to === undefined || inside ? drawn : <Link to={to}>{drawn}</Link>}
      {!inside && <CopyButton label={t.identifier.copy(children)} text={children} />}
    </span>
  );
}
