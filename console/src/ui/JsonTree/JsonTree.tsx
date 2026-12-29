import { useState } from "react";

import { textOf, type TreeNode, treeOf } from "#lib/tree";

import { CopyButton } from "../CopyButton/CopyButton";
import { Icon } from "../Icon/Icon";
import { useTexts } from "../texts";
import styles from "./JsonTree.module.css";

export interface JsonTreeProps {
  /** What it is, in a word or two: "The answer". */
  label: string;
  /** What the server gave or was given: the answer of an operation of KMIP, or any JSON. */
  value: unknown;
  /** The tags of KMIP whose value is neither shown nor copied, as the description of KMIP says them (`secret`). `none` only for what cannot have a secret. */
  secrets: ReadonlySet<string> | "none";
}

const none: ReadonlySet<string> = new Set();
/** How deep it is open at first: what an operation of KMIP answers is seen. */
const openTo = 3;
/** shortcut: a longer value is cut, for the page not to stop with a text of a megabyte. Whoever wants it whole copies it. */
const longest = 1000;

/** A JSON whose parts open and close. A field is a line with its name and its value, and its type if it says it. */
export function JsonTree({ label, value, secrets }: JsonTreeProps) {
  const t = useTexts();
  const hidden = secrets === "none" ? none : secrets;
  return (
    <div className={styles.tree}>
      <div className={styles.head}>
        <span className={styles.label}>{label}</span>
        <CopyButton label={t.jsonTree.copy(label)} text={textOf(value, hidden)} />
      </div>
      <ul aria-label={label} className={styles.root}>
        <Node node={treeOf(value, hidden)} depth={0} />
      </ul>
    </div>
  );
}

function Node({ node: { name, type, content }, depth }: { node: TreeNode; depth: number }) {
  const t = useTexts();
  const [open, setOpen] = useState(depth < openTo);
  const title = name !== undefined && <span className={styles.name}>{name}</span>;

  if (!Array.isArray(content) || content.length === 0) {
    return (
      <li className={styles.leaf}>
        {title}
        {typeof content === "string" ? (
          <code className={styles.value}>{content.slice(0, longest)}</code>
        ) : (
          <span className={styles.aside}>
            {content === undefined ? t.jsonTree.secret : t.jsonTree.empty}
          </span>
        )}
        {typeof content === "string" && content.length > longest && (
          <span className={styles.aside}>{t.jsonTree.cut(content.length)}</span>
        )}
        {type !== undefined && <span className={styles.aside}>{type}</span>}
      </li>
    );
  }
  return (
    <li>
      <details
        open={open}
        onToggle={(event) => {
          setOpen(event.currentTarget.open);
        }}
      >
        <summary className={styles.opens}>
          <Icon name="chevron-right" />
          {title}
          <span className={styles.aside}>{t.jsonTree.inside(content.length)}</span>
        </summary>
        {open && (
          <ul className={styles.inside}>
            {content.map((it) => (
              <Node key={it.path} node={it} depth={depth + 1} />
            ))}
          </ul>
        )}
      </details>
    </li>
  );
}
