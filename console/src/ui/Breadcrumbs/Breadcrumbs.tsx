import type { ConsolePath } from "#lib/path";
import { cut, visible } from "#lib/visible";

import { Icon } from "../Icon/Icon";
import { Link } from "../Link/Link";
import { useTexts } from "../texts";
import styles from "./Breadcrumbs.module.css";

export interface BreadcrumbsProps {
  /** What this page is inside of, from the outside in: the list, most often. */
  items: readonly { label: string; to: ConsolePath }[];
  /** The name of this page. */
  here: string;
}

/** Where a page is that is not in the navigation, and the way back. It goes over its PageHeader. */
export function Breadcrumbs({ items, here }: BreadcrumbsProps) {
  const t = useTexts();
  const seen = visible(here);
  const shown = cut(seen);
  return (
    <nav aria-label={t.breadcrumbs}>
      <ol className={styles.list}>
        {items.map(({ label, to }) => (
          <li key={to} className={styles.item}>
            <Link to={to}>{label}</Link>
            <Icon name="chevron-right" />
          </li>
        ))}
        <li
          aria-current="page"
          dir="auto"
          title={shown === seen ? undefined : seen}
          className={styles.here}
        >
          {shown}
        </li>
      </ol>
    </nav>
  );
}
