import type { ReactNode } from "react";

import styles from "./Example.module.css";
import { WindowTitleContext } from "./product";

export interface ExampleProps {
  /** It is a whole page: it is drawn in a frame, as if that were the window. */
  page?: boolean | undefined;
  children: ReactNode;
}

/** Draws a sample of the gallery, which cannot change the title of the window. Only for the gallery. */
export function Example({ page = false, children }: ExampleProps) {
  return (
    <WindowTitleContext value={false}>
      {page ? (
        <div role="region" aria-label="A whole page" tabIndex={0} className={styles.frame}>
          {children}
        </div>
      ) : (
        children
      )}
    </WindowTitleContext>
  );
}
