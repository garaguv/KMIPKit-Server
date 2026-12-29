import type { ReactNode } from "react";

import { classes } from "../classes";
import { Divider } from "../Divider/Divider";
import { Inline } from "../Inline/Inline";
import { LanguageSwitch } from "../LanguageSwitch/LanguageSwitch";
import { PageHeader } from "../PageHeader/PageHeader";
import { ProductContext } from "../product";
import { ThemeSwitch } from "../ThemeSwitch/ThemeSwitch";
import { KeyRack } from "./KeyRack";
import styles from "./PlainPage.module.css";

export interface PlainPageProps {
  /** The name the server gives itself, if it is known. */
  product?: string | undefined;
  title: string;
  description?: string | undefined;
  /** The cabinet of keys beside it: only where one signs in. */
  rack?: boolean | undefined;
  children: ReactNode;
}

/** A page with nothing around, for before there is somebody: signing in, or why the console cannot be used. */
export function PlainPage({
  product = "",
  title,
  description,
  rack = false,
  children,
}: PlainPageProps) {
  return (
    <ProductContext value={product}>
      <main className={classes(styles.page, rack && styles.withRack)}>
        {rack && (
          <div className={styles.rack}>
            <KeyRack />
          </div>
        )}
        <div className={styles.place}>
          <div className={styles.box}>
            {product !== "" && <p className={styles.product}>{product}</p>}
            <PageHeader title={title} description={description} />
            {children}
            <Divider />
            <Inline>
              <LanguageSwitch />
              <ThemeSwitch />
            </Inline>
          </div>
        </div>
      </main>
    </ProductContext>
  );
}
