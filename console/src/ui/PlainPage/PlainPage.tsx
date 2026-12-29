import type { ReactNode } from "react";

import { classes } from "../classes";
import { LanguageSwitch } from "../LanguageSwitch/LanguageSwitch";
import { Logo } from "../Logo/Logo";
import { PageHeader } from "../PageHeader/PageHeader";
import { ProductContext } from "../product";
import { ThemeSwitch } from "../ThemeSwitch/ThemeSwitch";
import styles from "./PlainPage.module.css";

export interface PlainPageProps {
  /** The name the server gives itself, if it is known. */
  product?: string | undefined;
  title: string;
  description?: string | undefined;
  /** The logo beside it, as large as it is: only where one signs in. */
  plate?: boolean | undefined;
  children: ReactNode;
}

/** A page with nothing around, for before there is somebody: signing in, or why the console cannot be used. */
export function PlainPage({
  product = "",
  title,
  description,
  plate = false,
  children,
}: PlainPageProps) {
  return (
    <ProductContext value={product}>
      <main className={styles.page}>
        <div className={classes(styles.pair, plate && styles.withPlate)}>
          <div className={styles.product}>
            <Logo product={product} size={plate ? "large" : "medium"} />
          </div>
          <div className={styles.card}>
            <PageHeader
              title={title}
              description={description}
              status={
                <div className={styles.choices}>
                  <LanguageSwitch compact />
                  <ThemeSwitch compact />
                </div>
              }
            />
            {children}
          </div>
        </div>
      </main>
    </ProductContext>
  );
}
