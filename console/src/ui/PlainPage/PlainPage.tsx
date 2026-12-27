import type { ReactNode } from "react";

import { Divider } from "../Divider/Divider";
import { Inline } from "../Inline/Inline";
import { LanguageSwitch } from "../LanguageSwitch/LanguageSwitch";
import { PageHeader } from "../PageHeader/PageHeader";
import { ProductContext } from "../product";
import { ThemeSwitch } from "../ThemeSwitch/ThemeSwitch";
import styles from "./PlainPage.module.css";

export interface PlainPageProps {
  /** The name the server gives itself, if it is known. */
  product?: string | undefined;
  title: string;
  description?: string | undefined;
  children: ReactNode;
}

/** A page with nothing around, for before there is somebody: signing in, or why the console cannot be used. */
export function PlainPage({ product = "", title, description, children }: PlainPageProps) {
  return (
    <ProductContext value={product}>
      <main className={styles.page}>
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
      </main>
    </ProductContext>
  );
}
