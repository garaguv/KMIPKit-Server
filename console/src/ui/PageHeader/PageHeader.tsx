import { type ReactNode, use } from "react";

import { visible } from "#lib/visible";

import { Heading } from "../Heading/Heading";
import { Name } from "../Name/Name";
import { ProductContext, WindowTitleContext } from "../product";
import { SectionHead } from "../Section/SectionHead";
import styles from "./PageHeader.module.css";

export interface PageHeaderProps {
  /** The name of the screen, that of the navigation. It is the title of the window too. */
  title: string;
  /** What the screen is for, in a line. */
  description?: string | undefined;
  /** What has to be seen of the thing of the page before anything else, under its description: whose it is, its identifier. */
  facts?: ReactNode;
  /** Buttons at the right: RefreshButton, and the main action. */
  actions?: ReactNode;
  /** What the thing of the page is known by, before its name: the large KeyMark of an object. */
  mark?: ReactNode;
  /** How the thing of the page is, beside its name: a StatusBadge. */
  status?: ReactNode;
}

/**
 * The first thing of every screen, outside of its DataView: the focus goes to its title when the route
 * changes, so it has to be there before the data is.
 */
export function PageHeader({ title, description, facts, actions, mark, status }: PageHeaderProps) {
  const product = use(ProductContext);
  const isPage = use(WindowTitleContext);
  return (
    <>
      {isPage && (
        <title>{product === "" ? visible(title) : `${visible(title)} · ${product}`}</title>
      )}
      <SectionHead description={description} facts={facts} actions={actions} mark={mark}>
        <div className={styles.title}>
          <Heading level={1}>
            <Name whole>{title}</Name>
          </Heading>
          {status}
        </div>
      </SectionHead>
    </>
  );
}
