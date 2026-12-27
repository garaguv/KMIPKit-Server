import { type ReactNode, use } from "react";

import { Heading } from "../Heading/Heading";
import { ProductContext, WindowTitleContext } from "../product";
import { SectionHead } from "../Section/SectionHead";

export interface PageHeaderProps {
  /** The name of the screen, that of the navigation. It is the title of the window too. */
  title: string;
  /** What the screen is for, in a line. */
  description?: string | undefined;
  /** Buttons at the right: RefreshButton, and the main action. */
  actions?: ReactNode;
}

/**
 * The first thing of every screen, outside of its DataView: the focus goes to its title when the route
 * changes, so it has to be there before the data is.
 */
export function PageHeader({ title, description, actions }: PageHeaderProps) {
  const product = use(ProductContext);
  const isPage = use(WindowTitleContext);
  return (
    <>
      {isPage && <title>{product === "" ? title : `${title} · ${product}`}</title>}
      <SectionHead description={description} actions={actions}>
        <Heading level={1}>{title}</Heading>
      </SectionHead>
    </>
  );
}
