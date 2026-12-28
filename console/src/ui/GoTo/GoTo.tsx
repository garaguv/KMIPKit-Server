import { useEffect } from "react";

import { goTo } from "../Form/findings";

export interface GoToProps {
  /** Where, as the server writes it: `clients[1].name`. It is the `path` of a control or of a Disclosure. */
  path: string | undefined;
}

/**
 * Takes the page to a place of it, and draws nothing: it opens the parts that the place is inside of and gives it the
 * focus, or gives it to the nearest thing around it. It goes when it is drawn, after what it looks for; to go to the
 * same place again it is given another `key`, as that of `useLocation()`.
 */
export function GoTo({ path }: GoToProps) {
  useEffect(() => {
    if (path === undefined) return undefined;
    // After the shell, that takes the focus to the heading of a page that has just come.
    const timer = setTimeout(goTo, 0, document, path);
    return () => {
      clearTimeout(timer);
    };
  }, [path]);
  return null;
}
