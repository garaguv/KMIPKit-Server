import { type RefObject, useEffect, useRef } from "react";

/**
 * For a group that shows one thing or another. When what was pressed goes away with what it was in, nothing has
 * the focus: it goes to the first control of what there is now. It is taken from nobody.
 */
export function useFocusKept(shown: string): RefObject<HTMLDivElement | null> {
  const group = useRef<HTMLDivElement>(null);
  const before = useRef(shown);
  useEffect(() => {
    if (before.current === shown) return;
    before.current = shown;
    if (document.activeElement !== null && document.activeElement !== document.body) return;
    group.current?.querySelector<HTMLElement>("input:not([hidden]), textarea, button")?.focus();
  }, [shown]);
  return group;
}
