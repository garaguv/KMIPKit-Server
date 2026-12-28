import { type RefObject, useEffect, useRef } from "react";

/**
 * For a group that shows one thing or another. When what was pressed goes away with what it was in, nothing has
 * the focus: it goes to the box to write in or, if there is none, to the group, which says what it is. It is taken from nobody.
 */
export function useFocusKept(shown: string): RefObject<HTMLDivElement | null> {
  const group = useRef<HTMLDivElement>(null);
  const before = useRef(shown);
  useEffect(() => {
    if (before.current === shown) return;
    before.current = shown;
    if (document.activeElement !== null && document.activeElement !== document.body) return;
    const box = group.current?.querySelector<HTMLElement>("input:not([hidden]), textarea");
    (box ?? group.current)?.focus();
  }, [shown]);
  return group;
}
