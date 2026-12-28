/**
 * Puts a popover beside what it is of: under it, or over it if there is no room, and always inside of the
 * window. The browser has it over the page and in no place of its own.
 */
export function place(popover: HTMLElement, beside: Element) {
  const { top, bottom, left } = beside.getBoundingClientRect();
  const { offsetHeight, offsetWidth } = popover;
  const fits = bottom + offsetHeight <= window.innerHeight;
  popover.style.top = `${fits ? bottom : Math.max(0, top - offsetHeight)}px`;
  popover.style.left = `${Math.max(0, Math.min(left, window.innerWidth - offsetWidth))}px`;
}
