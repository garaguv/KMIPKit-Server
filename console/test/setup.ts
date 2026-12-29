import "@testing-library/jest-dom/vitest";

import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

import { unforeseen } from "./serve";

afterEach(() => {
  cleanup();
  // The page takes it as a server that does not answer, and the test could pass for that.
  const asked = unforeseen.splice(0);
  if (asked.length > 0)
    throw new Error(`\`serve\` does not say what this answers: ${asked.join(", ")}`);
});

// jsdom has no media, so the system is light; and `theme.ts` asks as soon as it is imported.
if (typeof window !== "undefined") {
  window.matchMedia = (media) =>
    Object.assign(new EventTarget(), { matches: false, media }) as MediaQueryList;
}

if (typeof document !== "undefined") {
  const [{ language }, { theme }] = await Promise.all([
    import("#i18n"),
    import("../src/ui/ThemeSwitch/theme"),
  ]);
  afterEach(() => {
    language.choose("en");
    theme.choose("system");
    localStorage.clear();
  });
}

// Nothing has a size in jsdom, and so nothing changes it.
globalThis.ResizeObserver = class {
  observe = () => undefined;
  unobserve = () => undefined;
  disconnect = () => undefined;
};

// jsdom draws nothing, so it has no way of bringing something into view. A test looks at what asked for it.
if (typeof Element !== "undefined") Element.prototype.scrollIntoView = () => undefined;

/*
 * jsdom has <dialog>, and not what makes it modal. This stands for what the tests look at: it opens and
 * closes, the focus goes in and comes back, and Escape closes it. What a browser does besides (nothing
 * outside can be reached, the backdrop) is not tested here.
 */
if (typeof HTMLDialogElement !== "undefined") {
  const openers = new WeakMap<HTMLDialogElement, Element | null>();
  const focusable =
    "button:not(:disabled), input:not(:disabled), select:not(:disabled), a[href], [tabindex='0']";

  HTMLDialogElement.prototype.showModal = function showModal() {
    if (this.open) throw new DOMException("It is open", "InvalidStateError");
    openers.set(this, document.activeElement);
    this.open = true;
    this.querySelector<HTMLElement>(focusable)?.focus();
  };
  HTMLDialogElement.prototype.close = function close() {
    if (!this.open) return;
    this.open = false;
    const opener = openers.get(this);
    if (opener instanceof HTMLElement) opener.focus();
    queueMicrotask(() => this.dispatchEvent(new Event("close")));
  };
  document.addEventListener("keydown", ({ key }) => {
    if (key === "Escape") document.querySelector<HTMLDialogElement>("dialog[open]")?.close();
  });
}

/*
 * The same for the Popover API, of which jsdom has only that a popover is not seen: it is shown and hidden by
 * the code and by its button, a press outside and Escape hide the one that is `auto`, and then the focus comes
 * back. Where it is drawn is not tested here.
 */
if (typeof HTMLElement !== "undefined") {
  const openers = new Map<HTMLElement, Element | null>();
  const tell = (popover: HTMLElement, type: string, open: boolean) => {
    const [newState, oldState] = open ? ["open", "closed"] : ["closed", "open"];
    popover.dispatchEvent(new ToggleEvent(type, { newState, oldState }));
  };
  HTMLElement.prototype.togglePopover = function togglePopover(given) {
    const open = typeof given === "object" ? given.force : given;
    const isOpen = openers.has(this);
    if (open === isOpen) return isOpen;
    tell(this, "beforetoggle", !isOpen);
    if (isOpen) {
      const opener = openers.get(this);
      openers.delete(this);
      this.style.removeProperty("display");
      if (this.contains(document.activeElement) && opener instanceof HTMLElement) opener.focus();
    } else {
      openers.set(this, document.activeElement);
      this.style.display = "block";
    }
    tell(this, "toggle", !isOpen);
    return !isOpen;
  };
  const buttonOf = (target: EventTarget | null) =>
    target instanceof Element ? target.closest("button[popovertarget]") : null;
  const popoverOf = (button: Element | null) =>
    document.getElementById(button?.getAttribute("popovertarget") ?? "");
  const hideAuto = (but?: (popover: HTMLElement) => boolean) => {
    for (const popover of [...openers.keys()]) {
      if (popover.getAttribute("popover") === "auto" && but?.(popover) !== true) {
        popover.togglePopover(false);
      }
    }
  };
  document.addEventListener("click", ({ target }) => popoverOf(buttonOf(target))?.togglePopover());
  document.addEventListener("pointerdown", ({ target }) => {
    hideAuto((it) => it.contains(target as Node) || it === popoverOf(buttonOf(target)));
  });
  document.addEventListener("keydown", ({ key }) => {
    if (key === "Escape") hideAuto();
  });
  afterEach(() => {
    openers.clear();
  });
}
