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
