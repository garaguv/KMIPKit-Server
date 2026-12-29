import { type SyntheticEvent, useEffect, useState } from "react";

import { useTexts } from "../texts";

export type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

const isControl = (element: EventTarget): element is Control =>
  element instanceof HTMLInputElement ||
  element instanceof HTMLSelectElement ||
  element instanceof HTMLTextAreaElement;

/** The group whose choice a control is a part of: what is wrong is said of the group, once, and not of each. */
const groupOf = (control: Control) =>
  control.type === "radio" || control.type === "checkbox"
    ? control.closest("[role=group], [role=radiogroup]")
    : null;

/** What a person calls it: its label, or that of its group. */
function labelOf(control: Control) {
  const group = groupOf(control);
  const label =
    group === null
      ? control.labels?.[0]
      : document.getElementById(group.getAttribute("aria-labelledby") ?? "");
  // The mark of what is required is no part of it.
  return (label?.textContent ?? control.getAttribute("aria-label") ?? "").replace(/ \*$/, "");
}

/** Why the browser would not send it. That it is missing is said in the language of the page. */
const whyOf = (control: Control, missing: string) =>
  control.validity.valueMissing ? missing : control.validationMessage;

export interface Refused {
  control: Control;
  label: string;
  why: string;
}

/** What a form cannot be sent with, each thing once, in the order in which it is read. */
export function refusedIn(form: HTMLFormElement, missing: string): Refused[] {
  const groups = new Set<Element>();
  return Array.from(form.elements).flatMap((control) => {
    if (!isControl(control) || !control.willValidate || control.validity.valid) return [];
    const group = groupOf(control);
    if (group !== null) {
      if (groups.has(group)) return [];
      groups.add(group);
    }
    return { control, label: labelOf(control), why: whyOf(control, missing) };
  });
}

/**
 * Calls `look` each time that something may have been written in the page, once it is drawn: it is the browser that knows
 * whether a control is right now. Gives how to stop.
 */
export function afterWriting(look: () => void): () => void {
  const events = ["input", "change", "click"] as const;
  // React draws what an event of the user changed in a microtask, which is before this one.
  const later = () => {
    queueMicrotask(look);
  };
  for (const it of events) document.addEventListener(it, later);
  return () => {
    for (const it of events) document.removeEventListener(it, later);
  };
}

/**
 * Why the control of a Field, or of a FieldGroup, was refused when the form was sent. It goes away as soon as it is
 * mended. Before that nothing is said of what is missing: nobody has written it yet.
 */
export function useRefused(of: "field" | "group") {
  const t = useTexts();
  const [refused, setRefused] = useState<{ control: Control; why: string }>();
  useEffect(() => {
    if (refused === undefined) return;
    return afterWriting(() => {
      if (refused.control.validity.valid) setRefused(undefined);
    });
  }, [refused]);
  return {
    why: refused?.why,
    onInvalidCapture: ({ target, currentTarget }: SyntheticEvent) => {
      if (!isControl(target)) return;
      if (groupOf(target) !== (of === "group" ? currentTarget : null)) return;
      setRefused({ control: target, why: whyOf(target, t.form.missing) });
    },
  };
}
