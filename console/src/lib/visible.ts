/*
 * A name is written by whoever makes the object, and may be made to be read as another: a mark of direction turns
 * "abc<U+202E>gnp.exe" into "abcexe.png". Here what is not seen is written, so that what is read is what there is.
 */

/** What gives an order to whatever draws it: a control, a new line, a change of direction. */
const orders = /[\p{Cc}\p{Bidi_Control}\p{Zl}\p{Zp}]/gu;
/** Besides, what has no letter to be seen, and any space that is not the common one. */
const unseen = /[\p{C}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}]|[^\S ]/gu;
/** The common ones that are not seen either: at the ends, and one after another. */
const lostSpaces = /^ +| +$| {2,}/g;

const written = (letter: string) =>
  letter === "\n"
    ? "↵"
    : `‹U+${(letter.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}›`;

/** A name that somebody from outside wrote, with everything in it to be seen. */
export const visible = (name: string) =>
  name.replace(lostSpaces, (spaces) => "␣".repeat(spaces.length)).replace(unseen, written);

/** A sentence that has such a name inside: it neither turns nor breaks what is around it. */
export const still = (sentence: string) => sentence.replace(orders, written);

/** How long a name may be in a list, and the letters of its end that are always seen. */
const most = 64;
const end = 12;

/** A name for a row: a long one is cut in the middle, because two may begin in the same way. */
export function cut(name: string): string {
  const letters = Array.from(name);
  if (letters.length <= most) return name;
  return `${letters.slice(0, most - end - 1).join("")}…${letters.slice(-end).join("")}`;
}

/** Whether a name can be typed by who reads it: all of it is seen, and it is no longer than a line. */
export const canBeTyped = (name: string) =>
  name !== "" && visible(name) === name && cut(name) === name;
