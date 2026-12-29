/** How many controls of a closed part have something wrong written in them, by what the browser knows. Only for ui/. */
export const wrongIn = (part: Element) =>
  Array.from(
    part.querySelectorAll<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(
      "input, select, textarea",
    ),
  ).filter((it) => !it.validity.valid).length;
