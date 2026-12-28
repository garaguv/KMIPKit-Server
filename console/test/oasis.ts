import type { KmipItem } from "#lib/kmip";

const files = import.meta.glob<string>("./oasis/*.txt", {
  eager: true,
  query: "?raw",
  import: "default",
});

/** The value of an attribute of XML as the JSON has it (KMIP Profiles 3.0, 5.4 and 5.5). */
function valueOf(type: string, text: string): KmipItem["value"] {
  if (type === "Boolean") return text === "true";
  if (/^(?:Integer|LongInteger|Interval)$/.test(type))
    // The names of a mask are apart by a space there, and by a bar here.
    return /^-?\d+$/.test(text) ? Number(text) : text.replaceAll(" ", "|");
  return text;
}

function itemOf(element: Element): KmipItem {
  const type = element.getAttribute("type");
  return type === null
    ? { tag: element.tagName, value: Array.from(element.children, itemOf) }
    : { tag: element.tagName, type, value: valueOf(type, element.getAttribute("value") ?? "") };
}

/** The messages of a test case of OASIS, in the JSON of the standard: each request and its answer. */
export function oasis(name: "CS-BC-M-1-30" | "SASED-M-2-30" | "SKLC-M-1-30") {
  const text = files[`./oasis/${name}.txt`] ?? "";
  const messages = new DOMParser().parseFromString(text, "text/xml").documentElement.children;
  return Array.from(messages, itemOf);
}
