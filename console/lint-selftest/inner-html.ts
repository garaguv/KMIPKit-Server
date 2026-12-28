// src/ui/Example/example.ts breaks no-restricted-syntax: rawHtml
export function example(element: Element, text: string) {
  element.innerHTML = text;
}
