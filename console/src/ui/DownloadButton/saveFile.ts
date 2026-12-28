/**
 * Saves something in a file, which is made in the page. The browser takes out of the name what cannot be there, and a
 * text is written in UTF-8. What was given is not kept: it may be a key.
 */
export function saveFile(name: string, content: string | Uint8Array<ArrayBuffer>) {
  // Never a type that the browser would open.
  const address = URL.createObjectURL(new Blob([content], { type: "application/octet-stream" }));
  const link = document.createElement("a");
  link.href = address;
  link.download = name;
  link.click();
  // Not at once: a browser may read it a moment later. And not much later.
  setTimeout(() => {
    URL.revokeObjectURL(address);
  }, 1000);
}
