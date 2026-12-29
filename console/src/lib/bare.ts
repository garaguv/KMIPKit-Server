/** Without its accents nor its capitals, for what is looked for: `sesión` is found by "Sesion". */
export const bare = (text: string) => text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

/** Whether a text has every word of what is looked for, whole or a part of one. Nothing has none. */
export function hasWords(text: string, asked: string): boolean {
  const said = bare(text);
  const words = bare(asked).split(/\s+/);
  return words.every((word) => said.includes(word));
}
