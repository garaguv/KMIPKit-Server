import { numberOf } from "../KeyMark/blade";

export const faces = ["one", "two", "three", "four", "five"] as const;

/** The first letter of a name and, if it has more words, that of the last: "ana.garcia" is AG. */
export function initialsOf(name: string): string {
  const words = name.match(/[\p{L}\p{N}]+/gu) ?? [];
  const letters = [words[0], words.length > 1 ? words.at(-1) : undefined].map(
    (word) => Array.from(word ?? "")[0] ?? "",
  );
  return letters.join("").toUpperCase() || "?";
}

/** Always the same for the same name. */
export const faceOf = (name: string) => faces[numberOf(name) % faces.length] ?? faces[0];
