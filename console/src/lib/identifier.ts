const digitsOf = (text: string) => text.replace(/[\s\p{Pd}]/gu, "").toLowerCase();

/** Whether a text is a UUID, in whatever way it was pasted: in capitals, with spaces, without its dashes. */
export const isUuid = (text: string) => /^[0-9a-f]{32}$/.test(digitsOf(text));

/** An identifier as it was pasted, as the server writes it: a UUID in small letters with its dashes, and any other as it is. */
export const mended = (text: string) =>
  isUuid(text) ? digitsOf(text).replace(/^(.{8})(.{4})(.{4})(.{4})/, "$1-$2-$3-$4-") : text.trim();

/**
 * The same, but that of one that is known is as it is there: an object that was imported has the identifier that another
 * server gave it, which may be a UUID written in another way.
 */
export function identifierOf(text: string, known: readonly { id: string }[] = []): string {
  const written = text.trim();
  if (known.some(({ id }) => id === written)) return written;
  return known.find(({ id }) => digitsOf(id) === digitsOf(written))?.id ?? mended(written);
}
