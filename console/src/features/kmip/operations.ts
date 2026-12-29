/** Whoever looks for "re-key" or "signature verify" finds ReKey and SignatureVerify. */
export const lettersOf = (text: string) => text.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
