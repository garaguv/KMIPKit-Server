/** How the metal is drawn. Its state is said in words beside it. */
export type Material = "brass" | "waiting" | "steel" | "broken" | "destroyed" | "unknown";

const materials: Partial<Record<string, Material>> = {
  PreActive: "waiting",
  Active: "brass",
  Deactivated: "steel",
  Compromised: "broken",
  Destroyed: "destroyed",
  DestroyedCompromised: "destroyed",
};

/** By the name of its state in KMIP. One that this page does not know, or was not told, has no metal. */
export const materialOf = (state = ""): Material => materials[state] ?? "unknown";

/**
 * A number of 32 bits, for ever the same for the same text: FNV-1a, and its last mix of MurmurHash3, for two
 * identifiers that only differ in their last letter to be cut in another way. It is to tell keys apart by the eye, and
 * no more: two may have the same blade.
 */
export function numberOf(text: string): number {
  let hash = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(text)) hash = Math.imul(hash ^ byte, 0x01000193);
  hash = Math.imul(hash ^ (hash >>> 16), 0x85ebca6b);
  hash = Math.imul(hash ^ (hash >>> 13), 0xc2b2ae35);
  return (hash ^ (hash >>> 16)) >>> 0;
}

/** The cuts of a blade, each from 0 to 4 deep, and which of the three bows it has. */
export function cutsOf(identifier: string): { cuts: number[]; bow: number } {
  let left = numberOf(identifier);
  const take = (many: number) => {
    const one = left % many;
    left = Math.floor(left / many);
    return one;
  };
  const cuts = Array.from({ length: 6 }, () => take(5));
  return { cuts, bow: take(3) };
}

/** From the foot of the shoulder to its head, round the hand: a circle, a hexagon and a square without its corners. */
const bows = [
  "A6.6 6.6 0 1 1 13 4",
  "L10.6 14.6H4.9L1.2 8L4.9 1.4H10.6L13 4",
  "L11.6 14.6H3.6L1.2 12.2V3.8L3.6 1.4H11.6L13 4",
];
const hole = "M6.9 8a1.7 1.7 0 1 0-3.4 0a1.7 1.7 0 1 0 3.4 0z";

/** The drawing of a key, in a box of 46 by 16: its teeth up, and its hand at the left. */
export function drawingOf(identifier: string, broken = false): string {
  const { cuts, bow } = cutsOf(identifier);
  const teeth = (from: number, to: number, down = 0) =>
    cuts
      .slice(from, to)
      .map((cut, at) => `L${17 + 4 * (from + at)} ${4 + cut + down}h2.4`)
      .join("");
  const hand = `H13${bows[bow] ?? ""}z${hole}`;
  const tip = (down = 0) => `L43.5 ${9.5 + down}L41.5 ${12 + down}`;
  if (!broken) return `M13 4H16${teeth(0, 6)}${tip()}${hand}`;
  // Between the third cut and the fourth: what is after it hangs a little lower, and does not touch.
  const fourth = cuts[3] ?? 0;
  return [
    `M13 4H16${teeth(0, 3)}L28.2 9L26.6 12${hand}`,
    `M31 ${5.6 + fourth}${teeth(4, 6, 1.6)}${tip(1.6)}H29.2L31.2 10.4z`,
  ].join("");
}
