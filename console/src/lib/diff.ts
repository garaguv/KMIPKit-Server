/** A line that a change takes out or puts in, with its number in the file it is of. */
export interface DiffLine {
  kind: "removed" | "added";
  number: number;
  text: string;
}

/**
 * The places of a file that a change touches, each with its lines, from what `diff -U0` writes. What it says
 * before the first place (the names of the files) and of the end of a file is left out.
 */
export function diffPlaces(diff: string): DiffLine[][] {
  const places: DiffLine[][] = [];
  let [removed, added] = [0, 0];
  for (const line of diff.split("\n")) {
    const place = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (place !== null) {
      [removed, added] = [Number(place[1]), Number(place[2])];
      places.push([]);
      continue;
    }
    const text = line.slice(1);
    if (line.startsWith("-")) places.at(-1)?.push({ kind: "removed", number: removed++, text });
    if (line.startsWith("+")) places.at(-1)?.push({ kind: "added", number: added++, text });
  }
  return places;
}
