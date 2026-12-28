import { expect, test } from "vitest";

import { diffPlaces } from "./diff";

test("each place has its lines, with their numbers in the file they are of", () => {
  const diff =
    "--- a.yaml\n+++ b.yaml\n@@ -14 +14,2 @@\n-  a: 1\n+  a: 2\n+  b: 3\n@@ -66,2 +67 @@\n---- a comment\n-c\n+d\n\\ No newline at end of file\n";
  expect(diffPlaces(diff)).toEqual([
    [
      { kind: "removed", number: 14, text: "  a: 1" },
      { kind: "added", number: 14, text: "  a: 2" },
      { kind: "added", number: 15, text: "  b: 3" },
    ],
    [
      { kind: "removed", number: 66, text: "--- a comment" },
      { kind: "removed", number: 67, text: "c" },
      { kind: "added", number: 67, text: "d" },
    ],
  ]);
});

test("a change of nothing has no place", () => {
  expect(diffPlaces("")).toEqual([]);
});
