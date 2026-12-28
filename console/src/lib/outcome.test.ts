import { expect, test } from "vitest";

import { outcomeOf } from "./outcome";

test.each([
  ["success", "success", undefined],
  ["success: finished by the journal", "success", "finished by the journal"],
  ["success (Deactivated key)", "success", "(Deactivated key)"],
  ["failed: PermissionDenied", "failed", "PermissionDenied"],
  ["unknown: left to the journal", "unknown", "left to the journal"],
  [null, "intention", undefined],
  // Not how something ended: the user that the configuration lets in.
  ['in: user "tomas"', undefined, 'in: user "tomas"'],
  ["successful", undefined, "successful"],
])("%s", (outcome, name, why) => {
  expect(outcomeOf(outcome)).toEqual({ name, why });
});
