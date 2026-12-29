import { expect, test } from "vitest";

import { render, screen } from "#test";

import { NoWayBack } from "./NoWayBack";

test("it says what each thing does for ever, and nothing if there is none", () => {
  const { rerender } = render(<NoWayBack ways={["deactivates", "sensitive"]} />);
  expect(screen.getByText(/^The object is deactivated at once/)).toBeInTheDocument();
  expect(screen.getByText(/^From then on the key does not leave/)).toBeInTheDocument();
  rerender(<NoWayBack ways={[]} />);
  expect(screen.queryByText(/for ever|at once/)).toBeNull();
});
