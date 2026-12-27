import { expect, test } from "vitest";

import { render } from "#test";

import { Skeleton } from "./Skeleton";

test("a screen reader does not see it", () => {
  const { container } = render(<Skeleton shape="table" />);
  expect(container.querySelector("[aria-hidden]")?.childElementCount).toBe(6);
});
