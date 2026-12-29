import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent } from "#test";

import { Button } from "../Button/Button";
import { faceOf, initialsOf } from "./face";
import { Profile } from "./Profile";

test.each([
  ["ana", "A"],
  ["ana.garcia", "AG"],
  ["Víctor de la García", "VG"],
  ["  élan ", "É"],
  ["机器", "机"],
  ["--", "?"],
  ["", "?"],
])("the face of %s is %s", (name, initials) => {
  expect(initialsOf(name)).toBe(initials);
});

test("the same name has always the same colour, and not all have one", () => {
  expect(faceOf("ana")).toBe(faceOf("ana"));
  expect(
    new Set(["ana", "bob", "eve", "operator", "reports", "luis"].map(faceOf)).size,
  ).toBeGreaterThan(1);
});

test("the keyboard opens it, and what closes it gives the focus back", async () => {
  const { container } = render(
    <Profile name="ana" of="operations">
      {(close) => <Button label="Leave" onPress={close} />}
    </Profile>,
  );
  const button = screen.getByRole("button", { name: /ana\s*operations/ });
  expect(screen.queryByRole("dialog")).toBeNull();
  await userEvent.tab();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("dialog", { name: "Profile" })).toHaveFocus();
  await expectAccessible(container);
  await userEvent.click(screen.getByRole("button", { name: "Leave" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(button).toHaveFocus();
});
