import { expect, test } from "vitest";

import { expectAccessible, render, screen, userEvent, where, within } from "#test";

import { Jump, type JumpPlace } from "./Jump";

const places: JumpPlace[] = [
  { label: "Overview", icon: "overview", to: "/" },
  { label: "Auditoría", icon: "audit", to: "/audit", group: "Acceso" },
  { label: "Objects", icon: "objects", to: "/objects", group: "Keys" },
];

const draw = () =>
  render(
    <>
      <Jump
        hint="By its name."
        places={places}
        otherwise={(text) => [
          { label: `Object ${text}`, icon: "objects", to: `/objects/${encodeURIComponent(text)}` },
        ]}
      />
      <input aria-label="Another" />
    </>,
  );

const found = () =>
  within(screen.getByRole("dialog", { name: "Go to" }))
    .getAllByRole("link")
    .map((it) => it.getAttribute("href"));

test("its button opens it with every place, and Enter goes to the first that is found", async () => {
  const { container } = draw();
  await userEvent.click(screen.getByRole("button", { name: "Go to" }));
  const box = screen.getByRole("searchbox", { name: "Go to" });
  expect(box).toHaveFocus();
  expect(box).toHaveAccessibleDescription("By its name.");
  expect(found()).toEqual(["/", "/audit", "/objects"]);
  await expectAccessible(container);
  await userEvent.type(box, "auditoria");
  expect(found()).toEqual(["/audit", "/objects/auditoria"]);
  expect(screen.getByRole("status")).toHaveTextContent("Enter goes to: Auditoría");
  await userEvent.keyboard("{Enter}");
  expect(where()).toBe("/audit");
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("the arrows go through what is found, and Escape gives the focus back", async () => {
  draw();
  const button = screen.getByRole("button", { name: "Go to" });
  await userEvent.click(button);
  await userEvent.type(screen.getByRole("searchbox"), "a/b c");
  await userEvent.keyboard("{ArrowDown}");
  expect(screen.getByRole("link", { name: "Object a/b c" })).toHaveFocus();
  await userEvent.keyboard("{ArrowDown}");
  expect(screen.getByRole("searchbox")).toHaveFocus();
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(button).toHaveFocus();
  // What was written before is not there.
  await userEvent.click(button);
  expect(screen.getByRole("searchbox")).toHaveValue("");
  await userEvent.keyboard("a/b c{ArrowUp}{Enter}");
  expect(where()).toBe("/objects/a%2Fb%20c");
});

test("Ctrl+K opens it from anywhere, and a slash where nobody is writing", async () => {
  draw();
  const another = screen.getByRole("textbox", { name: "Another" });
  await userEvent.type(another, "a/b");
  expect(another).toHaveValue("a/b");
  expect(screen.queryByRole("dialog")).toBeNull();
  await userEvent.keyboard("{Control>}k{/Control}");
  expect(screen.getByRole("dialog")).toBeInTheDocument();
  // In its own box a slash is a letter.
  await userEvent.keyboard("/");
  expect(screen.getByRole("searchbox")).toHaveValue("/");
  await userEvent.keyboard("{Escape}");
  another.blur();
  await userEvent.keyboard("/");
  expect(screen.getByRole("searchbox")).toHaveValue("");
});
