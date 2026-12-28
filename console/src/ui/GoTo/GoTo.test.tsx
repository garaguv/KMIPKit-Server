import { expect, test, vi } from "vitest";

import { render, screen, userEvent, waitFor } from "#test";

import { Disclosure } from "../Disclosure/Disclosure";
import { TextInput } from "../TextInput/TextInput";
import { GoTo } from "./GoTo";

const nothing = () => undefined;

const page = (path: string | undefined, key = "first") => (
  <>
    <Disclosure title="Clients" path="clients">
      <Disclosure title="backup" path="clients[1]">
        <TextInput label="Name" path="clients[1].name" value="backup" onChange={nothing} />
      </Disclosure>
      <Disclosure title="reports" path="clients[10]">
        <TextInput label="Name" path="clients[10].name" value="reports" onChange={nothing} />
      </Disclosure>
    </Disclosure>
    <GoTo key={key} path={path} />
  </>
);

const head = (title: string) => screen.getByText(title).closest("summary");

test("it opens what was never opened, part after part, and gives the focus to the place", async () => {
  const { rerender } = render(page("clients[10].name"));
  await waitFor(() => {
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveFocus();
  });
  expect(document.activeElement).toHaveValue("reports");
  expect(head("backup")?.parentElement).not.toHaveAttribute("open");

  // Again, once it was closed: with another key.
  await userEvent.click(screen.getByText("Clients"));
  rerender(page("clients[10].name", "second"));
  await waitFor(() => {
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveFocus();
  });
});

test("a part is opened when it is the place, and what is not there is the nearest around it", async () => {
  const { rerender } = render(page("clients"));
  await waitFor(() => {
    expect(head("Clients")).toHaveFocus();
  });
  expect(await screen.findByText("backup")).toBeVisible();
  rerender(page("clients[1].users[0].name"));
  await waitFor(() => {
    expect(head("backup")).toHaveFocus();
  });
  expect(screen.getByRole("textbox", { name: "Name" })).toBeVisible();
});

test("with no place, or one that nothing has, the focus stays where it was", async () => {
  const { rerender } = render(page(undefined));
  rerender(page("limits", "second"));
  await new Promise((resolve) => setTimeout(resolve, 10));
  expect(document.body).toHaveFocus();
});

test("the place is left in the middle of the window, or from its beginning if it is higher", async () => {
  const seen = vi.spyOn(Element.prototype, "scrollIntoView");
  const { rerender } = render(page("clients"));
  await waitFor(() => {
    expect(seen).toHaveBeenLastCalledWith({ block: "center" });
  });
  expect(seen.mock.contexts.at(-1)).toBe(head("Clients"));
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue(
    new DOMRect(0, 0, 100, window.innerHeight + 1),
  );
  rerender(page("clients", "second"));
  await waitFor(() => {
    expect(seen).toHaveBeenLastCalledWith({ block: "start" });
  });
});
