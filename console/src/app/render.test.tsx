import { expect, test } from "vitest";
import { useParams } from "react-router";

import { render, screen, userEvent, where } from "#test";
import { Form, Link, TextInput } from "#ui";

function Name() {
  return useParams().name ?? "no name";
}

test("a screen that reads a name in its address has it in a test that says its route", () => {
  render(<Name />, { at: "/clients/a%2Fb%20c?part=users", route: "/clients/:name" });
  expect(screen.getByText("a/b c")).toBeInTheDocument();
});

test("a test that says no route draws the screen wherever it is", () => {
  render(<Name />, { at: "/clients/reports" });
  expect(screen.getByText("no name")).toBeInTheDocument();
});

test("a form with something written asks before it is left, as in the console", async () => {
  render(
    <>
      <Form submitLabel="Save" onSubmit={() => undefined} changed>
        <TextInput label="Name" value="a" onChange={() => undefined} />
      </Form>
      <Link to="/clients">Clients</Link>
    </>,
    { at: "/objects" },
  );
  await userEvent.click(screen.getByRole("link", { name: "Clients" }));
  expect(await screen.findByRole("dialog")).toHaveTextContent("Leave without saving?");
  expect(where()).toBe("/objects");
});
