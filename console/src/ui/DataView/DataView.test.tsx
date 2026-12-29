import { useState } from "react";
import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { Disclosure } from "../Disclosure/Disclosure";
import { NumberInput } from "../NumberInput/NumberInput";
import { Stack } from "../Stack/Stack";
import { type Answer, DataView } from "./DataView";

function view(given: Partial<Answer<string[]>>) {
  const answer = { data: undefined, error: null, isFetching: false, refetch: vi.fn(), ...given };
  render(
    <DataView
      answer={answer}
      what="the nodes"
      empty={{
        when: (nodes) => nodes.length === 0,
        title: "There is no node",
        description: "They appear when they start.",
      }}
    >
      {(nodes) => <p>{nodes.join(", ")}</p>}
    </DataView>,
  );
  return answer;
}

test("while it is coming a screen reader is told", () => {
  view({ isFetching: true });
  expect(screen.getByRole("status")).toHaveTextContent("Loading the nodes");
});

test("when it fails it says why, and tries again", async () => {
  const { refetch } = view({ error: new Error("No answer.") });
  expect(screen.getByRole("alert")).toHaveTextContent("Could not load the nodes");
  expect(screen.getByRole("alert")).toHaveTextContent("No answer.");
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(refetch).toHaveBeenCalledOnce();
});

test("when there is none it says what would be here", () => {
  view({ data: [] });
  expect(screen.getByText("There is no node")).toBeInTheDocument();
});

test("when it is here it is drawn", () => {
  view({ data: ["node-1", "node-2"] });
  expect(screen.getByText("node-1, node-2")).toBeInTheDocument();
  expect(screen.queryByRole("status")).toBeNull();
});

test("what was here stays when asking again fails, and says that it is old", async () => {
  const { refetch } = view({ data: ["node-1"], error: new Error("No answer.") });
  expect(screen.getByText("node-1")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("this is what there was before");
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(refetch).toHaveBeenCalledOnce();
});

test("what somebody is writing in the view stays when asking again fails, and when it goes well after", async () => {
  function Depth({ now }: { now: number }) {
    const [depth, setDepth] = useState<number | undefined>(now);
    return (
      <Disclosure title="Limits">
        <NumberInput label="Depth" minimum={1} maximum={128} value={depth} onChange={setDepth} />
      </Disclosure>
    );
  }
  const page = (error: Error | null) => (
    <Stack>
      <DataView
        answer={{ data: 32, error, isFetching: false, refetch: vi.fn() }}
        what="the limits"
        empty="never"
      >
        {(now) => <Depth now={now} />}
      </DataView>
    </Stack>
  );
  const { rerender } = render(page(null));
  await userEvent.click(screen.getByText("Limits"));
  const depth = await screen.findByRole("textbox", { name: "Depth" });
  // It is too large, so nobody but the control has it.
  await userEvent.type(depth, "99");
  rerender(page(new Error("No answer.")));
  const alert = screen.getByRole("alert");
  expect(alert).toHaveTextContent("No answer.");
  expect(depth).toBeVisible();
  expect(depth).toHaveValue("3299");
  // The space between the two is what the page puts: there is nothing else around them.
  expect(alert.parentElement).toBe(screen.getByRole("group").parentElement);
  rerender(page(null));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByRole("textbox", { name: "Depth" })).toBe(depth);
  expect(depth).toHaveValue("3299");
});

test("what the server does not do yet is a sentence: no failure, and nothing to try again", () => {
  const error = Object.assign(new Error("there is no such call"), { code: "no_such_call" });
  render(
    <DataView
      answer={{ data: undefined, error, isFetching: false, refetch: vi.fn() }}
      what="the adoption"
      empty="never"
    >
      {() => null}
    </DataView>,
  );
  expect(screen.getByText("This server does not do this yet.")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
});
