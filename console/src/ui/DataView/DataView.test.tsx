import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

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
