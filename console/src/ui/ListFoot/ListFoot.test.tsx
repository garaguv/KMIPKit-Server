import { useState } from "react";
import { expect, test, vi } from "vitest";

import { render, screen, userEvent } from "#test";

import { ListFoot } from "./ListFoot";

test("it says how many are shown, of how many", () => {
  const onMore = vi.fn();
  const { rerender } = render(<ListFoot shown={50} more onMore={onMore} />);
  const said = () => screen.getByRole("status").textContent;
  expect(said()).toBe("50 shown.");
  rerender(<ListFoot shown={50} found={{ count: 1203, or_more: false }} more onMore={onMore} />);
  expect(said()).toBe("50 shown, of 1,203.");
  rerender(<ListFoot shown={50} found={{ count: 10000, or_more: true }} more onMore={onMore} />);
  expect(said()).toBe("50 shown, of 10,000 or more.");
  rerender(<ListFoot shown={0} found={null} more onMore={onMore} hint="Looked at 9 lines." />);
  expect(said()).toBe("0 shown. Looked at 9 lines.");
  rerender(<ListFoot shown={8} more={false} onMore={onMore} />);
  expect(said()).toBe("8 in all.");
  expect(screen.queryByRole("button")).toBeNull();
});

test("the keyboard asks for more, and keeps its place when the last page comes", async () => {
  function Sample() {
    const [shown, setShown] = useState(50);
    return (
      <ListFoot
        shown={shown}
        more={shown < 100}
        onMore={() => {
          setShown(100);
        }}
      />
    );
  }
  render(<Sample />);
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Show more" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("status")).toHaveTextContent("100 in all.");
  expect(screen.getByRole("status")).toHaveFocus();
});

test("when it fails it says why, and the button tries again", async () => {
  const onMore = vi.fn();
  const error = Object.assign(new Error("no"), { code: "catalogue_unavailable" });
  render(<ListFoot shown={50} more error={error} onMore={onMore} />);
  expect(screen.getByRole("alert")).toHaveTextContent("The next ones did not come");
  expect(screen.getByRole("alert")).toHaveTextContent("The catalogue of the server");
  await userEvent.click(screen.getByRole("button", { name: "Show more" }));
  expect(onMore).toHaveBeenCalledOnce();
});
