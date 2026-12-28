import { expect, test } from "vitest";

import { act, renderAlone, screen, userEvent } from "#test";

import { useDraft } from "./draft";

test("what is written stays while it means the value, and is written again when that is changed outside", async () => {
  let given: number | undefined;
  function Sample({ value }: { value: number | undefined }) {
    const [text, setText] = useDraft(value, (it) => (it === undefined ? "" : String(it)));
    return (
      <>
        <button
          type="button"
          onClick={() => {
            // What is wrong does not change the value.
            setText("7x", value);
          }}
        >
          wrong
        </button>
        <button
          type="button"
          onClick={() => {
            given = 7;
            setText("007", 7);
          }}
        >
          right
        </button>
        <output>{text}</output>
      </>
    );
  }
  const { rerender } = renderAlone(<Sample value={1} />);
  const output = screen.getByRole("status");
  expect(output).toHaveTextContent("1");
  await userEvent.click(screen.getByText("wrong"));
  expect(output).toHaveTextContent("7x");
  act(() => {
    screen.getByText("right").click();
    rerender(<Sample value={given} />);
  });
  expect(output).toHaveTextContent("007");
  rerender(<Sample value={undefined} />);
  expect(output).toBeEmptyDOMElement();
});
