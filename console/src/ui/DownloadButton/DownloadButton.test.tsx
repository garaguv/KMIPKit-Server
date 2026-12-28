import { expect, test, vi } from "vitest";

import { fireEvent, render, screen } from "#test";

import { DownloadButton } from "./DownloadButton";

test("it gives a file with its name and what it has, and forgets it", async () => {
  vi.useFakeTimers();
  const made: Blob[] = [];
  const revoke = vi.fn();
  URL.createObjectURL = (it) => {
    made.push(it as Blob);
    return "blob:1";
  };
  URL.revokeObjectURL = revoke;
  const clicked = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function click(
    this: HTMLAnchorElement,
  ) {
    clicked(this.href, this.download);
  });
  render(<DownloadButton label="Download the key" file="key.pem" content="ñ" />);
  fireEvent.click(screen.getByRole("button", { name: "Download the key" }));
  expect(clicked).toHaveBeenCalledExactlyOnceWith("blob:1", "key.pem");
  expect(made[0]?.type).toBe("application/octet-stream");
  expect(await made[0]?.text()).toBe("ñ");
  expect(revoke).not.toHaveBeenCalled();
  vi.advanceTimersByTime(1000);
  expect(revoke).toHaveBeenCalledExactlyOnceWith("blob:1");
  vi.useRealTimers();
});
