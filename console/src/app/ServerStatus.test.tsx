import { afterEach, expect, test, vi } from "vitest";

import { act, example, render, type Said, screen, serve, userEvent } from "#test";
import { useNodes } from "#api";
import { RefreshButton } from "#ui";

import { ServerStatus } from "./ServerStatus";
import { language } from "#i18n";

afterEach(() => {
  vi.useRealTimers();
});

const status = example("getStatus");
const [degraded] = status.degraded;

test.each([
  ["it serves", { ...status, degraded: [] }, "Available", "Disponible"],
  [
    "it serves, and something is wrong",
    status,
    "Available, with warnings",
    "Disponible, con avisos",
  ],
  [
    "it cannot serve",
    { ...status, can_serve: false, cannot_serve: [degraded] },
    "Unavailable",
    "No disponible",
  ],
])("%s", async (_, json, english, spanish) => {
  serve({ "GET /api/v1/status": { json } });
  render(<ServerStatus />);
  // It goes to where it is said whole, and says before what it means.
  const link = await screen.findByRole("link", { name: english });
  expect(link).toHaveAttribute("href", "/");
  expect(link).toHaveAccessibleDescription(/^It /);
  act(() => {
    language.choose("es");
  });
  expect(screen.getByText(spanish)).toBeInTheDocument();
});

test("when it answers no more, what it said before is not shown", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  let said: Said = { json: status };
  serve({ "GET /api/v1/status": () => said });
  render(<ServerStatus />);
  expect(await screen.findByText("Available, with warnings")).toBeInTheDocument();
  said = { status: 500, code: "internal" };
  await act(() => vi.advanceTimersByTimeAsync(15_000));
  expect(screen.getByText("Unreachable")).toBeInTheDocument();
  expect(screen.queryByText("Available, with warnings")).toBeNull();
});

test("the first question that nobody answers is enough, whatever it is", async () => {
  serve({
    "GET /api/v1/status": { json: status },
    "GET /api/v1/nodes": { json: example("listNodes") },
  });
  function Page() {
    const nodes = useNodes();
    return <RefreshButton answer={nodes} />;
  }
  render(
    <>
      <ServerStatus />
      <Page />
    </>,
  );
  expect(await screen.findByText("Available, with warnings")).toBeInTheDocument();
  vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByText("Unreachable")).toBeInTheDocument();
});
