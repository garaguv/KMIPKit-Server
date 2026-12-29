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
  ["it serves", { ...status, degraded: [] }, "Serving", "En servicio"],
  [
    "it serves, and something is wrong",
    status,
    "Serving, with problems",
    "En servicio, con problemas",
  ],
  [
    "it cannot serve",
    { ...status, can_serve: false, cannot_serve: [degraded] },
    "Not serving",
    "Fuera de servicio",
  ],
])("%s", async (_, json, english, spanish) => {
  serve({ "GET /api/v1/status": { json } });
  render(<ServerStatus />);
  expect(await screen.findByText(english)).toBeInTheDocument();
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
  expect(await screen.findByText("Serving, with problems")).toBeInTheDocument();
  said = { status: 500, code: "internal" };
  await act(() => vi.advanceTimersByTimeAsync(15_000));
  expect(screen.getByText("No answer")).toBeInTheDocument();
  expect(screen.queryByText("Serving, with problems")).toBeNull();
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
  expect(await screen.findByText("Serving, with problems")).toBeInTheDocument();
  vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByText("No answer")).toBeInTheDocument();
});
