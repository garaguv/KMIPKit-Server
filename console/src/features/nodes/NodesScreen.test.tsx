import { expect, test } from "vitest";

import { language } from "#i18n";
import {
  example,
  expectAccessible,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  within,
} from "#test";

import { NodesScreen } from "./NodesScreen";

const nodes = example("listNodes");
const status = example("getStatus");

function open(has: Said = { json: nodes }, is: Said = { json: status }) {
  const asked = serve({ "GET /api/v1/nodes": has, "GET /api/v1/status": is });
  return { asked, ...render(<NodesScreen />) };
}

test("each node with where it connects from, and how this one is", async () => {
  const { container, asked } = open();
  const here = await screen.findByRole("row", { name: /5f3a91c2/ });
  expect(within(here).getByText("This one")).toBeInTheDocument();
  expect(within(here).getByText("10.0.2.11")).toBeInTheDocument();
  expect(await within(here).findByText("Serving, and something is wrong")).toBeInTheDocument();
  const other = screen.getByRole("row", { name: /c81e07b4/ });
  expect(within(other).getByText("Only its own console says it")).toBeInTheDocument();
  expect(within(other).queryByText("This one")).toBeNull();
  expect(screen.getByText("Each node reads its configuration file by itself")).toBeInTheDocument();
  await expectAccessible(container);
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(asked.filter(({ path }) => path === "/api/v1/nodes")).toHaveLength(2);
});

test.each([
  [{ ...status, can_serve: false }, "Not serving", "No da servicio"],
  [{ ...status, degraded: [] }, "Serving", "Da servicio"],
])("one node alone, in both languages", async (json, english, spanish) => {
  const [first] = nodes.items;
  if (first === undefined) throw new Error("The example has a node.");
  const alone = { ...nodes, items: [{ ...first, address: null }] };
  const { unmount } = open({ json: alone }, { json });
  expect(await screen.findByText(english)).toBeInTheDocument();
  expect(screen.getByText("A Unix socket, in the same machine")).toBeInTheDocument();
  expect(screen.queryByText("Each node reads its configuration file by itself")).toBeNull();
  unmount();
  language.choose("es");
  open({ json: alone }, { json });
  expect(await screen.findByText(spanish)).toBeInTheDocument();
  expect(screen.getByText("Un socket Unix, en la misma máquina")).toBeInTheDocument();
});

test("how this one is, is not known if the server does not say it", async () => {
  open({ json: nodes }, { status: 500, code: "internal" });
  expect(await screen.findByText("Not known now")).toBeInTheDocument();
});

test("while it comes it says so, and if there is none it says what may be wrong", async () => {
  open({ json: { ...nodes, items: [] } });
  expect(screen.getByRole("status")).toHaveTextContent("Loading the nodes");
  expect(await screen.findByText("PostgreSQL sees no node")).toBeInTheDocument();
  expect(screen.getByText(/through a pooler/)).toBeInTheDocument();
});

test("if it fails it says why, and tries again", async () => {
  let said: Said = { status: 503, code: "catalogue_unavailable", detail: "connection refused" };
  serve({ "GET /api/v1/nodes": () => said, "GET /api/v1/status": { json: status } });
  render(<NodesScreen />);
  expect(await screen.findByRole("alert")).toHaveTextContent("connection refused");
  said = { json: nodes };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("row", { name: /c81e07b4/ })).toBeInTheDocument();
});
