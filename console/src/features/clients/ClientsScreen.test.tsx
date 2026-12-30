import { expect, test } from "vitest";

import {
  example,
  expectAccessible,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  where,
  within,
} from "#test";
import { language } from "#i18n";

import { ClientsScreen } from "./ClientsScreen";

const clients = "GET /api/v1/clients";
const denied = "GET /api/v1/denied-certificates";
const failed: Said = { status: 503, code: "catalogue_unavailable", detail: "It does not answer." };

const row = (name: RegExp) => screen.findByRole("row", { name });

test("each client says how it is known, how much it may do and what it has open", async () => {
  const asked = serve({ [clients]: { json: example("listClients") } });
  const { container } = render(<ClientsScreen />, { as: { client: { name: "operators" } } });

  const backup = await row(/^backup/);
  expect(backup).toHaveTextContent("By its fingerprint");
  expect(backup).toHaveTextContent("A renewed one has to be written");
  expect(backup).toHaveTextContent("2 operations");
  expect(backup).toHaveTextContent("None is about an object");

  const app = await row(/^app/);
  expect(app).toHaveTextContent("By its subject");
  expect(app).toHaveTextContent("A renewed one gets in by itself");
  // It has the permission, and nothing to use it with.
  expect(app).toHaveTextContent("Keys that are not active: no use now");

  const reports = await row(/^reports/);
  expect(reports).toHaveTextContent("By its serial number");
  expect(within(reports).getByText("Read, take out, destroy, let in")).toBeInTheDocument();
  expect(reports).toHaveTextContent("Connected to this node: 2");
  expect(backup).toHaveTextContent("Not connected");
  expect(reports).toHaveTextContent("and those of KMIP");

  const operators = await row(/^operators/);
  expect(operators).toHaveTextContent("40 operations");
  expect(operators).toHaveTextContent("Console: change");
  expect(screen.getAllByText("You")).toHaveLength(1);
  expect(within(operators).getByText("You")).toBeInTheDocument();

  expect(screen.getByRole("link", { name: "In the configuration: Clients" })).toHaveAttribute(
    "href",
    "/configuration?setting=clients",
  );
  // The denied ones are asked for when their part is opened: each question is a line of the audit trail.
  expect(asked.map(({ path }) => path)).toEqual(["/api/v1/clients"]);
  await expectAccessible(container);
});

test("a client that may do nothing is seen at once, and one that uses keys that are not active too", async () => {
  const [first, second] = example("listClients").items;
  serve({
    [clients]: {
      json: {
        items: [
          { ...first, operations: [] },
          { ...second, operations: ["Decrypt"] },
        ],
      },
    },
  });
  render(<ClientsScreen />);
  expect(within(await row(/^backup/)).getByText("Nothing")).toBeInTheDocument();
  expect(await row(/^app/)).toHaveTextContent("Uses keys that are not active");
});

test("a client goes to its page, whatever its name", async () => {
  const [client] = example("listClients").items;
  serve({ [clients]: { json: { items: [{ ...client, name: "a/b ?ñ" }] } } });
  render(<ClientsScreen />);
  await userEvent.click(await screen.findByRole("link", { name: "a/b ?ñ" }));
  expect(where()).toBe("/clients/a%2Fb%20%3F%C3%B1");
});

test("what comes, a failure, and no client", async () => {
  let said: Said | Promise<Said> = new Promise(() => undefined);
  serve({ [clients]: () => said });
  const { unmount } = render(<ClientsScreen />);
  expect(await screen.findByText("Loading the clients")).toBeInTheDocument();
  unmount();

  said = failed;
  render(<ClientsScreen />);
  expect(await screen.findByRole("alert")).toHaveTextContent("catalogue_unavailable");
  said = { json: { items: [] } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("No client is enrolled")).toBeInTheDocument();
});

test("the denied certificates are a part of the screen, in its address", async () => {
  serve({
    [clients]: { json: example("listClients") },
    [denied]: { json: example("listDeniedCertificates") },
  });
  const { container } = render(<ClientsScreen />, { at: "/clients?mock=slow" });
  await userEvent.click(await screen.findByRole("tab", { name: "Denied certificates" }));
  expect(where()).toBe("/clients?mock=slow&part=denied");
  expect(await row(/4c019a77d0/)).toHaveTextContent("By its serial number");
  expect(screen.queryByText(/may not be enough/i)).toBeNull();
  expect(
    screen.getByRole("link", { name: "In the configuration: Denied certificates" }),
  ).toHaveAttribute("href", "/configuration?setting=denied_certificates");
  await expectAccessible(container);
});

test("one that is denied by its fingerprint and may be written again is said to be so", async () => {
  const [serial] = example("listDeniedCertificates").items;
  serve({
    [denied]: {
      json: {
        items: [serial, { by: "certificate_sha256", sha256: "ab".repeat(32) }],
        may_be_rewritten: true,
      },
    },
  });
  render(<ClientsScreen />, { at: "/clients?part=denied" });
  expect(await screen.findByText("Denying a fingerprint may not be enough")).toBeInTheDocument();
  expect(await row(/abab/)).toHaveTextContent("May not be enough");
  expect(await row(/4c019a77d0/)).not.toHaveTextContent("May not be enough");
});

test("what comes of the denied ones, a failure, and none", async () => {
  let said: Said | Promise<Said> = new Promise(() => undefined);
  serve({ [denied]: () => said });
  const at = "/clients?part=denied";
  const { unmount } = render(<ClientsScreen />, { at });
  expect(await screen.findByText("Loading the denied certificates")).toBeInTheDocument();
  unmount();

  said = failed;
  render(<ClientsScreen />, { at });
  expect(await screen.findByRole("alert")).toHaveTextContent("catalogue_unavailable");
  said = { json: { items: [], may_be_rewritten: false } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("No certificate is denied")).toBeInTheDocument();
});

test("in Spanish", async () => {
  language.choose("es");
  serve({ [clients]: { json: example("listClients") } });
  render(<ClientsScreen />);
  expect(await row(/^operators/)).toHaveTextContent("40 operaciones");
  expect(await row(/^reports/)).toHaveTextContent("destruir");
  expect(screen.getByRole("tab", { name: "Certificados denegados" })).toBeInTheDocument();
});

test("where there are several tenants each client says its own, and with one alone none does", async () => {
  let { items } = example("listClients");
  serve({ [clients]: () => ({ json: { items } }) });
  const { unmount } = render(<ClientsScreen />);
  expect(await row(/^acme-payroll/)).toHaveTextContent("Tenant: acme");
  expect(await row(/^backup/)).toHaveTextContent("Tenant: default");
  unmount();
  items = items.filter(({ tenant }) => tenant === "default");
  render(<ClientsScreen />);
  await row(/^backup/);
  expect(screen.queryByText(/tenant/i)).toBeNull();
});
