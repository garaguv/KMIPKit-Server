import { expect, test } from "vitest";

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
import { language } from "#i18n";

import { ClientScreen } from "./ClientScreen";

const one = "GET /api/v1/clients/reports";
const kmipUsers = "GET /api/v1/clients/reports/kmip-users";
const tickets = "GET /api/v1/clients/reports/tickets";
const failed: Said = { status: 503, code: "catalogue_unavailable", detail: "It does not answer." };

const route = "/clients/:name";
const permissions = { at: "/clients/reports", route };
const users = { at: "/clients/reports?part=users", route };
const connections = { at: "/clients/reports?part=connections", route };

const part = (name: string) => screen.findByRole("region", { name });

test("what a client is and may do, with one question", async () => {
  const asked = serve({ [one]: { json: example("getClient") } });
  const { container } = render(<ClientScreen />, permissions);
  expect(screen.getByRole("heading", { level: 1, name: "reports" })).toBeInTheDocument();

  const certificate = await part("Certificate");
  expect(certificate).toHaveTextContent("By its serial number");
  expect(certificate).toHaveTextContent("the new one has to be written");
  expect(within(certificate).getByRole("button", { name: "Copy 4c019a77e2" })).toBeInTheDocument();

  const row = (name: RegExp) => screen.getByRole("row", { name });
  expect(row(/^Take out/)).toHaveTextContent(/Get$/);
  expect(row(/^Destroy/)).toHaveTextContent(/Destroy$/);
  expect(row(/^Let in/)).toHaveTextContent(/CreateUserCreateGroupCreateCredential$/);
  // What it may not do is said too, in one line.
  expect(screen.queryByRole("row", { name: /^Use a key/ })).toBeNull();
  expect(
    screen.getByText("Nothing of this: make, change, use a key, rules for all."),
  ).toBeInTheDocument();
  expect(screen.getByText("Connected to this node: 2")).toBeInTheDocument();
  expect(screen.queryByRole("row", { name: /^Others/ })).toBeNull();

  expect(screen.getByText("It has not the console.")).toBeInTheDocument();
  expect(screen.getByText("It uses only keys that are active.")).toBeInTheDocument();
  const link = (name: string) => screen.getByRole("link", { name });
  expect(link("In the configuration: What it may ask for")).toHaveAttribute(
    "href",
    "/configuration?setting=clients%5B%5D.operations&name=reports",
  );
  expect(link("Its objects")).toHaveAttribute("href", "/objects?owner=reports");
  expect(link("What it did")).toHaveAttribute("href", "/audit?client=reports");
  expect(asked).toHaveLength(1);
  await expectAccessible(container);
});

test("the client one is signed in with is marked, and its special permissions are explained", async () => {
  serve({
    [one]: {
      json: {
        ...example("getClient"),
        console: "change",
        process_with_keys: ["Deactivated", "Compromised"],
        wrapped_keys: ["trust"],
        operations: ["Decrypt", "Teleport"],
      },
    },
  });
  render(<ClientScreen />, { ...permissions, as: { client: { name: "reports" } } });
  expect(screen.getByText("It is the client you are signed in with.")).toBeInTheDocument();
  // Over the parts, whichever is seen, and first among the permissions.
  expect(await screen.findAllByText("Console: change")).toHaveLength(2);
  expect(screen.getByText("Uses keys that are not active")).toBeInTheDocument();
  expect(screen.getAllByText("Says which keys are trusted to wrap")).toHaveLength(2);
  expect(
    screen
      .getAllByRole("heading", { level: 2 })
      .map((it) => it.textContent)
      .slice(0, 3),
  ).toEqual(["Certificate", "Special permissions", "What it may ask for"]);
  // What it has not says what it would let it do.
  await userEvent.click(screen.getByText(/^Nothing of this: /));
  expect(await screen.findByText(/^Ends the key of an object, for ever/)).toBeInTheDocument();
  expect(screen.getByText("Deactivated")).toBeInTheDocument();
  expect(screen.getByText("Compromised")).toBeInTheDocument();
  expect(screen.getByText(/^It may still decrypt/)).toBeInTheDocument();
  expect(screen.getByText(/^A compromised key/)).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /^Others/ })).toHaveTextContent("Teleport");
});

test("a permission that gives nothing, and no operation at all, are said", async () => {
  serve({
    [one]: {
      json: { ...example("getClient"), process_with_keys: ["Deactivated"], operations: [] },
    },
  });
  render(<ClientScreen />, permissions);
  expect(await screen.findByText("It may ask for nothing")).toBeInTheDocument();
  expect(screen.getByText(/so this permission gives it nothing now/)).toBeInTheDocument();
});

test("a client by its subject: what is compared, and no text of the certificate is a link", async () => {
  const app = example("listClients").items[1];
  serve({ [one]: { json: { ...app, open: [] } } });
  render(<ClientScreen />, permissions);
  expect(await screen.findByText("CN=app, O=Example")).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: /CN=app/ })).toBeNull();
  expect(screen.getByText(/it has to be denied, by its serial number/)).toBeInTheDocument();
});

test("a client by its fingerprint", async () => {
  const backup = example("listClients").items[0];
  serve({ [one]: { json: { ...backup, open: [] } } });
  render(<ClientScreen />, permissions);
  expect(await screen.findByRole("button", { name: /^Copy 5f2a910c/ })).toBeInTheDocument();
});

test("what comes, and one that is not in the file", async () => {
  let said: Said | Promise<Said> = new Promise(() => undefined);
  serve({ [one]: () => said });
  const { unmount } = render(<ClientScreen />, permissions);
  expect(await screen.findByText("Loading the client")).toBeInTheDocument();
  unmount();
  said = { status: 404, code: "not_found", detail: "There is no such client." };
  render(<ClientScreen />, permissions);
  expect(await screen.findByRole("alert")).toHaveTextContent("not_found");
});

test("the users of the file and those that KMIP made", async () => {
  const asked = serve({
    [one]: { json: example("getClient") },
    [kmipUsers]: { json: example("listKmipUsers") },
  });
  const { container } = render(<ClientScreen />, {
    ...users,
    as: { client: { name: "reports" }, user: { name: "ana" } },
  });
  const file = await part("Users of the configuration file");
  expect(within(file).getByRole("row", { name: /^ana/ })).toHaveTextContent("You");
  expect(file).toHaveTextContent("Set, and not shown");
  const groups = await part("Groups of the users that KMIP makes");
  expect(within(groups).getByRole("row", { name: /^readers/ })).toHaveTextContent("Get");

  const luis = await screen.findByRole("row", { name: /^luis/ });
  expect(luis).toHaveTextContent("Its own certificate");
  expect(luis).toHaveTextContent("1 operation");
  const marta = screen.getByRole("row", { name: /^marta/ });
  expect(marta).toHaveTextContent("The certificate of the client and its password");
  expect(marta).toHaveTextContent("Nothing");
  expect(asked).toHaveLength(2);
  await expectAccessible(container);
});

test("users that KMIP made and that get in no more are shown, and it is said", async () => {
  serve({
    [one]: { json: { ...example("getClient"), kmip_users: null, users: [] } },
    [kmipUsers]: { json: example("listKmipUsers") },
  });
  render(<ClientScreen />, users);
  expect(await screen.findByText("None of them gets in")).toBeInTheDocument();
  expect(screen.getByText("KMIP can make no users for this client.")).toBeInTheDocument();
  expect(screen.getByText(/its certificate is enough/)).toBeInTheDocument();
});

test("the users that KMIP made come in pages, and a failure of them leaves the rest", async () => {
  const page = example("listKmipUsers");
  let said: Said | Promise<Said> = new Promise(() => undefined);
  serve({
    [one]: { json: example("getClient") },
    [kmipUsers]: () => said,
    [`${kmipUsers}?cursor=more`]: {
      json: { items: [{ ...page.items[0], id: "another", name: "eva" }], next: null },
    },
  });
  const { unmount } = render(<ClientScreen />, users);
  expect(await screen.findByText("Loading the users that KMIP made")).toBeInTheDocument();
  unmount();
  said = failed;
  render(<ClientScreen />, users);
  expect(await screen.findByRole("alert")).toHaveTextContent("catalogue_unavailable");
  expect(screen.getByRole("row", { name: /^ana/ })).toBeInTheDocument();
  said = { json: { ...page, next: "more" } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await userEvent.click(await screen.findByRole("button", { name: "Show more" }));
  expect(await screen.findByRole("row", { name: /^eva/ })).toBeInTheDocument();
});

test("a client with no users that KMIP made says why", async () => {
  let client: unknown = example("getClient");
  serve({
    [one]: () => ({ json: client }),
    [kmipUsers]: { json: { items: [], next: null } },
  });
  const { unmount } = render(<ClientScreen />, users);
  expect(await screen.findByText(/with Create User/)).toBeInTheDocument();
  unmount();
  client = { ...example("getClient"), kmip_users: null };
  render(<ClientScreen />, users);
  expect(await screen.findByText(/so none can be made/)).toBeInTheDocument();
});

test("its connections in this node, and its tickets", async () => {
  serve({
    [one]: { json: example("getClient") },
    [tickets]: { json: example("listTickets") },
  });
  const { container } = render(<ClientScreen />, connections);
  const row = (name: RegExp) => screen.findByRole("row", { name });
  expect(await row(/^10\.0\.3\.17:51234/)).toHaveTextContent("The client");
  expect(await row(/^10\.0\.3\.18:40022/)).toHaveTextContent("A user that KMIP made");
  const [first, second] = await screen.findAllByRole("row", { name: /^ana/ });
  expect(first).toHaveTextContent("No limit");
  expect(second).toHaveTextContent("12");
  await expectAccessible(container);
});

test("no connection and no ticket, and why", async () => {
  let operations = ["Get"];
  serve({
    [one]: () => ({ json: { ...example("getClient"), open: [], operations } }),
    [tickets]: { json: { items: [], next: null } },
  });
  const { unmount } = render(<ClientScreen />, connections);
  expect(await screen.findByText("It has none open in this node.")).toBeInTheDocument();
  expect(await screen.findByText(/this client may not ask for it/)).toBeInTheDocument();
  unmount();
  operations = ["Login"];
  render(<ClientScreen />, connections);
  expect(await screen.findByText(/in the place of the password/)).toBeInTheDocument();
});

test("the tickets that do not come say why, and a client with no users has tickets too", async () => {
  let said: Said | Promise<Said> = new Promise(() => undefined);
  serve({ [one]: { json: example("getClient") }, [tickets]: () => said });
  const { unmount } = render(<ClientScreen />, connections);
  expect(await screen.findByText("Loading the tickets")).toBeInTheDocument();
  unmount();
  said = failed;
  render(<ClientScreen />, connections);
  expect(await screen.findByRole("alert")).toHaveTextContent("catalogue_unavailable");
  said = { json: { items: [{ ...example("listTickets").items[0], user: null }], next: null } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("row", { name: /^The client has no users/ })).toBeInTheDocument();
});

test("in Spanish", async () => {
  language.choose("es");
  serve({ [one]: { json: example("getClient") } });
  render(<ClientScreen />, permissions);
  expect(await screen.findByText(/^Nada de esto: crear, .*usar una clave/)).toBeInTheDocument();
  expect(screen.getByText("No tiene la consola.")).toBeInTheDocument();
});
